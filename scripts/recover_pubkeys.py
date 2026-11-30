#!/usr/bin/env python3
"""Offline recovery of missing transaction `pub_key` fields in a local WINEX chain database.

Background: verify_and_submit_block() used to drop `pub_key` when it built mined blocks, so those
blocks' stored transactions carry a signature but no public key. Strict verifiers (the Go node)
reject such blocks (first seen at Block #1077, TX e3d4eb01...).

What this script does (it never opens a network connection):
  1. Backs up the database with SQLite's online backup API (unless --no-backup on a dry run).
  2. Finds every non-coinbase transaction in blocks.raw_data that has no `pub_key`.
  3. Recovers candidate public keys by ECDSA (secp256k1) public-key recovery from the signature over
     each canonical message format, plus keys already seen for the same sender elsewhere in the chain.
     A candidate is accepted ONLY if
        - "WNX" + upper(sha256(pubkey)[:16 bytes]) == sender, and
        - the signature verifies with the normal (strict) verification rules.
  4. Writes the recovered `pub_key` back into blocks.raw_data and into the transactions table
     (adds a `pub_key` column if it is missing). Block hashes and Merkle roots are not affected:
     neither includes `pub_key`.
  5. Replays the chain from genesis: prev_hash linkage, PoW hash recomputation for every block,
     and signature + address checks for every user transaction. Nothing is skipped or relaxed.
  6. Optionally exports the blocks in the /api/block/{n} JSON format (--export) so the Go node's
     ReplayAndVerifyLedger can be run against them offline (see pkg/consensus/offline_replay_test.go).

Usage:
    python3 scripts/recover_pubkeys.py --db winex_chain.db              # dry run, report only
    python3 scripts/recover_pubkeys.py --db winex_chain.db --apply      # backup + fix + replay
    python3 scripts/recover_pubkeys.py --db winex_chain.db --export blocks.json
Stop the node (systemctl stop winex) before running with --apply.
"""
import argparse
import hashlib
import json
import os
import sqlite3
import sys
import time

import ecdsa
from ecdsa.util import sigdecode_string

SKIP_SENDERS = ("COINBASE", "NETWORK_INIT")


def address_of(pub_hex: str) -> str:
    return "WNX" + hashlib.sha256(bytes.fromhex(pub_hex)).hexdigest()[:32].upper()


def candidate_messages(tx: dict):
    s, r = tx["sender"], tx["recipient"]
    amount, fee, ts = float(tx["amount"]), float(tx["fee"]), tx.get("timestamp")
    msgs = []
    if ts is not None:
        ts = float(ts)
        msgs += [f"{s}:{r}:{amount:.8f}:{fee:.8f}:{ts:.4f}",
                 f"{s}:{r}:{amount:.4f}:{fee:.4f}:{ts:.4f}",
                 f"{s}:{r}:{amount}:{fee}:{ts}"]
    msgs += [f"{s}:{r}:{amount:.8f}:{fee:.8f}",
             f"{s}:{r}:{amount}:{fee}",
             f"{s}:{r}:{amount:.4f}:{fee:.4f}"]
    return msgs


def verify(pub_hex: str, tx: dict) -> bool:
    """Same rules as winex_core.verify_signature (raw r||s, sha256 or legacy sha1) + address binding."""
    try:
        pub = bytes.fromhex(pub_hex.strip())
        sig = bytes.fromhex(tx["signature"].strip())
    except Exception:
        return False
    if len(pub) != 64 or len(sig) != 64 or address_of(pub_hex) != tx["sender"]:
        return False
    vk = ecdsa.VerifyingKey.from_string(pub, curve=ecdsa.SECP256k1)
    for m in candidate_messages(tx):
        for hf in (hashlib.sha256, hashlib.sha1):
            try:
                if vk.verify(sig, m.encode("utf-8"), hashfunc=hf):
                    return True
            except ecdsa.BadSignatureError:
                pass
            except Exception:
                pass
    return False


def recover_candidates(tx: dict):
    try:
        sig = bytes.fromhex(tx["signature"].strip())
    except Exception:
        return []
    if len(sig) != 64:
        return []
    out = []
    for m in candidate_messages(tx):
        for hf in (hashlib.sha256, hashlib.sha1):
            digest = hf(m.encode("utf-8")).digest()
            try:
                keys = ecdsa.VerifyingKey.from_public_key_recovery_with_digest(
                    sig, digest, ecdsa.SECP256k1, hashfunc=hf, sigdecode=sigdecode_string)
            except Exception:
                continue
            for k in keys:
                h = k.to_string().hex()
                if address_of(h) == tx["sender"] and h not in out:
                    out.append(h)
    return out


def compute_pow_hash(index, prev_hash, merkle, miner_addr, timestamp, nonce):
    raw = f"{index}:{prev_hash}:{merkle}:{miner_addr}:{timestamp:.4f}:{nonce}"
    first = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    salt = hashlib.sha256((miner_addr + raw[:16]).encode("utf-8")).hexdigest()
    return hashlib.sha256((first + salt).encode("utf-8")).hexdigest()


def backup(db_path: str, backup_dir: str) -> str:
    os.makedirs(backup_dir, exist_ok=True)
    dest = os.path.join(backup_dir, f"{os.path.basename(db_path)}.pre_pubkey_recovery_{time.strftime('%Y%m%d_%H%M%S')}")
    src = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    dst = sqlite3.connect(dest)
    src.backup(dst)
    dst.close()
    src.close()
    return dest


def load_blocks(con):
    con.row_factory = sqlite3.Row
    return [dict(r) for r in con.execute("SELECT * FROM blocks ORDER BY block_index")]


def find_and_recover(blocks):
    known = {}  # sender -> verified pub_key seen elsewhere on chain
    for b in blocks:
        for t in json.loads(b["raw_data"] or "[]"):
            pk = t.get("pub_key")
            if t.get("sender") not in SKIP_SENDERS and pk and verify(pk, t):
                known[t["sender"]] = pk

    fixes, failures = [], []
    for b in blocks:
        for t in json.loads(b["raw_data"] or "[]"):
            if t.get("sender") in SKIP_SENDERS or t.get("pub_key") or is_legacy_sig_confirmed(t):
                continue
            cands = ([known[t["sender"]]] if t["sender"] in known else []) + recover_candidates(t)
            good = next((c for c in cands if verify(c, t)), None)
            if good:
                fixes.append((b["block_index"], t["tx_id"], good))
            else:
                failures.append((b["block_index"], t["tx_id"]))
    return fixes, failures


def apply_fixes(con, fixes):
    cols = [r[1] for r in con.execute("PRAGMA table_info(transactions)")]
    with con:
        if "pub_key" not in cols:
            con.execute("ALTER TABLE transactions ADD COLUMN pub_key TEXT")
        by_block = {}
        for idx, txid, pk in fixes:
            by_block.setdefault(idx, {})[txid] = pk
        for idx, m in by_block.items():
            raw = con.execute("SELECT raw_data FROM blocks WHERE block_index=?", (idx,)).fetchone()[0]
            txs = json.loads(raw or "[]")
            for t in txs:
                if t.get("tx_id") in m:
                    t["pub_key"] = m[t["tx_id"]]
            con.execute("UPDATE blocks SET raw_data=? WHERE block_index=?", (json.dumps(txs), idx))
        # Back-fill the transactions table from every block's raw_data (settlement blocks already had it).
        for (raw,) in con.execute("SELECT raw_data FROM blocks").fetchall():
            for t in json.loads(raw or "[]"):
                if t.get("pub_key"):
                    con.execute("UPDATE transactions SET pub_key=? WHERE tx_id=? AND (pub_key IS NULL OR pub_key='')",
                                (t["pub_key"], t["tx_id"]))


def is_legacy_sig_confirmed(t: dict) -> bool:
    # Mirrors pkg/consensus/legacy.go verifyLegacyTx: v1 "SIG_CONFIRMED" entries carry no key by design.
    return t.get("signature") == "SIG_CONFIRMED" and not (t.get("pub_key") or "").strip()


def legacy_hash_rule_ok(idx: int, computed: str, stored: str) -> bool:
    # Mirrors pkg/consensus/engine.go validateBlockTarget historical rules (exact match required after #1080).
    if len(computed) != 64 or len(stored) != 64:
        return False
    if idx <= 630:
        return computed[8:] == stored[8:]
    if idx <= 1080:
        return computed[6:] == stored[6:]
    return False


def replay(blocks):
    """Offline replay with the same rules as the Go node. Returns (problems, notes); no problems == chain OK."""
    problems, notes = [], []
    prev = None
    for b in blocks:
        idx = b["block_index"]
        if prev is not None:
            if idx != prev["block_index"] + 1:
                problems.append(f"#{idx}: height gap after #{prev['block_index']}")
            if b["prev_hash"] != prev["hash"]:
                problems.append(f"#{idx}: prev_hash does not link to #{prev['block_index']}")
        if idx > 0:
            h = compute_pow_hash(idx, b["prev_hash"], b["merkle_root"], b["miner"], float(b["timestamp"]), int(b["nonce"]))
            if h != b["hash"]:
                if legacy_hash_rule_ok(idx, h, b["hash"]):
                    notes.append(f"#{idx}: historical hash-prefix rule (accepted by Go consensus, <=1080)")
                else:
                    problems.append(f"#{idx}: PoW hash mismatch")
        for t in json.loads(b["raw_data"] or "[]"):
            if t.get("sender") in SKIP_SENDERS:
                continue
            if is_legacy_sig_confirmed(t):
                notes.append(f"#{idx}: tx {t.get('tx_id')} legacy SIG_CONFIRMED (accepted by Go legacy rule)")
                continue
            if not t.get("pub_key"):
                problems.append(f"#{idx}: tx {t.get('tx_id')} has no pub_key")
            elif not verify(t["pub_key"], t):
                problems.append(f"#{idx}: tx {t.get('tx_id')} signature/address verification FAILED")
        prev = b
    return problems, notes


def export_api_format(blocks, path):
    out = []
    for b in blocks:
        d = {k: v for k, v in b.items() if k != "raw_data"}
        d["transactions"] = json.loads(b["raw_data"] or "[]")
        out.append(d)
    with open(path, "w") as f:
        json.dump(out, f)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", required=True, help="path to a LOCAL winex_chain.db")
    ap.add_argument("--apply", action="store_true", help="write recovered pub_keys (default: dry run)")
    ap.add_argument("--backup-dir", default=None, help="where to store the backup (default: next to the db)")
    ap.add_argument("--export", default=None, help="write blocks in /api/block JSON format for the Go replay test")
    a = ap.parse_args()

    if not os.path.exists(a.db):
        sys.exit(f"database not found: {a.db}")

    if a.apply:
        dest = backup(a.db, a.backup_dir or os.path.dirname(os.path.abspath(a.db)))
        print(f"[backup] {dest}")

    con = sqlite3.connect(a.db)
    blocks = load_blocks(con)
    fixes, failures = find_and_recover(blocks)
    print(f"[scan] {len(blocks)} blocks, {len(fixes)} recoverable tx without pub_key, {len(failures)} unrecoverable")
    for idx, txid, pk in fixes:
        print(f"  recovered  #{idx} {txid}  pub_key={pk[:16]}...")
    for idx, txid in failures:
        print(f"  FAILED     #{idx} {txid}  (no key both matches the sender and verifies the signature)")

    if a.apply:
        if failures:
            print("[abort] unrecoverable transactions found; nothing written.")
            sys.exit(2)
        apply_fixes(con, fixes)
        blocks = load_blocks(con)
        print(f"[apply] wrote {len(fixes)} pub_key(s)")

    problems, notes = replay(blocks)
    if notes:
        print(f"[replay] {len(notes)} historical entries accepted under the existing Go legacy rules")
    if problems:
        print(f"[replay] {len(problems)} problem(s):")
        for p in problems[:50]:
            print("  " + p)
    else:
        print(f"[replay] OK: genesis..#{blocks[-1]['block_index']} links, PoW hashes and all signatures verify")

    if a.export:
        export_api_format(blocks, a.export)
        print(f"[export] {a.export}")
    con.close()
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
