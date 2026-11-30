"""Offline tests for the v4.1.0 hard fork (Python gateway side). No network access."""
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "cmd", "winex-wallet", "assets"))
sys.path.insert(0, HERE)

import winex_core as wc  # noqa: E402
import gen_v41_vectors  # noqa: E402


class FakeClock:
    def __init__(self, t):
        self.t = t

    def time(self):
        return self.t

    def sleep(self, s):
        self.t += s


class TestV41Vectors(unittest.TestCase):
    def test_committed_vectors_match_python_rules(self):
        """The Go test consumes this file; it must be exactly what the Python rules produce."""
        with open(gen_v41_vectors.VECTORS_PATH) as f:
            committed = json.load(f)
        self.assertEqual(committed, json.loads(json.dumps(gen_v41_vectors.build())))

    def test_reward_transition(self):
        F = wc.FORK_V41_HEIGHT
        self.assertEqual(wc.block_reward_sat(F - 1), 40 * wc.SATOSHI_PER_COIN)
        self.assertEqual(wc.block_reward_sat(F), 4 * wc.SATOSHI_PER_COIN)
        self.assertEqual(wc.get_block_reward(F), 4.0)

    def test_decay_schedule(self):
        base = wc.V41_INITIAL_TARGET_INT
        p = 1796100000.0
        self.assertEqual(wc.v41_required_target(base, p + 90, p), base)
        self.assertEqual(wc.v41_required_target(base, p + 180, p), base)
        self.assertEqual(wc.v41_required_target(base, p + 181, p), base << 1)
        self.assertEqual(wc.v41_required_target(base, p + 211, p), base << 2)
        self.assertEqual(wc.v41_required_target(base, p + 359, p), base << 6)
        self.assertEqual(wc.v41_required_target(base, p + 360, p), wc.MIN_DIFFICULTY_TARGET_INT)

    def test_steady_90s_keeps_target(self):
        ts, bases = [1796100000.0], []
        for j in range(60):
            k = min(wc.V41_LWMA_WINDOW, j)
            bases.append(wc.v41_next_base_target(ts[len(ts) - k - 1:], bases[len(bases) - k:]))
            ts.append(ts[-1] + 90)
        self.assertEqual(bases[-1], wc.V41_INITIAL_TARGET_INT)


class TestV41Gateway(unittest.TestCase):
    """Mines real PoW blocks through verify_and_submit_block across a (lowered) fork height."""

    def setUp(self):
        self._saved = (wc.FORK_V41_HEIGHT, wc.time, wc.requests.post, wc.requests.get)
        wc.FORK_V41_HEIGHT = 4
        self.clock = FakeClock(1796100000.0)
        wc.time = self.clock

        def no_net(*a, **k):
            raise RuntimeError("network disabled in tests")
        wc.requests.post = wc.requests.get = no_net
        self.tmp = tempfile.mkdtemp()
        self.chain = wc.WinexBlockchain(os.path.join(self.tmp, "c.db"))
        self.chain.broadcast_to_peers = lambda *a, **k: None
        self.miner = "WNX296E0AA4C56D18E7CF6B70AD462BA2BF"

    def tearDown(self):
        wc.FORK_V41_HEIGHT, wc.time, wc.requests.post, wc.requests.get = self._saved
        self.chain.conn.close()

    def tip(self):
        return self.chain.conn.execute("SELECT block_index, hash, timestamp FROM blocks ORDER BY block_index DESC LIMIT 1").fetchone()

    def mine(self, ts, expect_ok=True):
        last = self.tip()
        idx = last[0] + 1
        merkle = __import__("hashlib").sha256(f"block_{idx}_merkle".encode()).hexdigest()
        target, _ = self.chain.expected_target(idx, ts, self.chain.get_pool_remaining())
        for nonce in range(1, 5_000_000):
            h = wc.compute_pow_hash(idx, last[1], merkle, self.miner, ts, nonce)
            if h <= target:
                ok, msg = self.chain.verify_and_submit_block(self.miner, idx, nonce, ts, h)
                self.assertEqual(ok, expect_ok, msg)
                return idx, h, target
        self.fail("no nonce")

    def coinbase(self, idx):
        txs = self.chain.get_block_by_id(str(idx))["transactions"]
        return [t for t in txs if t["sender"] == "COINBASE"][0]["amount"]

    def test_fork_transition_with_real_pow(self):
        # Pre-fork blocks: 45-minute legacy floor makes PoW cheap; 40 WNX each.
        for _ in range(3):
            self.clock.t = self.tip()[2] + 2700
            idx, _, target = self.mine(self.clock.t)
            self.assertEqual(target, wc.MIN_DIFFICULTY_TARGET)
            self.assertEqual(self.coinbase(idx), 40.0)

        # Post-fork: 360s after the parent the target is the floor; 4 WNX each.
        for _ in range(3):
            self.clock.t = self.tip()[2] + 360
            idx, h, target = self.mine(self.clock.t)
            self.assertGreaterEqual(idx, 4)
            self.assertEqual(target, wc.MIN_DIFFICULTY_TARGET)
            self.assertLessEqual(h, target)
            self.assertEqual(self.coinbase(idx), 4.0)

        # The template target eases as wall-clock time passes (Stratum/getblocktemplate refresh).
        parent_ts = self.tip()[2]
        self.clock.t = parent_ts + 90
        t90 = int(self.chain.get_mining_template()["target"], 16)
        self.clock.t = parent_ts + 200
        t200 = int(self.chain.get_mining_template()["target"], 16)
        self.clock.t = parent_ts + 360
        t360 = int(self.chain.get_mining_template()["target"], 16)
        self.assertLess(t90, t200)
        self.assertEqual(t200, t90 << 1)
        self.assertEqual(t360, wc.MIN_DIFFICULTY_TARGET_INT)
        self.assertEqual(self.chain.get_mining_template()["reward"], 4.0)

    def test_post_fork_timestamp_rules(self):
        for _ in range(4):
            self.clock.t = self.tip()[2] + 2700
            self.mine(self.clock.t)
        last = self.tip()
        idx = last[0] + 1
        self.clock.t = last[2] + 10
        # More than 120s in the future (would fake a 360s gap): rejected before PoW is even checked.
        ok, msg = self.chain.verify_and_submit_block(self.miner, idx, 1, self.clock.t + 400, "00" * 32)
        self.assertFalse(ok)
        self.assertIn("future", msg)
        # At/below median-time-past: rejected.
        old = self.chain.conn.execute("SELECT timestamp FROM blocks WHERE block_index = 1").fetchone()[0]
        ok, msg = self.chain.verify_and_submit_block(self.miner, idx, 1, old, "00" * 32)
        self.assertFalse(ok)

    def test_hash_meeting_only_the_floor_is_rejected_at_90s(self):
        for _ in range(4):
            self.clock.t = self.tip()[2] + 2700
            self.mine(self.clock.t)
        last = self.tip()
        idx = last[0] + 1
        ts = last[2] + 90
        self.clock.t = ts
        target, _ = self.chain.expected_target(idx, ts, self.chain.get_pool_remaining())
        self.assertNotEqual(target, wc.MIN_DIFFICULTY_TARGET)
        merkle = __import__("hashlib").sha256(f"block_{idx}_merkle".encode()).hexdigest()
        for nonce in range(1, 5_000_000):
            h = wc.compute_pow_hash(idx, last[1], merkle, self.miner, ts, nonce)
            if h <= wc.MIN_DIFFICULTY_TARGET and h > target:
                ok, msg = self.chain.verify_and_submit_block(self.miner, idx, nonce, ts, h)
                self.assertFalse(ok)
                self.assertIn("Proof-of-Work", msg)
                return
        self.fail("no floor-only hash found")

    def test_block_mined_on_older_template_is_accepted(self):
        """The mempool changes while miners hash an older template; that block must still be accepted."""
        import hashlib
        for _ in range(4):
            self.clock.t = self.tip()[2] + 2700
            self.mine(self.clock.t)
        priv, pub, addr = wc.generate_keypair()
        with self.chain.conn:
            self.chain.conn.execute("INSERT OR REPLACE INTO balances VALUES (?, ?)", (addr, 100.0))

        def send(amount):
            ts = self.clock.t
            sig = wc.sign_data(priv, f"{addr}:{'WNX' + 'A' * 32}:{amount:.8f}:{0.0:.8f}:{ts:.4f}")
            ok, msg = self.chain.add_transaction_to_mempool(addr, "WNX" + "A" * 32, amount, 0.0, pub, sig, ts)
            self.assertTrue(ok, msg)

        self.clock.t = self.tip()[2] + 400          # post-fork floor target: cheap real PoW
        send(1.0)
        tmpl = self.chain.get_mining_template()      # miner takes this template (1 tx)
        self.clock.t += 1
        send(2.0)                                   # mempool changes afterwards (2 txs now)
        ts = tmpl["server_time"]
        target = tmpl["target"]
        for nonce in range(1, 5_000_000):
            h = wc.compute_pow_hash(tmpl["block_index"], tmpl["prev_hash"], tmpl["merkle_root"], self.miner, ts, nonce)
            if h <= target:
                break
        ok, msg = self.chain.verify_and_submit_block(self.miner, tmpl["block_index"], nonce, ts, h)
        self.assertTrue(ok, msg)
        blk = self.chain.get_block_by_id(str(tmpl["block_index"]))
        self.assertEqual(blk["merkle_root"] if "merkle_root" in blk else tmpl["merkle_root"], tmpl["merkle_root"])
        self.assertEqual(len([t for t in blk["transactions"] if t["sender"] == addr]), 1)
        self.assertEqual(self.chain.conn.execute("SELECT COUNT(*) FROM mempool").fetchone()[0], 1)


if __name__ == "__main__":
    unittest.main()
