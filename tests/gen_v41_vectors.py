#!/usr/bin/env python3
"""Generates tests/vectors/v41_vectors.json from the Python reference rules (winex_core.py).

The Go test pkg/consensus/fork_v41_test.go loads the same file and must reproduce every value,
and tests/test_v41_fork.py checks that the committed file still matches the Python rules.

    python3 tests/gen_v41_vectors.py            # rewrite the vectors file
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "cmd", "winex-wallet", "assets"))
import winex_core as wc  # noqa: E402

VECTORS_PATH = os.path.join(HERE, "vectors", "v41_vectors.json")


class Lcg:
    """Deterministic generator (no dependency on Python's random module)."""

    def __init__(self, seed):
        self.s = seed

    def next(self, n):
        self.s = (self.s * 6364136223846793005 + 1442695040888963407) % (1 << 64)
        return (self.s >> 33) % n


def simulate_chain(seed, n_blocks, solve_fn):
    # 90s phase only (as if the 900s phase were not scheduled).
    """Post-fork chain starting at the fork height. Returns (parent_ts, [block ts], [base], [required])."""
    rng = Lcg(seed)
    F = wc.FORK_V41_HEIGHT
    ts = [1796100000.0 + rng.next(10_000) / 10_000.0]  # block F-1
    bases, required = [], []
    for j in range(n_blocks):
        k = min(wc.V41_LWMA_WINDOW, j)
        base = wc.v41_next_base_target(ts[len(ts) - k - 1:], bases[len(bases) - k:])
        st = solve_fn(rng, j)
        block_ts = ts[-1] + st
        bases.append(base)
        required.append(wc.v41_required_target(base, block_ts, ts[-1]))
        ts.append(block_ts)
    return {
        "fork_height": F,
        "timestamps": ts,  # ts[0] is block F-1, ts[i] is block F-1+i
        "bases": [wc.fmt_target(b) for b in bases],
        "required": [wc.fmt_target(r) for r in required],
    }


def simulate_two_phase(seed, n_after_fork):
    """Chain from the 900s-phase start (DAA900_HEIGHT) through the 90s fork, using the node's rules."""
    rng = Lcg(seed)
    D, F = wc.DAA900_HEIGHT, wc.FORK_V41_HEIGHT
    ts = {D - 1: 1796100000.0 + rng.next(10_000) / 10_000.0}
    bases, required = {}, {}
    for j in range(D, F + n_after_fork):
        bases[j] = wc.daa_base_at(j, lambda i: ts[i], lambda i: bases[i])
        t = 900 if j < F else 90
        st = [t // 3, t // 2, t, t * 2, t * 3, t * 4][rng.next(6)] + rng.next(1000) / 1000.0
        ts[j] = ts[j - 1] + st
        required[j] = wc.daa_required_at(j, bases[j], ts[j], ts[j - 1])
    hs = sorted(bases)
    return {"daa900_height": D, "fork_height": F,
            "timestamps": [ts[D - 1]] + [ts[j] for j in hs],
            "bases": [wc.fmt_target(bases[j]) for j in hs],
            "required": [wc.fmt_target(required[j]) for j in hs]}


def build():
    F = wc.FORK_V41_HEIGHT
    first = F + (125001 - F) * 10
    reward_heights = [0, 1, 2, 630, 1080, F - 1, F, F + 1, F + 9, F + 10, F + 11, first - 1, first,
                      F + (250001 - F) * 10, F + (375001 - F) * 10, 10 ** 12]
    rewards = [{"height": h, "reward_sat": wc.block_reward_sat(h)} for h in reward_heights]

    base = wc.V41_INITIAL_TARGET_INT
    near_cap = wc.MIN_DIFFICULTY_TARGET_INT >> 3
    decay = []
    for b in (base, near_cap, 12345):
        for dt in (-5, 0, 0.9999, 90, 179.9, 180, 180.5, 181, 209, 210, 211, 240, 241, 300, 359, 359.99, 360, 1000):
            parent = 1796100000.25
            decay.append({"base": wc.fmt_target(b), "parent_ts": parent, "block_ts": parent + dt,
                          "required": wc.fmt_target(wc.v41_required_target(b, parent + dt, parent))})

    chains = {
        "steady_90s": simulate_chain(1, 80, lambda r, j: 90 + (r.next(2001) - 1000) / 1000.0),
        "hashrate_x10_spike": simulate_chain(2, 80, lambda r, j: 9 + r.next(5) if j > 10 else 90),
        "hashrate_drop_with_stalls": simulate_chain(3, 80, lambda r, j: [60, 150, 200, 250, 400, 30][r.next(6)] + r.next(1000) / 1000.0),
        "erratic": simulate_chain(4, 80, lambda r, j: r.next(700) + r.next(10000) / 10000.0),
    }

    ts_cases = []
    prev = [1796100000.0 + i * 90 + 0.5 for i in range(11)]
    mtp = wc.v41_median_time_past(prev)
    now = prev[-1] + 10
    for block_ts in (mtp - 1, mtp, mtp + 0.0001, prev[-1] + 1, now + 120, now + 120.0001, now + 500):
        ts_cases.append({"prev_ts": prev, "block_ts": block_ts, "now": now,
                         "ok": wc.v41_check_timestamp(block_ts, prev, now) is None})

    legacy = []
    rng = Lcg(9)
    for case in range(40):
        pool = 9_957_000.0 - rng.next(500_000)
        n = 1 + rng.next(8)
        recent = [1796000000.0 + rng.next(100000) / 100.0]
        for _ in range(n - 1):
            recent.append(recent[-1] - (rng.next(3000) + rng.next(1000) / 1000.0))
        now = recent[0] + [5, 300, 899, 901, 1800, 2699.9, 2700, 4000][case % 8] + rng.next(1000) / 1000.0
        hx, _ = wc.legacy_current_target(pool, recent, now)
        legacy.append({"pool_sat": int(round(pool * wc.SATOSHI_PER_COIN)), "pool": pool,
                       "recent_ts": recent, "now": now, "target": hx})

    return {
        "two_phase": simulate_two_phase(7, 40),
        "constants": {
            "fork_height": F, "target_block_time": wc.V41_TARGET_BLOCK_TIME, "reward_sat": wc.V41_REWARD_SAT,
            "lwma_window": wc.V41_LWMA_WINDOW, "decay_start": wc.V41_DECAY_START, "decay_step": wc.V41_DECAY_STEP,
            "floor_after": wc.V41_FLOOR_AFTER, "max_future_drift": wc.V41_MAX_FUTURE_DRIFT,
            "mtp_window": wc.V41_MTP_WINDOW, "initial_target": wc.fmt_target(wc.V41_INITIAL_TARGET_INT),
            "min_target": wc.MIN_DIFFICULTY_TARGET,
            "daa900_height": wc.DAA900_HEIGHT, "daa900_initial_target": wc.DAA900_INITIAL_TARGET_HEX,
        },
        "rewards": rewards,
        "decay": decay,
        "chains": chains,
        "timestamps": ts_cases,
        "legacy_targets": legacy,
    }


if __name__ == "__main__":
    os.makedirs(os.path.dirname(VECTORS_PATH), exist_ok=True)
    with open(VECTORS_PATH, "w") as f:
        json.dump(build(), f, indent=1)
        f.write("\n")
    print(f"wrote {VECTORS_PATH}")
