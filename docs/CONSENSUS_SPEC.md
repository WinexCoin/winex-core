# WINEX Consensus Protocol Specification

## 1. Monetary Policy & Scarcity Parameters

| Parameter | Value | Description |
| :--- | :--- | :--- |
| **Issuance Model** | **Deflationary Halving** | Predictable algorithmic subsidy reduction |
| **Consensus Version** | **v4.1.0** | Hard fork active from block `FORK_V41_HEIGHT = 1200` |
| **Target Block Interval** | **90 seconds** (900s before #1,200) | Per-block LWMA retarget |
| **Block Subsidy** | **4.0 WNX** (40.0 WNX before #1,200) | Distributed exclusively to valid PoW miners |
| **Halving Schedule** | **1,250,000 Blocks** | Block subsidy halves every ~3.56 years |
| **PoW Mining Pool** | **10,000,000 WNX** | 100% reserved for block discovery rewards |
| **Genesis Ecosystem Vault** | **2,100,000 WNX** | Genesis allocation controlled by the project founder (not locked on-chain): ecosystem reserve, liquidity provisioning & grants |
| **Max Supply Hard Cap** | **12,100,000 WNX** | Hardcoded immutable consensus limit |
| **Minimum Unit** | **0.00000001 WNX** | Fractional divisibility (8 decimal precision, Satoshi equivalent) |
| **Difficulty Retargeting** | **LWMA, 30 Blocks** | Per-block, with 180s–360s emergency difficulty decay |

## 2. Subsidy Halving Schedule

The block reward function is deterministic based on block height $H$:

For $H < 1200$ (legacy, 900-second blocks):
$$\text{Reward}(H) = \frac{40.0}{2^{\lfloor (H-1)/125000 \rfloor}}$$

For $H \ge 1200$ (v4.1.0, 90-second blocks) the height is mapped to a legacy-equivalent height so halvings happen at the same moments in time:
$$H_{eq} = 1200 + \left\lfloor \frac{H - 1200}{10} \right\rfloor, \qquad \text{Reward}(H) = \frac{4.0}{2^{\lfloor (H_{eq}-1)/125000 \rfloor}}$$

The first post-fork halving is at block **1,239,210**, then every **1,250,000** blocks. Total PoW emission stays capped at 10,000,000 WNX (12,100,000 WNX max supply).

Following the terminal halving epoch, block subsidies cease, and validator incentives transition entirely to transaction priority fees.

## 3. Proof-of-Work Consensus Verification

For a block candidate to be accepted by consensus nodes, all of the following rules must pass:

1. **Height Consistency:** Block index must equal previous tip index $+ 1$.
2. **Previous Hash Linkage:** `prev_hash` must match the SHA-256 hash of the parent block header.
3. **Deterministic Merkle Root:** Header Merkle root must match the root calculated from pending mempool transactions:
   $$\text{Merkle Root} = \text{SHA256}(\text{Tx}_1 + \text{Tx}_2 + \dots + \text{Tx}_n)$$
4. **Timestamp Verification:**
   - $\text{Timestamp}_{\text{current}} \ge \text{Timestamp}_{\text{parent}} - 60.0$ seconds (monotonically progressive).
   - $\text{Timestamp}_{\text{current}} \le \text{NetworkTime} + 7200.0$ seconds (max future drift bounded to 2 hours).
   - **v4.1.0 ($H \ge 1200$):** $\text{Timestamp}_{\text{current}} > \text{MTP}_{11}$ (median of the previous 11 block timestamps) and $\text{Timestamp}_{\text{current}} \le \text{NetworkTime} + 120$ seconds.
5. **Target Difficulty Satisfaction:**
   $$\text{PowHash} < \text{TargetDifficulty}$$
6. **Reorganization Depth Guard:** Reorganizations deeper than `MAX_REORG_DEPTH = 10` are rejected unconditionally to prevent long-range 51% reorganization attacks.

### Phase 1 (blocks #1,125 – #1,199): 15-minute LWMA
The legacy rule only scales the target by the last 8 blocks' average, so with today's hashrate it settled near 5–6 minutes instead of 15. From block **#1,125** the same integer-only LWMA (30 blocks) holds a **900 s** average. Rewards stay at 40 WNX. The target starts easing after 30 minutes, doubles every 150 s, and reaches minimum difficulty at 45 minutes. The median-time-past and +120 s timestamp rules apply from #1,125. At **#1,200** the base target becomes exactly 10× easier and the 90 s phase continues seamlessly.

## 4. v4.1.0 Difficulty Adjustment (blocks $H \ge 1200$)

All arithmetic is integer-only and identical in the Go node (`pkg/consensus/fork_v41.go`) and the Python gateway (`winex_core.py`). The target of a block depends only on chain data and the block's own timestamp, so every post-fork block is verified against its exact target during full replay.

1. **Base target (LWMA, $N = 30$, $T = 90$s).** With $k = \min(N, H - 1200)$ previous post-fork blocks, solve times $st_i = \text{clamp}(\lfloor t_i \rfloor - \lfloor t_{i-1} \rfloor, 1, 540)$ and base targets $B_i$:
   $$B_H = \left\lfloor \frac{\left(\sum_{i=1}^{k} B_i\right) \cdot 2\sum_{i=1}^{k} i \cdot st_i}{k \cdot k(k+1) \cdot T} \right\rfloor$$
   The first post-fork block uses $B_{1200} = \lfloor \text{Target}_{\text{base}} / 30 \rfloor$ (the legacy base target made ten times easier).
2. **Emergency difficulty decay.** With $\Delta = \lfloor t_H \rfloor - \lfloor t_{H-1} \rfloor$:
   - $\Delta \le 180$: required target $= B_H$.
   - $180 < \Delta < 360$: required target $= B_H \cdot 2^{\lceil (\Delta - 180)/30 \rceil}$ (doubles every 30 seconds).
   - $\Delta \ge 360$: required target $= \text{Target}_{\text{cap}}$ (`0000ffff…`), the minimum difficulty.
   The result is always clamped to $\text{Target}_{\text{cap}}$; the block hash must be a real salted SHA-256 PoW hash $\le$ the required target.
3. **Templates and Stratum** compute the target with the current time, and both Stratum servers push a new job as soon as the target becomes at least twice as easy, so miners switch to the lowered target immediately.
