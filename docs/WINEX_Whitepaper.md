# WINEX (WNX): A Peer-to-Peer Sovereign Electronic Cash System
## Layer-1 Proof-of-Work Protocol Specification & Economic Whitepaper
**Document Version:** 2.1.0 (Mainnet v4.1.0 Edition)  
**Protocol Version:** Mainnet v4.1.0 (hard fork at block #1,200)  
**Publication Date:** October 2026 (Revised November 2026)  
**Protocol Standard:** Native Layer-1 Proof-of-Work Blockchain  
**Chain Identifier:** `WINEX-MAINNET-1`  
**Official Repository:** [https://github.com/WinexCoin/winex-core](https://github.com/WinexCoin/winex-core)  
**Genesis Block Hash:** `00003789c9e082b2310f3212f4af4aa6daded8d3e8861285ea6c74fd37cfd1a4`  
**Lead Protocol Contact:** `founder@winexcoin.com`  

---

## Executive Summary

WINEX (WNX) is an autonomous, decentralized Layer-1 Proof-of-Work (PoW) cryptocurrency protocol engineered to deliver mathematically scarce, non-custodial electronic cash without reliance on centralized validator cartels, fractional-reserve intermediaries, or opaque staking locks. Operating on a double-pass SHA-256 consensus algorithm, WINEX enforces a strictly capped monetary hard cap of **12,100,000 WNX** divided into **10,000,000 WNX** distributed exclusively via competitive Proof-of-Work block mining over an approximate 35-year horizon, and **2,100,000 WNX** allocated transparently at the Genesis block to the on-chain Genesis Ecosystem, Liquidity, and Infrastructure Reserve.

WINEX combines the battle-tested economic principles of Satoshi Nakamoto's PoW architecture with modern decentralized systems engineering: a 90-second target block interval (v4.1.0, from block #1,200) with a per-block LWMA difficulty adjustment and a 180s–360s Emergency Difficulty Decay, client-side SECP256k1 elliptic curve signatures with low-S canonical ECDSA verification, an embedded peer-to-peer node daemon inside all desktop client distributions, and a complete Bitcoin-compatible JSON-RPC 2.0 hot-wallet engine engineered specifically for seamless centralized exchange (CEX) and mining pool integration.

---

## 1. Abstract & Core Vision

Contemporary blockchain ecosystems have increasingly diverged from the fundamental thesis of sovereign digital cash. Proof-of-Stake (PoS) networks re-introduce traditional financial feudalism, concentrating governance and block-producing authority among institutional capital allocators, venture capital syndicates, and centralized exchange staking pools. These architectures suffer from the "Nothing at Stake" vulnerability, subjective slashing risks, systemic censorship compliance, and irreversible regulatory capture.

WINEX rejects Proof-of-Stake and permissioned validation models in favor of objective, thermodynamic Proof-of-Work. The state of the WINEX ledger is anchored entirely in computational energy expended through SHA-256 hashing. Anyone possessing computing hardware can validate blocks, verify state transitions, and participate in peer-to-peer settlement without seeking permission from any entity.

### 1.1 Fundamental Design Pillars
1. **Thermodynamic Security:** Consensus state transitions require real-world energy expenditure, ensuring mathematical immutability and resistance to political or arbitrary state alteration.
2. **Absolute Supply Scarcity:** A permanent hard cap of 12,100,000 WNX hardcoded into the consensus engine with zero inflation mechanisms beyond the deterministic mining curve.
3. **Transparent On-Chain Reserve:** Full on-chain disclosure of the Genesis Ecosystem Vault (2.1M WNX), a founder-controlled allocation. The reserve is not locked on-chain and its use depends on the project founder.
4. **Non-Custodial Privacy by Design:** Complete absence of behavioral tracking, KYC requirements, or server-side telemetry across all official node, miner, and wallet distributions.
5. **Exchange & Pool Interoperability:** Native adherence to Bitcoin Core JSON-RPC standards, allowing automated integration with institutional exchanges, custody providers, and stratum mining software.

---

## 2. Network Architecture & Node Topology

The WINEX network is an asynchronous, decentralized peer-to-peer (P2P) mesh network consisting of independent full validation nodes running cross-platform Go and Python daemon implementations.

```
                           ┌──────────────────────────────────────────────┐
                           │         WINEX Sovereign P2P Network          │
                           └──────────────────────┬───────────────────────┘
                                                  │
                 ┌────────────────────────────────┴────────────────────────────────┐
                 │                                                                 │
      ┌──────────▼──────────┐                                           ┌──────────▼──────────┐
      │  Autonomous Node    │◄────────── P2P Gossip Relay ─────────────►│  Global Public Seed │
      │  (127.0.0.1:8081)   │      Blocks & Mempool Transactions        │  (winexcoin.com)    │
      └──────────▲──────────┘                                           └─────────────────────┘
                 │
                 │ IPC / JSON-RPC 2.0 (Port 8081)
                 │
      ┌──────────┴──────────┐
      │   Desktop Clients   │
      │  • WINEX Wallet     │
      │  • WINEX Miner      │
      └─────────────────────┘
```

### 2.1 Dual-Layer Node Architecture
WINEX operates on a two-tier network interface model:
* **Consensus & P2P Daemon Layer (Port `8081`):** The core Go validation daemon (`winex-node`) listens locally on `127.0.0.1:8081` (or publicly on `0.0.0.0:8081` for public relay seed nodes). This service handles peer discovery, mempool management, block validation, consensus rule verification, and Bitcoin-compatible JSON-RPC execution.
* **Public Gateway & Explorer Layer (Port `8080` / `443`):** The public web infrastructure (`https://winexcoin.com`) provides cryptographic block exploration, supply verification endpoints (`/api/circulating_supply`, `/api/supply/max/plain`), real-time telemetry, and HTTPS bootstrap relaying.

### 2.2 Embedded Node Mesh Topology
A primary failure mode of altcoin networks is dependence on centralized third-party RPC providers (e.g., Infura, Alchemy). In the WINEX ecosystem, every official desktop executable distribution (`WINEX_Wallet`, `WINEX_Miner`) bundles an autonomous background full node. Upon client launch, the executable automatically initializes the embedded node daemon, synchronizes with available network peers, and queries local consensus state over loopback IPC. This ensures that every active wallet and miner reinforces the decentralized relay mesh.

### 2.3 Decentralized NAT Traversal & Auto-Discovery
To ensure maximum decentralization and prevent network partitioning behind residential routers and enterprise firewalls, `winex-node` implements:
* **Autonomous UPnP Port Forwarding:** Automatically negotiates port `8081` mapping on IGD-compatible UPnP routers without requiring manual network configuration.
* **LAN Multicast Auto-Discovery:** Emits and listens for UDP broadcast discovery beacons across local subnets, enabling instant peer synchronization between miners on the same local area network.
* **HTTPS Seed Bootstrapping:** Resolves hardcoded initial bootstrap seed relays (`https://winexcoin.com`) over TLS to fetch active peer lists during cold-start bootstrapping.

### 2.4 Blockchain Reorganization Protection
To protect nodes and cryptocurrency exchanges from deep chain reorganization attacks (e.g., from transient hashrate burst allocations or malicious eclipse attacks), the WINEX consensus engine enforces a strict reorganization guard:
$$\text{MaxReorgDepth} = 10 \text{ blocks}$$
If an incoming alternative chain branch diverges from the local active chain at a block height older than 10 blocks from the current tip, the daemon unconditionally rejects the competing chain, preventing historical rewrites and ensuring finality for confirmed deposits.

---

## 3. Consensus Engine & Proof-of-Work Cryptography

WINEX achieves Nakamoto consensus through salted SHA-256 Proof-of-Work. The hash is computed over the canonical header string `index:prev_hash:merkle_root:miner:timestamp:nonce` (timestamp formatted with 4 decimals):
$$h_1 = \text{SHA-256}(\text{raw}), \quad s = \text{SHA-256}(\text{Miner} \,\|\, \text{raw}[0{:}16]), \quad \text{Hash} = \text{SHA-256}(\text{hex}(h_1) \,\|\, \text{hex}(s))$$
This is three SHA-256 invocations, not a plain double SHA-256 as used by Bitcoin.

### 3.1 Block Header Data Structure
A candidate block header consists of seven deterministic fields concatenated into a canonical serialized payload:

| Field | Type | Description |
| :--- | :--- | :--- |
| `Index` | `int64` | Monotonically incrementing block height ($h = 0, 1, 2, \dots$) |
| `PrevHash` | `string` (64 hex) | Cryptographic PoW hash of the immediate parent block |
| `MerkleRoot` | `string` (64 hex) | Merkle tree root hash computed from all committed transactions |
| `Miner` | `string` (35 chars) | Canonical `WNX...` address entitled to the block coinbase subsidy |
| `Timestamp` | `float64` | UNIX epoch timestamp (serialized with 4 decimal places) |
| `Difficulty` | `int` | Current difficulty metric (target leading zero threshold) |
| `Nonce` | `int64` | 64-bit cryptographic arbitrary nonce iterated by miners |

### 3.2 Proof-of-Work Verification Condition
A candidate block is mathematically valid if and only if the numerical integer value of its computed salted SHA-256 PoW hash is strictly less than the numerical target threshold:
$$\text{BigInt}(\text{Hash}) < \text{BigInt}(\text{Target})$$
The baseline default network difficulty requires a hash prefix containing a minimum of 6 leading hexadecimal zeroes (`000000...`), representing an astronomical computational commitment of approximately $2^{24}$ hashes per candidate block under baseline difficulty.

### 3.3 Timestamp Validation Rules
To prevent malicious miners from gaming difficulty retargeting windows via time-warp attacks, the consensus engine enforces strict timestamp bounds:
1. **Parent-Child Monotonicity:** A new block's timestamp must not be older than its parent block's timestamp minus a 60-second drift tolerance:
   $$T_{\text{block}} \ge T_{\text{prev}} - 60.0$$
2. **Future Drift Ceiling:** A block's timestamp must not exceed the validating node's local system clock by more than two hours (7,200 seconds):
   $$T_{\text{block}} \le T_{\text{local}} + 7200.0$$
3. **Mainnet v4.1.0 (blocks #1,200 and later):** the timestamp must be greater than the median of the previous 11 block timestamps (median-time-past) and at most 120 seconds ahead of the validating node's clock:
   $$\text{MTP}_{11} < T_{\text{block}} \le T_{\text{local}} + 120.0$$
   These bounds stop miners from faking elapsed time to trigger the emergency difficulty decay (section 4.4).

---

## 4. Dynamic Difficulty Retargeting & Security Model

Since the **v4.1.0 hard fork (block #1,200)** WINEX targets a block cadence of **90 seconds**. Blocks #1–#1,199 were produced under the original **900-second** rules described in sections 4.1–4.2, which remain in force for validating that history. Section 4.4 specifies the current algorithm.

### 4.1 Legacy Retargeting Mechanism (blocks #1–#1,199)
Rather than Bitcoin's fixed 2,016-block step retargeting (which is susceptible to chain halts if significant hashrate suddenly leaves), WINEX employs continuous sliding-window velocity tracking.

The consensus engine evaluates the actual observed time elapsed across recent block intervals:
$$\Delta t_i = T_i - T_{i-1}$$
$$\overline{\Delta t} = \frac{1}{N} \sum_{i=1}^N \Delta t_i$$
$$\text{Velocity Ratio} = \text{clamp}\left(\frac{\overline{\Delta t}}{900.0}, 0.01, 100.0\right)$$

### 4.2 Legacy Emergency Difficulty Adjustment (blocks #1–#1,199)
In young Proof-of-Work networks, sudden hashrate migration (for example, when large GPU miners disconnect or switch pools) can cause severe block discovery delays. WINEX incorporates an on-chain Emergency Difficulty Adjustment algorithm:

If the real-time elapsed duration since the previous block ($t_{\text{now}} - T_{\text{last}}$) exceeds the 900-second target, the retargeting engine applies an emergency dampening factor:
$$\text{ExtraPeriods} = \frac{(t_{\text{now}} - T_{\text{last}}) - 900}{900}$$
$$\text{EDA Factor} = \min\left(100.0, \, 1.0 + (\text{ExtraPeriods} \times 3.0)\right)$$
$$\text{Target}_{\text{adjusted}} = \min\left(\text{Target}_{\text{cap}}, \, \text{Target}_{\text{base}} \times \text{Velocity Ratio} \times \text{EDA Factor}\right)$$

### 4.3 Target Ceiling Guard (Maximum Target Cap)
To prevent adversarial miners from manipulating difficulty down to trivial zero-work levels, the protocol enforces an immutable numerical target ceiling:
$$\text{Target}_{\text{cap}} = \texttt{0x0000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff}$$
Under no circumstances can the target exceed $\text{Target}_{\text{cap}}$. Every valid block produced on the WINEX mainnet is mathematically guaranteed to exhibit at least 4 leading hexadecimal zeroes of verified Proof-of-Work.

### 4.4 v4.1.0: 90-Second Blocks, LWMA Retargeting & Emergency Difficulty Decay
From block **#1,200** every block is retargeted individually with a **Linearly Weighted Moving Average (LWMA)** over the last **30** blocks, aiming at a **90-second** average. Recent solve times carry the most weight, so the network re-locks onto 90 seconds within a few blocks after hashrate joins or leaves. Solve times are clamped to $[1, 540]$ seconds, and all arithmetic is integer-only so the Go node and the Python gateway compute bit-identical targets.

To guarantee the chain never stalls, the required target eases with the block's own timestamp:
- up to **180 s** after the parent: the LWMA target applies;
- between **180 s and 360 s**: the target doubles every 30 seconds;
- from **360 s**: the target is the minimum-difficulty floor $\text{Target}_{\text{cap}}$, which any active CPU/GPU miner meets almost immediately.

Every block still needs a real salted SHA-256 Proof-of-Work hash meeting its target; nothing is bypassed. To stop miners from faking elapsed time, a block timestamp must be greater than the median of the previous 11 timestamps and at most **120 s** ahead of network time. Block templates and Stratum jobs are recomputed as time passes, and miners receive a new job as soon as the target becomes at least twice as easy.

---

## 5. Monetary Policy, Halving Schedule & Transparent Supply Allocation

The monetary economics of WINEX are strictly deterministic, disinflationary, and hard-coded into the protocol's consensus verification rules.

### 5.1 Absolute Maximum Hard Cap
$$\text{Max Supply Hard Cap} = 12,100,000.00000000 \text{ WNX}$$
$$\text{Max Supply in Base Satoshis} = 1,210,000,000,000,000 \text{ Satoshis}$$
The smallest fractional unit of WINEX is the Satoshi, equivalent to $10^{-8}$ WNX ($0.00000001\text{ WNX}$).

### 5.2 Supply Breakdown & Allocation Architecture

The total hard cap of 12.1M WNX is composed of two distinct, transparent on-chain pools:

| Allocation Category | Amount (WNX) | Percentage | Distribution Method | On-Chain Verifiability |
| :--- | :--- | :--- | :--- | :--- |
| **Proof-of-Work Mining Pool** | **10,000,000 WNX** | **82.64%** | Mined via SHA-256 PoW over ~35 years | Issued to miners via block coinbase rewards |
| **Genesis Ecosystem & Liquidity Vault** | **2,100,000 WNX** | **17.36%** | On-chain genesis block reservation | `WNX5B15097CB2203643C472AB992FA9FB1A` |
| **Total Finite Hard Cap** | **12,100,000 WNX** | **100.00%** | Hardcoded immutable consensus constraint | Verified across Go and Python node consensus |

```
                              WINEX TOTAL SUPPLY: 12,100,000 WNX
   ┌───────────────────────────────────────────────────────────────┬──────────────────────┐
   │             PoW Public Mining Pool: 10,000,000 WNX            │ Genesis Vault: 2.1M  │
   │                           (82.64%)                            │       (17.36%)       │
   │  • 100% Mined via SHA-256 Proof of Work                       │ • CEX Listing Grants │
   │  • 4 WNX / 90s block, halving every 1,250,000 blocks          │ • Market Liquidity   │
   │  • Distributed permissionlessly to global miners              │ • Stratum Pools & Dev│
   └───────────────────────────────────────────────────────────────┴──────────────────────┘
```

### 5.3 On-Chain Genesis Vault Charter & Purpose
Unlike predatory projects that disguise developer allocations behind complex token locks or misleading "zero pre-mine" marketing claims, WINEX openly and transparently documents its **2,100,000 WNX Genesis Allocation**.

The Genesis Vault was created in Block 0 and assigned to the following Genesis Reserve address, **which is controlled by the project founder** (this is a founder-controlled allocation, i.e. a pre-mine of 2,100,000 WNX, not a community-controlled or time-locked fund):
$$\textbf{Genesis Vault Address: } \texttt{WNX5B15097CB2203643C472AB992FA9FB1A}$$

#### Mandated Utilization of Genesis Reserve:
1. **Centralized Exchange (CEX) Integration & Listing Fees:** Funding mandatory technical integration fees, security audits, and infrastructure deposits for listing on major exchanges (NonKYC, Xeggex, TradeOgre, MEXC, Gate.io).
2. **Order-Book Liquidity Bootstrapping:** Providing market-making liquidity for primary trading pairs (`WNX/USDT`, `WNX/BTC`, `WNX/LTC`) to ensure deep order books and minimal slippage for miners and users.
3. **Mining Pool & Stratum Incentives:** Subsidizing the establishment of independent, distributed public stratum mining pools (Rplant, Woolypooly, MiningPoolStats) to decentralize global hashrate.
4. **Core Infrastructure & Engineering Grants:** Supporting long-term development of full-node software, hardware wallet firmware integrations, mobile SPV clients, and public block explorer hosting.

### 5.4 Block Subsidy Emission & Halving Schedule
The PoW emission pool of 10,000,000 WNX was distributed at **40.0000 WNX** per 900-second block until block #1,199. From the v4.1.0 fork (block #1,200) the subsidy is **4.0000 WNX** per 90-second block — the same emission per hour — and halves every **1,250,000 blocks** (~3.56 years). Post-fork heights are mapped to a legacy-equivalent height so halvings fall at exactly the same points in time as the original schedule:
$$h_{eq} = 1200 + \left\lfloor \frac{h - 1200}{10} \right\rfloor, \qquad \text{Subsidy}(h \ge 1200) = 4.0000 \times \left(\frac{1}{2}\right)^{\left\lfloor \frac{h_{eq} - 1}{125000} \right\rfloor}$$

```
   Block Reward (WNX per 90s block; emission per hour shown relative to Epoch 0)
     4 ┼───────────────────────┐
       │                       │  Epoch 0: 4 WNX (5.0M WNX mined)
     2 ┼                       └───────────────────┐
       │                                           │  Epoch 1: 2 WNX (2.5M WNX mined)
     1 ┼                                           └───────────────────┐
       │                                                               │  Epoch 2: 1 WNX
   0.5 ┼                                                               └───────────────
     0 ┼───────────────────────┬───────────────────┬───────────────────┬───────────────►
       0                 1,239,210           2,489,210           3,739,210       Blocks
```

#### Detailed Halving Epoch Table:

| Epoch | Block Range | Reward / Block | Total Mined in Epoch | Cumulative PoW Mined | Approx. Calendar Years |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **0** | $0 - 1,239,209$ | $40\text{ WNX} \to 4.0000\text{ WNX}^{*}$ | $5,000,000\text{ WNX}$ | $5,000,000\text{ WNX}$ ($50.00\%$) | Years $0.0 - 3.56$ |
| **1** | $1,239,210 - 2,489,209$ | $2.0000\text{ WNX}$ | $2,500,000\text{ WNX}$ | $7,500,000\text{ WNX}$ ($75.00\%$) | Years $3.56 - 7.13$ |
| **2** | $2,489,210 - 3,739,209$ | $1.0000\text{ WNX}$ | $1,250,000\text{ WNX}$ | $8,750,000\text{ WNX}$ ($87.50\%$) | Years $7.13 - 10.69$ |
| **3** | $3,739,210 - 4,989,209$ | $0.5000\text{ WNX}$ | $625,000\text{ WNX}$ | $9,375,000\text{ WNX}$ ($93.75\%$) | Years $10.69 - 14.25$ |
| **4** | $4,989,210 - 6,239,209$ | $0.2500\text{ WNX}$ | $312,500\text{ WNX}$ | $9,687,500\text{ WNX}$ ($96.88\%$) | Years $14.25 - 17.82$ |
| **5** | $6,239,210 - 7,489,209$ | $0.1250\text{ WNX}$ | $156,250\text{ WNX}$ | $9,843,750\text{ WNX}$ ($98.44\%$) | Years $17.82 - 21.38$ |
| **6** | $7,489,210 - 8,739,209$ | $0.0625\text{ WNX}$ | $78,125\text{ WNX}$ | $9,921,875\text{ WNX}$ ($99.22\%$) | Years $21.38 - 24.94$ |
| **7** | $8,739,210 - 9,989,209$ | $0.03125\text{ WNX}$ | $39,062.5\text{ WNX}$ | $9,960,937.5\text{ WNX}$ ($99.61\%$) | Years $24.94 - 28.51$ |
| **8** | $9,989,210 - 11,239,209$ | $0.015625\text{ WNX}$ | $19,531.25\text{ WNX}$ | $9,980,468.75\text{ WNX}$ ($99.80\%$) | Years $28.51 - 32.07$ |
| **9+**| $\ge 11,239,210$ | Continuously Halves | Remaining Pool | $\to 10,000,000\text{ WNX}$ ($100.00\%$) | ~Year $35.6+$ |

$^{*}$ 40 WNX per 900-second block for blocks #1–#1,199, then 4 WNX per 90-second block from the v4.1.0 fork; Epoch 0 still emits exactly 5,000,000 WNX ($1,199 \times 40 + 1,238,010 \times 4$).

Once the 10,000,000 WNX PoW mining pool is completely exhausted, the block subsidy cleanly drops to zero ($\text{Subsidy} = 0$), and network validators will be incentivized exclusively via transaction fees voluntarily attached by transaction senders.

---

## 6. Cryptography, Key Derivation & Non-Custodial Privacy

Security in the WINEX protocol relies exclusively on proven, peer-reviewed cryptographic primitives.

### 6.1 Cryptographic Primitives
* **Elliptic Curve:** SECP256k1 ($y^2 = x^3 + 7 \pmod p$), identical to Bitcoin.
* **Digital Signatures:** Canonical ECDSA with Low-S value enforcement (BIP-62 / BIP-146 standard) to prevent transaction malleability.
* **Hashing Algorithms:** NIST SHA-256 (`FIPS 180-4`) and RIPEMD-160.
* **Keystore Encryption:** AES-256-GCM authenticated cipher with Argon2id / PBKDF2 key stretching.

### 6.2 Address Derivation Specification
WINEX addresses are generated entirely client-side through deterministic cryptographic hashing:
1. Generate private key $k \in [1, n-1]$ using hardware CSPRNG entropy (`crypto/rand`).
2. Compute public key $K = k \times G$ on the SECP256k1 curve.
3. Compute compressed public key bytes $K_{\text{comp}}$ (33 bytes: prefix `0x02` or `0x03` + 32-byte $X$ coordinate).
4. Compute intermediate hash:
   $$H_1 = \text{SHA-256}(K_{\text{comp}})$$
5. Derive public address hash:
   $$H_2 = \text{RIPEMD-160}(H_1) \quad (\text{160 bits / 20 bytes})$$
6. Encode $H_2$ in uppercase hexadecimal (40 hex chars) or prefix with `WNX` + 32 uppercase hexadecimal characters:
   $$\text{Address} = \texttt{"WNX"} + \text{HexUpper}(H_2[0:16])$$
   $$\text{Total Address Length} = 35\text{ characters}$$
7. The address is strictly validated by the regex: `^WNX[0-9A-F]{32}$`.

### 6.3 Canonical Transaction Signing Payload
To prevent cross-chain replay attacks and transaction manipulation, every transaction signs a canonical payload including the unique network Chain ID (`WINEX-MAINNET-1`):
$$\text{Msg} = \text{ChainID} \,\|\, \text{Sender} \,\|\, \text{Recipient} \,\|\, \text{AmountSat} \,\|\, \text{FeeSat} \,\|\, \text{Nonce} \,\|\, \text{Timestamp}$$
$$\text{Signature} = \text{ECDSA-Sign}(k, \, \text{SHA-256}(\text{Msg}))$$
The transaction ID is deterministically derived as:
$$\text{TxID} = \text{SHA-256}(\text{Msg})$$

### 6.4 Privacy by Design & GDPR/KVKK Compliance
In strict alignment with Regulation (EU) 2016/679 (GDPR) and international data protection frameworks (KVKK), the WINEX protocol enforces radical data minimization:
* **Zero Personally Identifiable Information (PII):** The protocol has no user accounts, email requirements, phone numbers, or identity verifications.
* **Zero Telemetry & Tracking:** Official wallet and miner binaries contain zero analytics beacons, error-reporting telemetry, tracking cookies, or third-party SDKs.
* **Pseudonymous On-Chain Ledger:** All records broadcast to the network consist solely of cryptographic addresses and numerical amounts voluntarily transmitted by participants.

---

## 7. Exchange & Mining Pool Integration Standards (JSON-RPC 2.0 & Stratum)

To ensure zero-friction listing on cryptocurrency exchanges and compatibility with mining pool infrastructure, the WINEX daemon (`winex-node`) implements standard Bitcoin Core JSON-RPC 2.0 and Stratum interfaces.

### 7.1 Standard Centralized Exchange (CEX) Hot-Wallet RPC Suite
Exchanges interface with the WINEX daemon over HTTP JSON-RPC 2.0 on port `8081` (default path: `/rpc` or `/api/rpc`):

```json
{"jsonrpc": "2.0", "method": "METHOD_NAME", "params": [...], "id": 1}
```

#### Core Exchange Methods:
* `getnewaddress [label]`: Generates a new SECP256k1 keypair, stores it securely in `node_wallet.json`, and returns the canonical `WNX...` deposit address.
* `getreceivedbyaddress <address> [minconf=1]`: Returns the total amount received by a designated deposit address filtered by minimum confirmation depth.
* `getbalance [address]`: Returns the spendable balance of the wallet or a designated address.
* `sendtoaddress <address> <amount> [fee] [comment]`: Automatically selects an available address with sufficient spendable funds, constructs a canonical transaction, signs with the local SECP256k1 private key, broadcasts to mempool, and returns `tx_id`.
* `sendfrom <from_address> <to_address> <amount> [fee]`: Transfers funds specifically from a designated account address.
* `listtransactions [address] [limit=50]`: Returns chronological transaction history including status (`confirmed` / `unconfirmed`), confirmations, amounts, and fees.
* `gettransaction <tx_id>` / `getrawtransaction <tx_id>`: Fetches full transaction details and confirmation status.
* `validateaddress <address>`: Validates address format and indicates whether the address belongs to the node wallet (`ismine: true/false`).
* `getblockcount`: Returns current blockchain height.
* `getblock <hash_or_height>`: Returns block header and contained transaction details.

### 7.2 Mining Pool Architecture & Stratum Compatibility
For solo and cooperative mining pools, the WINEX engine provides:
* `getmininginfo`: Returns current network height, difficulty, target prefix, multiplier, block reward (4.0 WNX since v4.1.0), and pool remaining.
* **Live target refresh (v4.1.0):** templates are recomputed with the current time, and the Stratum servers push a new job as soon as the target becomes at least twice as easy (every 30 s after 180 s without a block, and at the 360 s floor).
* `getblocktemplate`: Constructs block candidate headers for miners to iterate nonces against.
* `submitblock`: Submits a solved Proof-of-Work block candidate for instant consensus verification and broadcast.
* **Stratum Mining Daemon:** An independent high-performance Python/Go stratum bridge (`winex_stratum.py`) accepts worker connections over TCP, distributes mining jobs, verifies shares, and assembles coinbase reward blocks.

---

## 8. Decentralized Protocol Governance

WINEX rejects foundation-governed token models, developer vetoes, and administrative upgrade keys.

### 8.1 Nakamoto Consensus Governance
Protocol governance is decentralized and governed by Nakamoto consensus:
* **Node Operator Sovereignty:** Every node operator decides voluntarily which software version and consensus rules to run.
* **Miner Voting via Proof-of-Work:** Major protocol modifications (soft forks or hard forks) require community coordination, signaling through block header version bits, and broad miner consensus.
* **Zero Backdoors / Zero Freezes:** No developer, team member, or government entity possesses the technical capability to freeze balances, censor valid signed transactions, confiscate tokens, or alter the 12,100,000 WNX hard cap.

### 8.2 Open-Source Licensing
All WINEX Core software—including the consensus engine, node daemon, wallet software, GPU/CPU miners, and documentation—is licensed under the permissive **MIT License**, guaranteeing complete freedom for anyone to inspect, modify, fork, and distribute the software without restriction.

---

## 9. Official Ecosystem Resources & Verification Endpoints

| Resource | Official URL / Identifier |
| :--- | :--- |
| **Official Website** | [https://winexcoin.com](https://winexcoin.com) |
| **Public Block Explorer** | [https://winexcoin.com/explorer](https://winexcoin.com/explorer) |
| **Technical Whitepaper** | [https://winexcoin.com/whitepaper](https://winexcoin.com/whitepaper) |
| **Client Downloads & Suites** | [https://winexcoin.com/download](https://winexcoin.com/download) |
| **Open-Source GitHub** | [https://github.com/WinexCoin/winex-core](https://github.com/WinexCoin/winex-core) |
| **GitHub Releases (Binaries)** | [https://github.com/WinexCoin/winex-core/releases](https://github.com/WinexCoin/winex-core/releases) |
| **Official Contact** | `founder@winexcoin.com` |
| **Official X (Twitter)** | [https://x.com/winex_core](https://x.com/winex_core) (`@winex_core`) |
| **Official Discord** | [https://discord.gg/fg8Xbz9tf6](https://discord.gg/fg8Xbz9tf6) |
| **Genesis Vault Address** | `WNX5B15097CB2203643C472AB992FA9FB1A` |
| **Circulating Supply API** | `https://winexcoin.com/api/circulating_supply` |
| **Max Supply API (Plain Text)** | `https://winexcoin.com/api/supply/max/plain` |
| **Total Supply API (Plain Text)** | `https://winexcoin.com/api/supply/total/plain` |
| **JSON-RPC Endpoint** | `https://winexcoin.com/rpc` (Port 8080/8081) |

---

## 10. Conclusion

WINEX (WNX) establishes a robust, institutionally verifiable, and mathematically sound Layer-1 Proof-of-Work protocol. By combining a transparent 12,100,000 WNX maximum hard cap, a deterministic 35-year mining halving curve, an on-chain Genesis reserve dedicated to liquidity and exchange infrastructure, an embedded peer-to-peer node mesh, and a Bitcoin-compatible JSON-RPC 2.0 hot-wallet engine, WINEX provides a sovereign, censorship-resistant digital cash system designed for long-term survival, compliance transparency, and decentralized utility.
