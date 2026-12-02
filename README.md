# WINEX Core (WNX)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Go Version](https://img.shields.io/badge/Go-1.23%2B-00ADD8.svg?logo=go)](https://golang.org)
[![Consensus: PoW](https://img.shields.io/badge/Consensus-SHA--256%20PoW-orange.svg)](#consensus-protocol)
[![Halving Schedule](https://img.shields.io/badge/Halving-1%2C250%2C000%20Blocks-indigo.svg)](#economic-model)
[![Block Time](https://img.shields.io/badge/Block%20Time-90s%20(v4.1.0)-green.svg)](#economic-model)

**WINEX** is an autonomous, decentralized Layer-1 proof-of-work blockchain network engineered for long-term cryptographic scarcity, deterministic block issuance, and sovereign peer-to-peer digital settlement.

---

## Key Highlights

- **Deterministic Issuance:** Predictable mathematical block subsidy emission governed entirely by consensus code.
- **90-Second Blocks (v4.1.0):** From block **#1,200** the network targets a **90-second** block interval with a per-block LWMA difficulty adjustment and a 180s–360s emergency difficulty decay that guarantees the chain never stalls.
- **Predictable Halving Protocol:** **4.0 WNX** per 90-second block (40.0 WNX per 900-second block before the fork — identical emission per hour), halving every **1,250,000 blocks** (~3.56 years).
- **Sub-Satoshi Divisibility:** Minimal transfer granularity down to **0.00000001 WNX** (8 decimal places).
- **Deterministic Salted PoW:** Salted SHA-256 (three SHA-256 invocations, address-bound salt) and per-block LWMA difficulty adjustment with a 180s–360s Emergency Difficulty Decay (Mainnet v4.1.0).
- **Sovereign Non-Custodial Architecture:** BIP-39 deterministic seed phrase derivation, cold AES-256-GCM vault encryption, and zero third-party dependencies.
- **Kernel-Level Memory Hardening:** Proactive RAM zeroization (`purgeSensitiveMemoryLocked`) upon lock and `PR_SET_DUMPABLE=0` anti-ptrace core dump immunity.
- **P2P Mesh Traversal:** Automatic UPnP router mapping and LAN multicast discovery (`239.255.255.250:1900`) for seamless peer connectivity across NAT/firewalls.

---

## System Architecture & How the Node Network Works

WINEX is organized into modular subsystems written in Go, operating as a decentralized peer-to-peer consensus network:

```mermaid
flowchart TD
    subgraph Clients["Users & Miners"]
        W[WINEX Wallet<br/>BIP-39 Vault / ECDSA secp256k1]
        M[WINEX Miner<br/>Salted SHA-256 PoW]
    end

    subgraph NodeEngine["WINEX Core Node (Daemon)"]
        RPC[JSON-RPC 2.0 & REST Engine<br/>/rpc /api/v1/blocks /api/v1/tx]
        MP[Mempool Engine<br/>Non-Reentrant UTXO & Anti-Replay]
        VM[Consensus & Block Validator<br/>Merkle Root + Timestamp + LWMA DAA]
        P2P[P2P Mesh Network<br/>UPnP NAT + Multicast Discovery]
        DB[(State Ledger & Chain Store<br/>Immutable Block DB)]
    end

    subgraph Network["Decentralized Gossip Mesh"]
        Peer1[Remote Peer Node A]
        Peer2[Remote Peer Node B]
        Peer3[Remote Peer Node C]
    end

    W -->|1. Sign & Broadcast Tx| RPC
    RPC -->|2. Validate Signature & Nonce| MP
    M -->|3. Request Block Template| RPC
    RPC -->|4. Serve Candidate Block| M
    M -->|5. Submit Valid Nonce & PoW Hash| RPC
    RPC -->|6. Verify Work & Target| VM
    VM -->|7. Reorg Guard & Commit| DB
    VM -->|8. Gossip New Block| P2P
    P2P <-->|Bidirectional P2P Sync| Peer1 & Peer2 & Peer3
```

### Node Network Mechanics

1. **P2P Mesh Discovery & Synchronization:**
   - Nodes discover peers via UPnP NAT port-mapping, local subnet multicast beaconing, and distributed DNS seeds.
   - Longest-chain consensus is verified upon handshake. Reorganizations are bounded to a maximum depth of 10 blocks (`MAX_REORG_DEPTH = 10`) to eliminate 51% history rewrite attacks.

2. **Transaction Execution & Mempool:**
   - Transactions are digitally signed using standard **ECDSA secp256k1** with RFC 6979 deterministic `k`-values.
   - Nodes verify input balances, deduct transfers down to `0.00000001 WNX`, and check nonce deduplication before admitting transactions into the mempool.

3. **Mining & Difficulty Consensus:**
   - Miners pull candidate block templates containing pending transactions and the parent block hash.
   - Hashing utilizes salted SHA-256 over the canonical header string: `raw = index:prev_hash:merkle_root:miner:timestamp(%.4f):nonce`, `h1 = SHA256(raw)`, `salt = SHA256(miner + raw[0:16])`, `PoW = SHA256(hex(h1) + hex(salt))` (three SHA-256 invocations; reference: `computePowHash` in Go, `compute_pow_hash` in Python).
   - Since v4.1.0 (block #1,200) difficulty recalculates every block with a 30-block LWMA to hold a 90-second average. If no block appears for 180s the target doubles every 30s, and at 360s it drops to the minimum-difficulty floor (`0000ffff…`) — always with real PoW. Timestamps must exceed the median of the last 11 blocks and may be at most 120s in the future.

---

## Technology Stack & Languages

| Component | Technology | Description |
| :--- | :--- | :--- |
| **Core Systems Language** | **Go (Golang 1.23+)** | High-performance compiled language chosen for concurrent goroutines, zero-overhead garbage collection, and native cross-platform compilation. |
| **Consensus Cryptography** | **Salted SHA-256 (3 invocations)** | Salted proof-of-work algorithm engineered for CPU/GPU parallel verification. |
| **Signature Scheme** | **secp256k1 ECDSA** | Industrial-grade elliptic curve cryptography for non-custodial address ownership. |
| **Key Derivation** | **BIP-39 / PBKDF2** | 12-word mnemonic seed generation with cryptographic key stretching (100,000 iterations). |
| **Vault Encryption** | **AES-256-GCM** | Authenticated hardware-accelerated symmetric cipher protecting keystores on disk. |
| **OS Memory Defense** | **Linux `sys_prctl` (PR_SET_DUMPABLE=0)** | Kernel-level protection against `gdb`, `ptrace`, and `/proc/$PID/mem` memory dumping. |
| **Network Protocols** | **TCP / UPnP / JSON-RPC 2.0** | Non-blocking socket communication, automated NAT traversal, and standard RPC interfaces. |

---

## Economic Model & Consensus Parameters

| Metric | Specification |
| :--- | :--- |
| **Consensus Algorithm** | Salted SHA-256 Proof-of-Work (three SHA-256 invocations) |
| **Target Block Interval** | 90 seconds (v4.1.0, from block #1,200; 900 seconds before) |
| **Block Reward** | 4.0 WNX (40.0 WNX per 900s block before #1,200) |
| **Halving Schedule** | Every 1,250,000 blocks (~3.56 years) |
| **Difficulty Adjustment** | Per-block LWMA (30 blocks) + 180s–360s emergency decay |
| **Mineable Subsidy Pool** | **10,000,000 WNX** (issued strictly via PoW mining) |
| **Genesis Ecosystem Vault** | **2,100,000 WNX** (`WNX5B15097CB2203643C472AB992FA9FB1A`) — genesis allocation controlled by the project founder; not locked on-chain |
| **Max Supply Hard Cap** | **12,100,000 WNX** (`GenesisSupplySat + InitialPoolSat`) |
| **Minimum Transfer Unit** | **0.00000001 WNX** (8 decimal places) |
| **Reorganization Guard** | Max Reorg Depth: 10 blocks |

---

## Repository Structure

```
WINEX_Core/
├── cmd/
│   ├── winex-node/         # Standalone Layer-1 P2P node daemon & consensus engine
│   ├── winex-wallet/       # Sovereign desktop wallet with AES-256-GCM cold vault
│   └── winex-miner/        # Dedicated GPU (OpenCL 3.0) & Multi-Core CPU mining engine
├── docs/
│   ├── ARCHITECTURE.md     # Detailed systems architecture & component flows
│   ├── CONSENSUS_SPEC.md   # Mathematical consensus & halving specifications
│   └── RPC_API.md          # Complete JSON-RPC 2.0 & REST API documentation
├── scripts/
│   ├── build_all.sh        # Unified cross-platform builder
│   ├── build_node.sh       # Node compiler
│   ├── build_wallet.sh     # Desktop wallet compiler
│   ├── build_miner.sh      # OpenCL/CPU miner compiler
│   └── build_windows.bat   # Windows native build script
├── go.work                 # Multi-module Go workspace
├── LICENSE                 # Standard MIT open-source license
├── SECURITY.md             # Responsible disclosure & vulnerability policy
└── CONTRIBUTING.md         # Contribution guidelines & code standards
```

---

## Quick Start: Building From Source

### Prerequisites
- **Go 1.23+** installed (`go version`).
- **OpenCL headers & drivers** (optional, required only for native GPU OpenCL mining).
- **Git**

### 1. Clone & Build All Components
```bash
git clone https://github.com/WinexCoin/winex-core.git
cd winex-core

# Make compilation scripts executable
chmod +x scripts/*.sh

# Build all binaries (Node, Wallet, Miner)
./scripts/build_all.sh
```
All compiled executables will be placed in the `bin/` directory.

---

## Running WINEX Components

### 1. Launching the Layer-1 Node (`winex-node`)
Run a sovereign full node daemon:
```bash
./bin/winex-node
```
Options:
- `--host <ip>` : Address to bind to (default: `127.0.0.1`, use `0.0.0.0` for public validator relays).
- `--port <port>` : HTTP and RPC listen port (default: `8081`).
- `--daemon` : Run in headless background daemon mode.

Verify node status via JSON-RPC:
```bash
curl -s -X POST http://127.0.0.1:8081/rpc \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"getinfo","params":[],"id":1}'
```

### 2. Launching the Desktop Wallet (`winex-wallet`)
Start the sovereign desktop wallet:
```bash
./bin/winex-wallet
```
- Automatically generates a BIP-39 12-word seed phrase or imports an existing vault.
- Encrypts keys in memory and on disk using AES-256-GCM with PBKDF2 (100,000 rounds).
- Provides instant transaction signing and multi-account HD balance management.
- Zeroizes sensitive keys in memory immediately upon vault lock.

### 3. Launching the Dedicated Miner (`winex-miner`)
Connect to the decentralized mesh and mine blocks:
```bash
# CPU Mining (Automatic worker optimization)
./bin/winex-miner --device=cpu --intensity=3

# Dedicated OpenCL GPU Mining
./bin/winex-miner --device=gpu --intensity=5
```
Options:
- `--device <gpu|cpu>` : Hardware execution device.
- `--intensity <1-5>` : Compute intensity profile (1=Eco, 3=Optimal, 5=Max).
- `--threads <n>` : Number of CPU worker goroutines (defaults to all CPU cores).
- `--node <url>` : Connect to a specific local or remote validator node.

---

## Security & Auditing

The WINEX Core codebase has been engineered with the following security measures. No independent third-party audit report has been published.
- **Constant-Time Verification:** Public key comparisons and CSRF tokens employ `crypto/subtle.ConstantTimeCompare` to eliminate timing side-channel attacks.
- **SSRF Defense:** Peer discovery rigorously validates all peer addresses, blocking IPv4/IPv6 private subnets (RFC 1918), loopback, link-local, and internal domain patterns.
- **Mempool Replay Guard:** Digital signatures are registered in deduplication stores to strictly prevent transaction replay.
- **Memory Zeroization:** Sensitive cryptographic keys and seed phrases are purged with `zeroBytes()` and `zeroString()` upon lock, accompanied by garbage collection and OS memory return.
- **Strict Input Limiting:** All HTTP body decoders utilize `http.MaxBytesReader` to defend against denial-of-service memory exhaustion.

For vulnerability reports, review our [Security Policy](SECURITY.md) or contact `support@winexcoin.com`.

---

## Verified Channels & Community

- **Official Web Portal:** [https://winexcoin.com](https://winexcoin.com)
- **Blockchain Explorer:** [https://winexcoin.com/explorer](https://winexcoin.com/explorer)
- **Official X (Twitter):** [@winex_core](https://x.com/winex_core)
- **Official Discord Community:** [https://discord.gg/fg8Xbz9tf6](https://discord.gg/fg8Xbz9tf6)
- **Technical Whitepaper:** [WINEX Whitepaper v2.0](docs/WINEX_Whitepaper.md)
- **Official Contact:** `founder@winexcoin.com` / `support@winexcoin.com`

---

## License

WINEX Core is released under the permissive [MIT License](LICENSE).
Copyright (c) 2026 WINEX Core Contributors & Foundation.
