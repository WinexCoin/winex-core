# WINEX (WNX) Exchange Integration & Hot-Wallet Setup Guide

This guide describes how to deploy `winex-node` as a production Layer-1 hot-wallet daemon for centralized exchanges (e.g., Coinstore).

## 1. Security & Network Configuration

### Required Environment Variables
`winex-node` requires HTTP Basic Authentication for all JSON-RPC 2.0 calls when `WINEX_RPC_USER` and `WINEX_RPC_PASS` are set:

```bash
export WINEX_RPC_USER="your_strong_rpc_username"
export WINEX_RPC_PASS="your_strong_rpc_password_min_32_chars"
```

### Firewall & Port Binding
- **JSON-RPC 2.0 Port (`8081`):** Bind to `127.0.0.1` (default) or an internal VPC IP only. **Never expose port `8081` to the public internet.**
- **P2P Sync:** The node syncs from the official seed (`https://winexcoin.com` or `http://130.61.60.162:8080`) over outbound HTTP/HTTPS.

## 2. Running the Daemon

```bash
./winex-node \
  -host 127.0.0.1 \
  -port 8081 \
  -sync-peer https://winexcoin.com \
  -sync-interval 30s \
  -daemon
```

Ledger and wallet state are stored atomically in `~/.winex/chain.state.json` and `~/.winex/node_wallet.json`.

## 3. Supported Bitcoin-Compatible JSON-RPC 2.0 Methods

Endpoint: `POST http://127.0.0.1:8081/` (or `/rpc`) with `Content-Type: application/json` and HTTP Basic Auth.

### Wallet & Address Management
| Method | Params | Description |
| :--- | :--- | :--- |
| `getnewaddress` | `[]` or `["label"]` | Generates a new SECP256k1 `WNX...` deposit address. |
| `validateaddress` | `["WNX..."]` | Validates address format (`{"isvalid": true/false}`). |
| `getbalance` | `[]` or `["WNX..."]` | Returns confirmed balance (8-decimal WNX float). |
| `getunconfirmedbalance` | `[]` or `["WNX..."]` | Returns pending mempool balance. |
| `listunspent` | `[]` or `[minconf, maxconf, ["WNX..."]]` | Lists spendable balance entries. |

### Deposits & Withdrawals
| Method | Params | Description |
| :--- | :--- | :--- |
| `sendtoaddress` | `["WNX...", amount]` | Sends WNX from hot wallet; returns `txid`. |
| `sendmany` | `["", {"WNX...": amount, ...}]` | Batch withdrawal to multiple addresses. |
| `gettransaction` | `["txid"]` | Returns transaction details & confirmation count. |
| `listtransactions` | `["*", count, skip]` | Lists recent wallet transactions. |
| `getrawtransaction` | `["txid", verbose]` | Returns raw/decoded transaction object. |
| `decoderawtransaction` | `["hex_or_json"]` | Decodes a raw transaction payload. |

### Chain & Network Info
| Method | Params | Description |
| :--- | :--- | :--- |
| `getblockchaininfo` | `[]` | Returns `chain`, `blocks`, `bestblockhash`, `difficulty`. |
| `getnetworkinfo` | `[]` | Returns node version, protocol, and peer count. |
| `getblockcount` | `[]` | Returns current synced block height. |
| `getbestblockhash` | `[]` | Returns tip block hash. |
| `getblockhash` | `[height]` | Returns block hash at `height`. |
| `getblock` | `["hash_or_height"]` | Returns full block header and transactions. |

## 4. Tokenomics & Supply Verification
- **Total Maximum Hardcap:** `12,100,000 WNX`
- **PoW Mining Pool:** `10,000,000 WNX` (Salted SHA-256, 3 invocations; v4.1.0 from block #1,200: 90s block target, 4 WNX reward, halving every 1,250,000 blocks — 900s / 40 WNX before the fork)
- **Genesis Ecosystem & Liquidity Reserve:** `2,100,000 WNX` (`WNX5B15097CB2203643C472AB992FA9FB1A`) — genesis allocation controlled by the project founder, not locked on-chain
- **Public Supply API:** `GET /api/circulating_supply`
