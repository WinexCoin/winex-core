package main

import (
	"crypto/subtle"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"winex-consensus"
)

var defaultBootstrapNodes = []string{
	"https://winexcoin.com",
}

func getHomeDataDir() string {
	appData := os.Getenv("APPDATA")
	if appData != "" {
		return filepath.Join(appData, "WINEX")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, ".winex")
}

func writeJSON(w http.ResponseWriter, data interface{}, code int) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(data)
}

// amt formats satoshis as a fixed 8-decimal JSON number (never scientific notation).
func amt(sat int64) json.Number {
	neg := sat < 0
	if neg {
		sat = -sat
	}
	s := fmt.Sprintf("%d.%08d", sat/consensus.SatoshiPerCoin, sat%consensus.SatoshiPerCoin)
	if neg {
		s = "-" + s
	}
	return json.Number(s)
}

// parseAmount accepts float/int/numeric-string WNX values and returns satoshis.
func parseAmount(v interface{}) (int64, bool) {
	var f float64
	switch x := v.(type) {
	case float64:
		f = x
	case json.Number:
		f, _ = x.Float64()
	case string:
		if _, err := fmt.Sscanf(strings.TrimSpace(x), "%f", &f); err != nil {
			return 0, false
		}
	default:
		return 0, false
	}
	if math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 || f > 12100000 {
		return 0, false
	}
	return int64(math.Round(f * float64(consensus.SatoshiPerCoin))), true
}

// rpcAuthOK enforces HTTP Basic Auth when WINEX_RPC_USER/WINEX_RPC_PASS are set.
func rpcAuthOK(r *http.Request) bool {
	u, p := os.Getenv("WINEX_RPC_USER"), os.Getenv("WINEX_RPC_PASS")
	if u == "" && p == "" {
		return true
	}
	ru, rp, ok := r.BasicAuth()
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(ru), []byte(u))&subtle.ConstantTimeCompare([]byte(rp), []byte(p)) == 1
}

func main() {
	var port = flag.Int("port", 8081, "Node HTTP listen port")
	var host = flag.String("host", "127.0.0.1", "Node listen address (use 0.0.0.0 for public relay)")
	var daemon = flag.Bool("daemon", false, "Run as headless background P2P daemon (suppresses interactive terminal clear)")
	var bootstrap = flag.String("bootstrap", "https://winexcoin.com", "Comma-separated HTTPS bootstrap seeds")
	var syncPeers = flag.String("sync-peer", "", "Comma-separated peer base URLs to sync the chain from (http/https). Defaults to the bootstrap seeds")
	var syncEvery = flag.Duration("sync-interval", 60*time.Second, "Peer chain sync interval")
	var stratumAddr = flag.String("stratum", "", "Enable Stratum v1 server on this address, e.g. 0.0.0.0:3333")
	var stratumShareBits = flag.Int("stratum-share-bits", 24, "Share difficulty in leading zero bits for Stratum workers")
	flag.Parse()

	if !*daemon {
		ensureInteractiveTerminal()
	}

	var seeds []string
	for _, s := range strings.Split(*bootstrap, ",") {
		s = strings.TrimSpace(s)
		if strings.HasPrefix(s, "https://") {
			seeds = append(seeds, s)
		}
	}
	if len(seeds) == 0 {
		seeds = defaultBootstrapNodes
	}

	dataPath := filepath.Join(getHomeDataDir(), "chain.state.json")
	engine := consensus.NewNodeEngine(dataPath, seeds)

	walletPath := filepath.Join(getHomeDataDir(), "node_wallet.json")
	if nodeWallet, err := consensus.NewNodeWallet(walletPath); err == nil {
		engine.SetWallet(nodeWallet)
		log.Printf("==> Exchange Hot-Wallet subsystem initialized: %s (%d keys loaded)", walletPath, len(nodeWallet.GetAddresses()))
	} else {
		log.Printf("==> Warning: Could not initialize node hot-wallet: %v", err)
	}

	peerList := seeds
	if strings.TrimSpace(*syncPeers) != "" {
		peerList = nil
		for _, p := range strings.Split(*syncPeers, ",") {
			if p = strings.TrimSpace(p); strings.HasPrefix(p, "http://") || strings.HasPrefix(p, "https://") {
				peerList = append(peerList, p)
			}
		}
	}
	engine.StartSyncLoop(peerList, *syncEvery, log.Printf, make(chan struct{}))
	if *stratumAddr != "" {
		go func() {
			if err := consensus.RunStratum(engine, *stratumAddr, *stratumShareBits, log.Printf); err != nil {
				log.Printf("stratum stopped: %v", err)
			}
		}()
	}

	// Autonomous Decentralized NAT Traversal & Auto-Discovery
	TryAutoUPnP(*port)
	StartLANAutoDiscovery(engine, *port)

	mux := http.NewServeMux()

	handleStatus := func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, engine.GetStatus(), 200)
	}
	mux.HandleFunc("/stats", handleStatus)
	mux.HandleFunc("/api/status", handleStatus)
	mux.HandleFunc("/api/state", handleStatus)
	mux.HandleFunc("/api/blockchain/info", handleStatus)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			handleStatus(w, r)
			return
		}
		writeJSON(w, map[string]string{"error": "Endpoint not found"}, 404)
	})

	mux.HandleFunc("/api/balance/", func(w http.ResponseWriter, r *http.Request) {
		addr := strings.TrimPrefix(r.URL.Path, "/api/balance/")
		addr = strings.TrimSpace(addr)
		writeJSON(w, engine.GetBalance(addr), 200)
	})

	consensus.RegisterTxRoutes(mux, engine)

	mux.HandleFunc("/api/supply", func(w http.ResponseWriter, r *http.Request) {
		st := engine.GetStatus()
		writeJSON(w, map[string]interface{}{
			"max_supply":             12100000.0,
			"circulating_supply":     float64(2100000) + (10000000 - st["mining_pool_available"].(float64)),
			"total_max_supply":       12100000.0,
			"mining_pool_supply":     10000000.0,
			"genesis_vault_supply":   2100000.0,
			"unmined_pool_remaining": st["pool_remaining"],
			"initial_block_reward":   40.0,
			"post_fork_block_reward": float64(consensus.V41RewardSat) / float64(consensus.SatoshiPerCoin),
			"current_block_reward":   st["block_reward"],
			"halving_interval":       consensus.HalvingInterval * consensus.V41BlocksPerLegacyBlock,
			"fork_v41_height":        consensus.ForkV41Height,
			"protocol_version":       "4.1.0",
		}, 200)
	})

	handleRPC := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, map[string]interface{}{"result": nil, "error": map[string]interface{}{"code": -32600, "message": "POST required"}, "id": nil}, 405)
			return
		}
		if !rpcAuthOK(r) {
			w.Header().Set("WWW-Authenticate", `Basic realm="winex-rpc"`)
			writeJSON(w, map[string]interface{}{"result": nil, "error": map[string]interface{}{"code": -32600, "message": "Unauthorized"}, "id": nil}, 401)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 32768)
		var req struct {
			JSONRPC   string          `json:"jsonrpc"`
			Method    string          `json:"method"`
			Params    []interface{}   `json:"-"`
			RawParams json.RawMessage `json:"params"`
			ID        interface{}     `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, map[string]interface{}{"jsonrpc": "2.0", "result": nil, "error": map[string]interface{}{"code": -32700, "message": "Parse error"}, "id": nil}, 400)
			return
		}
		if len(req.RawParams) > 0 && string(req.RawParams) != "null" {
			if err := json.Unmarshal(req.RawParams, &req.Params); err != nil {
				var obj map[string]interface{}
				if json.Unmarshal(req.RawParams, &obj) == nil {
					req.Params = []interface{}{obj}
				} else {
					writeJSON(w, map[string]interface{}{"jsonrpc": "2.0", "result": nil, "error": map[string]interface{}{"code": -32602, "message": "Invalid params"}, "id": req.ID}, 400)
					return
				}
			}
		}
		method := strings.ToLower(strings.TrimSpace(req.Method))
		rpcOK := func(res interface{}) {
			writeJSON(w, map[string]interface{}{"jsonrpc": "2.0", "result": res, "error": nil, "id": req.ID}, 200)
		}
		rpcErr := func(code int, msg string) {
			status := 500
			switch code {
			case -32601:
				status = 404
			case -32602, -32600, -32700:
				status = 400
			}
			writeJSON(w, map[string]interface{}{"jsonrpc": "2.0", "result": nil, "error": map[string]interface{}{"code": code, "message": msg}, "id": req.ID}, status)
		}

		switch method {
		case "getblockcount", "getheight":
			rpcOK(engine.TipHeight())
		case "getbestblockhash":
			blks := engine.GetBlocks(1)
			if len(blks) > 0 {
				rpcOK(blks[0].Hash)
			} else {
				rpcOK(consensus.GenesisHash)
			}
		case "getblockhash":
			if len(req.Params) == 0 {
				rpcErr(-32602, "Missing height parameter")
				return
			}
			ref := fmt.Sprintf("%v", req.Params[0])
			blk, _ := engine.GetBlockByHashOrHeight(ref)
			if blk == nil {
				rpcErr(-5, "Block height out of range")
				return
			}
			rpcOK(blk.Hash)
		case "getblock":
			if len(req.Params) == 0 {
				rpcErr(-32602, "Missing block hash or height parameter")
				return
			}
			ref := fmt.Sprintf("%v", req.Params[0])
			blk, confs := engine.GetBlockByHashOrHeight(ref)
			if blk == nil {
				rpcErr(-5, "Block not found")
				return
			}
			rpcOK(map[string]interface{}{
				"hash":              blk.Hash,
				"confirmations":     confs,
				"size":              blk.TxCount*250 + 80,
				"height":            blk.Index,
				"version":           1,
				"merkleroot":        blk.MerkleRoot,
				"tx":                blk.Txs,
				"time":              int64(blk.Timestamp),
				"nonce":             blk.Nonce,
				"difficulty":        blk.Difficulty,
				"previousblockhash": blk.PrevHash,
				"miner":             blk.Miner,
			})
		case "gettransaction", "getrawtransaction":
			if len(req.Params) == 0 {
				rpcErr(-32602, "Missing tx_id parameter")
				return
			}
			txID := fmt.Sprintf("%v", req.Params[0])
			txData, ok := engine.GetTransactionByID(txID)
			if !ok {
				rpcErr(-5, "No such mempool or blockchain transaction")
				return
			}
			rpcOK(txData)
		case "getbalance":
			if len(req.Params) == 0 || fmt.Sprintf("%v", req.Params[0]) == "*" {
				_, _, spendable, _ := engine.HotWalletBalances()
				rpcOK(amt(spendable))
				return
			}
			addr := strings.TrimSpace(fmt.Sprintf("%v", req.Params[0]))
			if !consensus.ValidateAddress(addr) {
				rpcErr(-5, "Invalid WINEX address")
				return
			}
			bal := engine.GetBalance(addr)
			rpcOK(amt(bal["balance_sat"].(int64)))
		case "getunconfirmedbalance":
			_, pin, _, _ := engine.HotWalletBalances()
			rpcOK(amt(pin))
		case "listunspent":
			// Account-model chain: expose each wallet address balance as one synthetic unspent entry.
			_, _, _, per := engine.HotWalletBalances()
			tip, height, _, _ := engine.ChainSnapshot()
			_ = tip
			out := []map[string]interface{}{}
			for a, b := range per {
				if b[2] > 0 {
					out = append(out, map[string]interface{}{"txid": "", "vout": 0, "address": a, "amount": amt(b[2]), "amount_sat": b[2], "confirmations": height + 1, "spendable": true, "solvable": true, "safe": true})
				}
			}
			rpcOK(out)
		case "getaddressbalance":
			if len(req.Params) == 0 {
				rpcErr(-32602, "Missing address parameter")
				return
			}
			addr := strings.TrimSpace(fmt.Sprintf("%v", req.Params[0]))
			rpcOK(engine.GetBalance(addr))
		case "getnewaddress":
			w := engine.GetWallet()
			if w == nil {
				rpcErr(-32603, "Hot-wallet subsystem not active on this node")
				return
			}
			label := ""
			if len(req.Params) > 0 {
				label = fmt.Sprintf("%v", req.Params[0])
			}
			newAddr, err := w.GenerateNewAddress(label)
			if err != nil {
				rpcErr(-32603, fmt.Sprintf("Failed to generate new address: %v", err))
				return
			}
			rpcOK(newAddr)
		case "sendtoaddress":
			if len(req.Params) < 2 {
				rpcErr(-32602, "Usage: sendtoaddress <address> <amount> [fee] [comment]")
				return
			}
			toAddr := strings.TrimSpace(fmt.Sprintf("%v", req.Params[0]))
			amtFloat := 0.0
			switch v := req.Params[1].(type) {
			case float64:
				amtFloat = v
			case int:
				amtFloat = float64(v)
			case int64:
				amtFloat = float64(v)
			case string:
				_, _ = fmt.Sscanf(v, "%f", &amtFloat)
			}
			if amtFloat <= 0 {
				rpcErr(-3, "Invalid amount for sendtoaddress")
				return
			}
			amountSat := int64(math.Round(amtFloat * float64(consensus.SatoshiPerCoin)))
			feeSat := int64(0)
			if len(req.Params) > 2 {
				if f, ok := req.Params[2].(float64); ok && f > 0 {
					feeSat = int64(math.Round(f * float64(consensus.SatoshiPerCoin)))
				}
			}

			txID, err := engine.SendFromWallet("", toAddr, amountSat, feeSat)
			if err != nil {
				rpcErr(-6, err.Error())
				return
			}
			rpcOK(txID)
		case "sendfrom":
			if len(req.Params) < 3 {
				rpcErr(-32602, "Usage: sendfrom <from_address> <to_address> <amount> [fee]")
				return
			}
			fromAddr := strings.TrimSpace(fmt.Sprintf("%v", req.Params[0]))
			toAddr := strings.TrimSpace(fmt.Sprintf("%v", req.Params[1]))
			amtFloat := 0.0
			switch v := req.Params[2].(type) {
			case float64:
				amtFloat = v
			case int:
				amtFloat = float64(v)
			case string:
				_, _ = fmt.Sscanf(v, "%f", &amtFloat)
			}
			amountSat := int64(math.Round(amtFloat * float64(consensus.SatoshiPerCoin)))
			feeSat := int64(0)
			if len(req.Params) > 3 {
				if f, ok := req.Params[3].(float64); ok && f > 0 {
					feeSat = int64(math.Round(f * float64(consensus.SatoshiPerCoin)))
				}
			}
			txID, err := engine.SendFromWallet(fromAddr, toAddr, amountSat, feeSat)
			if err != nil {
				rpcErr(-6, err.Error())
				return
			}
			rpcOK(txID)
		case "getreceivedbyaddress":
			if len(req.Params) == 0 {
				rpcErr(-32602, "Missing address parameter")
				return
			}
			addr := strings.TrimSpace(fmt.Sprintf("%v", req.Params[0]))
			minConf := int64(1)
			if len(req.Params) > 1 {
				if mc, ok := req.Params[1].(float64); ok {
					minConf = int64(mc)
				}
			}
			coins, _ := engine.GetReceivedByAddress(addr, minConf)
			rpcOK(coins)
		case "listtransactions":
			limit := 50
			addr := ""
			if len(req.Params) > 0 {
				p0 := fmt.Sprintf("%v", req.Params[0])
				if consensus.ValidateAddress(p0) {
					addr = p0
				}
			}
			if len(req.Params) > 1 {
				if l, ok := req.Params[1].(float64); ok && l > 0 {
					limit = int(l)
				}
			}
			if addr != "" {
				rpcOK(engine.GetAddressTransactions(addr, limit))
			} else {
				// Collect for all wallet addresses
				w := engine.GetWallet()
				var allTx []map[string]interface{}
				if w != nil {
					for _, a := range w.GetAddresses() {
						allTx = append(allTx, engine.GetAddressTransactions(a, limit)...)
					}
				}
				if allTx == nil {
					allTx = []map[string]interface{}{}
				}
				rpcOK(allTx)
			}
		case "validateaddress":
			if len(req.Params) == 0 {
				rpcErr(-32602, "Missing address parameter")
				return
			}
			addr := strings.TrimSpace(fmt.Sprintf("%v", req.Params[0]))
			valid := consensus.ValidateAddress(addr)
			isMine := false
			if w := engine.GetWallet(); w != nil {
				isMine = w.HasAddress(addr)
			}
			rpcOK(map[string]interface{}{"isvalid": valid, "address": addr, "ismine": isMine})
		case "getmininginfo":
			rpcOK(engine.GetMiningTemplate())
		case "getnetworkinfo", "getinfo":
			st := engine.GetStatus()
			st["version"] = 20600
			st["subversion"] = "/WINEX:2.6.0/"
			st["protocolversion"] = 1
			st["connections"] = st["peer_count"]
			st["networkactive"] = true
			rpcOK(st)
		case "getpeerinfo":
			st := engine.GetStatus()
			rpcOK(st["peers"])
		case "sendmany":
			// sendmany "" {"addr":amount,...} [minconf] [comment]
			if len(req.Params) < 2 {
				rpcErr(-32602, "Usage: sendmany <fromaccount> {address:amount,...}")
				return
			}
			dests, ok := req.Params[1].(map[string]interface{})
			if !ok || len(dests) == 0 {
				rpcErr(-32602, "Second parameter must be an object of address:amount")
				return
			}
			type pay struct {
				addr string
				sat  int64
			}
			var pays []pay
			for a, v := range dests {
				sat, ok := parseAmount(v)
				if !ok || !consensus.ValidateAddress(a) {
					rpcErr(-3, "Invalid address or amount in sendmany: "+a)
					return
				}
				pays = append(pays, pay{a, sat})
			}
			sort.Slice(pays, func(i, j int) bool { return pays[i].addr < pays[j].addr })
			var txids []string
			for _, p := range pays {
				id, err := engine.SendFromWallet("", p.addr, p.sat, 0)
				if err != nil {
					rpcErr(-6, err.Error())
					return
				}
				txids = append(txids, id)
			}
			if len(txids) == 1 {
				rpcOK(txids[0])
			} else {
				rpcOK(txids)
			}
		case "decoderawtransaction":
			if len(req.Params) == 0 {
				rpcErr(-32602, "Missing transaction parameter")
				return
			}
			var obj map[string]interface{}
			switch v := req.Params[0].(type) {
			case map[string]interface{}:
				obj = v
			case string:
				if err := json.Unmarshal([]byte(v), &obj); err != nil {
					rpcErr(-22, "TX decode failed: expected JSON-encoded WINEX transaction")
					return
				}
			}
			if obj == nil {
				rpcErr(-22, "TX decode failed")
				return
			}
			rpcOK(obj)
		case "getblockchaininfo":
			tip, height, tm, mp := engine.ChainSnapshot()
			rpcOK(map[string]interface{}{"chain": "main", "chain_id": consensus.ChainID, "blocks": height, "headers": height, "bestblockhash": tip, "mediantime": int64(tm), "difficulty": consensus.DefaultDifficulty, "initialblockdownload": false, "pruned": false, "mempool_size": mp, "max_supply": amt(consensus.MaxSupplySat), "target_block_time": consensus.V41TargetBlockTime, "fork_v41_height": consensus.ForkV41Height})
		case "getblocktemplate":
			t := engine.GetMiningTemplate()
			t["height"] = t["block_index"]
			t["previousblockhash"] = t["prev_hash"]
			t["coinbasevalue"] = t["reward_sat"]
			t["curtime"] = time.Now().Unix()
			t["algorithm"] = "double-sha256"
			t["longpollid"] = fmt.Sprintf("%v", t["prev_hash"])
			rpcOK(t)
		case "submitblock":
			// BIP22 semantics: null on success, reason string on rejection.
			var p map[string]interface{}
			if len(req.Params) > 0 {
				p, _ = req.Params[0].(map[string]interface{})
			}
			if p == nil {
				rpcErr(-22, "submitblock expects an object {miner_address, block_index, nonce, timestamp, hash}")
				return
			}
			num := func(k string) float64 { f, _ := p[k].(float64); return f }
			miner, _ := p["miner_address"].(string)
			hash, _ := p["hash"].(string)
			ok, msg := engine.SubmitBlock(miner, int64(num("block_index")), int64(num("nonce")), num("timestamp"), hash)
			if ok {
				rpcOK(nil)
			} else {
				rpcOK(msg)
			}
		default:
			rpcErr(-32601, "Method not found or unsupported")
		}
	}
	mux.HandleFunc("/rpc", handleRPC)
	mux.HandleFunc("/api/rpc", handleRPC)

	mux.HandleFunc("/api/blocks", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, engine.GetBlocks(50), 200)
	})

	mux.HandleFunc("/api/mining/template", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, engine.GetMiningTemplate(), 200)
	})

	mux.HandleFunc("/api/mining/submit", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 32768)
		var req struct {
			MinerAddress string  `json:"miner_address"`
			BlockIndex   int64   `json:"block_index"`
			Nonce        int64   `json:"nonce"`
			Timestamp    float64 `json:"timestamp"`
			Hash         string  `json:"hash"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, map[string]string{"error": "Invalid payload"}, 400)
			return
		}
		ok, msg := engine.SubmitBlock(req.MinerAddress, req.BlockIndex, req.Nonce, req.Timestamp, req.Hash)
		if ok {
			writeJSON(w, map[string]interface{}{"status": "accepted", "success": true, "message": msg}, 200)
		} else {
			writeJSON(w, map[string]interface{}{"status": "rejected", "success": false, "message": msg}, 400)
		}
	})

	mux.HandleFunc("/api/transaction/send", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 32768)
		var req struct {
			Sender    string `json:"sender"`
			Recipient string `json:"recipient"`
			AmountSat int64  `json:"amount_sat"`
			FeeSat    int64  `json:"fee_sat"`
			Nonce     int64  `json:"nonce"`
			Timestamp int64  `json:"timestamp"`
			PublicKey string `json:"public_key"`
			Signature string `json:"signature"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, map[string]string{"error": "Invalid payload"}, 400)
			return
		}
		ok, res := engine.AddTransaction(req.Sender, req.Recipient, req.AmountSat, req.FeeSat, req.Nonce, req.Timestamp, req.PublicKey, req.Signature)
		if ok {
			writeJSON(w, map[string]interface{}{"success": true, "tx_id": res}, 200)
		} else {
			writeJSON(w, map[string]interface{}{"success": false, "error": res}, 400)
		}
	})

	addr := fmt.Sprintf("%s:%d", *host, *port)
	fmt.Println("\033[38;2;248;250;252m┌──────────────────────────────────────────────────────────────────────────────┐\033[0m")
	fmt.Println("\033[38;2;248;250;252m│ WINEX CORE // HARDENED AUTONOMOUS LAYER-1 VALIDATOR NODE             v4.1.0 │\033[0m")
	fmt.Println("\033[38;2;248;250;252m├──────────────────────────┬───────────────────────────────────────────────────┤\033[0m")
	fmt.Printf("\033[38;2;248;250;252m│\033[0m \033[38;2;148;163;184mNODE ROLE\033[0m                \033[38;2;248;250;252m│\033[0m Zero-Trust Consensus Validator & Relay            \033[38;2;248;250;252m│\033[0m\n")
	fmt.Printf("\033[38;2;248;250;252m│\033[0m \033[38;2;148;163;184mLOCAL RPC ENDPOINT\033[0m       \033[38;2;248;250;252m│\033[0m %-49s \033[38;2;248;250;252m│\033[0m\n", "http://"+addr)
	fmt.Printf("\033[38;2;248;250;252m│\033[0m \033[38;2;148;163;184mBOOTSTRAP HTTPS SEED\033[0m     \033[38;2;248;250;252m│\033[0m %-49s \033[38;2;248;250;252m│\033[0m\n", seeds[0])
	fmt.Printf("\033[38;2;248;250;252m│\033[0m \033[38;2;148;163;184mLEDGER STORAGE\033[0m           \033[38;2;248;250;252m│\033[0m %-49s \033[38;2;248;250;252m│\033[0m\n", truncateStr(dataPath, 49))
	fmt.Println("\033[38;2;248;250;252m└──────────────────────────┴───────────────────────────────────────────────────┘\033[0m")

	server := &http.Server{
		Addr:           addr,
		Handler:        mux,
		ReadTimeout:    10 * time.Second,
		WriteTimeout:   10 * time.Second,
		IdleTimeout:    30 * time.Second,
		MaxHeaderBytes: 1 << 16,
	}
	if err := server.ListenAndServe(); err != nil {
		if strings.Contains(err.Error(), "address already in use") {
			fmt.Println(" [INFO] A WINEX Node is already running on " + addr)
			select {}
		}
		fmt.Println(" [ERROR] Node listener terminated:", err)
	}
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return "..." + s[len(s)-(maxLen-3):]
}
