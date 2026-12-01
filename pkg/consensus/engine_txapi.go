package consensus

import (
	"net/http"
	"strconv"
	"strings"
)

// Transaction lookup APIs, JSON-compatible with the Python gateway's
// /api/address/{addr}/txs and /api/transaction/{tx_id}.

func txTimestamp(tx Transaction) float64 {
	if tx.TimestampF != 0 {
		return tx.TimestampF
	}
	return float64(tx.Timestamp)
}

func txJSON(tx Transaction, blockIndex interface{}, blockHash interface{}, conf int64, status string) map[string]interface{} {
	return map[string]interface{}{
		"tx_id":         tx.TxID,
		"block_index":   blockIndex,
		"block_hash":    blockHash,
		"sender":        tx.Sender,
		"recipient":     tx.Recipient,
		"amount":        float64(tx.AmountSat) / float64(SatoshiPerCoin),
		"fee":           float64(tx.FeeSat) / float64(SatoshiPerCoin),
		"timestamp":     txTimestamp(tx),
		"signature":     tx.Signature,
		"pub_key":       tx.PublicKey,
		"confirmations": conf,
		"status":        status,
	}
}

// GetTransaction returns a confirmed or mempool transaction by id, or nil.
func (n *NodeEngine) GetTransaction(txID string) map[string]interface{} {
	txID = strings.TrimSpace(txID)
	if txID == "" {
		return nil
	}
	n.mu.RLock()
	defer n.mu.RUnlock()
	height := int64(len(n.state.Blocks))
	for i := len(n.state.Blocks) - 1; i >= 0; i-- {
		b := &n.state.Blocks[i]
		for _, tx := range b.Txs {
			if tx.TxID == txID {
				return txJSON(tx, b.Index, b.Hash, height-b.Index+1, "confirmed")
			}
		}
	}
	for _, tx := range n.state.Mempool {
		if tx.TxID == txID {
			return txJSON(tx, nil, nil, 0, "unconfirmed")
		}
	}
	return nil
}

// GetAddressInfo returns balance and transaction history (newest first) for an address.
func (n *NodeEngine) GetAddressInfo(addr string, limit int) map[string]interface{} {
	addr = strings.TrimSpace(addr)
	if limit < 1 {
		limit = 1
	}
	if limit > 200 {
		limit = 200
	}
	valid := strings.HasPrefix(addr, "WNX") && len(addr) <= 45
	out := map[string]interface{}{"address": addr, "is_valid": valid}
	if !valid {
		return out
	}
	n.mu.RLock()
	defer n.mu.RUnlock()
	height := int64(len(n.state.Blocks))
	var txs []map[string]interface{}
	var pendIn, pendOut int64
	for _, tx := range n.state.Mempool {
		if tx.Recipient == addr {
			pendIn += tx.AmountSat
		}
		if tx.Sender == addr {
			pendOut += tx.AmountSat + tx.FeeSat
		}
		if (tx.Recipient == addr || tx.Sender == addr) && len(txs) < limit {
			txs = append(txs, txJSON(tx, nil, nil, 0, "unconfirmed"))
		}
	}
	count := 0
	for i := len(n.state.Blocks) - 1; i >= 0; i-- {
		b := &n.state.Blocks[i]
		for j := len(b.Txs) - 1; j >= 0; j-- {
			tx := b.Txs[j]
			if tx.Recipient != addr && tx.Sender != addr {
				continue
			}
			count++
			if len(txs) < limit {
				txs = append(txs, txJSON(tx, b.Index, b.Hash, height-b.Index+1, "confirmed"))
			}
		}
	}
	if txs == nil {
		txs = []map[string]interface{}{}
	}
	coin := float64(SatoshiPerCoin)
	out["confirmed_balance"] = float64(n.state.BalancesSat[addr]) / coin
	out["unconfirmed_incoming"] = float64(pendIn) / coin
	out["unconfirmed_outgoing"] = float64(pendOut) / coin
	out["spendable_balance"] = float64(n.GetSpendableBalanceLocked(addr)) / coin
	out["tx_count"] = count
	out["transactions"] = txs
	return out
}

// RegisterTxRoutes mounts /api/address/{addr}[/txs] and /api/transaction/{id} (alias /api/tx/{id}).
func RegisterTxRoutes(mux *http.ServeMux, n *NodeEngine) {
	mux.HandleFunc("/api/address/", func(w http.ResponseWriter, r *http.Request) {
		addr := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/address/"), "/txs")
		limit := 50
		if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil {
			limit = v
		}
		_ = WriteJSON(w, n.GetAddressInfo(addr, limit), 200)
	})
	txHandler := func(prefix string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			id := strings.TrimPrefix(r.URL.Path, prefix)
			if id == "send" && prefix == "/api/transaction/" {
				http.NotFound(w, r)
				return
			}
			if tx := n.GetTransaction(id); tx != nil {
				_ = WriteJSON(w, tx, 200)
				return
			}
			_ = WriteJSON(w, map[string]string{"detail": "Transaction not found"}, 404)
		}
	}
	mux.HandleFunc("/api/transaction/", txHandler("/api/transaction/"))
	mux.HandleFunc("/api/tx/", txHandler("/api/tx/"))
}
