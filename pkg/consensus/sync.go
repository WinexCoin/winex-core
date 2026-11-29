package consensus

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// remoteTx / remoteBlock mirror the REST block format served by the reference node (/api/block/{n}).
type remoteTx struct {
	TxID      string  `json:"tx_id"`
	Sender    string  `json:"sender"`
	Recipient string  `json:"recipient"`
	Amount    float64 `json:"amount"`
	Fee       float64 `json:"fee"`
	Timestamp float64 `json:"timestamp"`
	PubKey    string  `json:"pub_key"`
	Signature string  `json:"signature"`
}

type remoteBlock struct {
	Index      int64      `json:"block_index"`
	Hash       string     `json:"hash"`
	PrevHash   string     `json:"prev_hash"`
	MerkleRoot string     `json:"merkle_root"`
	Nonce      int64      `json:"nonce"`
	Difficulty int        `json:"difficulty"`
	Timestamp  float64    `json:"timestamp"`
	Miner      string     `json:"miner"`
	Txs        []remoteTx `json:"transactions"`
}

// toBlock converts a network block to the node's native representation (coinbase folded into RewardSat).
func (rb *remoteBlock) toBlock() Block {
	b := Block{
		Index: rb.Index, PrevHash: rb.PrevHash, MerkleRoot: rb.MerkleRoot, Miner: rb.Miner,
		Difficulty: rb.Difficulty, Nonce: rb.Nonce, Timestamp: rb.Timestamp, Hash: rb.Hash,
	}
	var coinbaseSat, feeSat int64
	for _, t := range rb.Txs {
		if t.Sender == "COINBASE" {
			coinbaseSat += satFromFloat(t.Amount)
			continue
		}
		if t.Sender == "NETWORK_INIT" {
			continue
		}
		tx := Transaction{
			TxID: t.TxID, Sender: t.Sender, Recipient: t.Recipient,
			AmountSat: satFromFloat(t.Amount), FeeSat: satFromFloat(t.Fee),
			Timestamp: int64(t.Timestamp), TimestampF: t.Timestamp,
			Signature: t.Signature, PublicKey: t.PubKey,
		}
		feeSat += tx.FeeSat
		b.Txs = append(b.Txs, tx)
	}
	b.TxCount = len(b.Txs)
	derived := coinbaseSat - feeSat
	expected := GetBlockRewardSat(rb.Index)
	if d := derived - expected; d >= -100 && d <= 100 {
		derived = expected // coinbase amounts are rounded to 6 decimals by the reference node
	}
	if rb.Index > 0 {
		b.RewardSat = derived
	}
	return b
}

func httpGetJSON(c *http.Client, url string, out interface{}) error {
	var last error
	for attempt := 0; attempt < 6; attempt++ {
		resp, err := c.Get(url)
		if err == nil {
			body, rerr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
			resp.Body.Close()
			if rerr == nil && resp.StatusCode == 200 {
				return json.Unmarshal(body, out)
			}
			if resp.StatusCode == 404 {
				last = fmt.Errorf("not found: %s", url)
			} else {
				last = fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
			}
		} else {
			last = err
		}
		time.Sleep(time.Duration(300*(attempt+1)) * time.Millisecond)
	}
	return last
}

// SetSyncClient overrides the HTTP client used for peer synchronisation (tests / custom transports).
func (n *NodeEngine) SetSyncClient(c *http.Client) { n.syncClient = c }

// SyncFromPeer downloads missing blocks from a reference peer, re-verifies the ENTIRE candidate chain
// from genesis (PoW, linkage, Merkle, subsidy, signatures, balances) and adopts it only if valid and longer.
func (n *NodeEngine) SyncFromPeer(peer string) (int, error) {
	peer = strings.TrimRight(strings.TrimSpace(peer), "/")
	if peer == "" {
		return 0, errors.New("empty peer")
	}
	c := n.syncClient
	if c == nil {
		c = SafeHTTPClient(30 * time.Second)
	}

	var tipList []remoteBlock
	if err := httpGetJSON(c, peer+"/api/blocks?limit=1", &tipList); err != nil || len(tipList) == 0 {
		return 0, fmt.Errorf("cannot read peer tip: %v", err)
	}
	remoteTip := tipList[0].Index

	n.mu.RLock()
	local := make([]Block, len(n.state.Blocks))
	copy(local, n.state.Blocks)
	n.mu.RUnlock()
	localTip := int64(len(local)) - 1
	if remoteTip <= localTip {
		return 0, nil
	}

	// Locate the fork point (last block whose hash matches the peer).
	start := localTip + 1
	for i := localTip; i >= 0; i-- {
		var rb remoteBlock
		if err := httpGetJSON(c, fmt.Sprintf("%s/api/block/%d", peer, i), &rb); err != nil {
			return 0, err
		}
		if rb.Hash == local[i].Hash {
			start = i + 1
			break
		}
		if i == 0 {
			return 0, errors.New("genesis mismatch with peer")
		}
	}
	if depth := localTip + 1 - start; depth > MaxReorgDepth {
		return 0, fmt.Errorf("refusing reorg of %d blocks (max %d)", depth, MaxReorgDepth)
	}

	// Download blocks start..remoteTip in parallel, preserving order.
	count := int(remoteTip - start + 1)
	fetched := make([]remoteBlock, count)
	errs := make([]error, count)
	sem := make(chan struct{}, 2)
	var wg sync.WaitGroup
	for k := 0; k < count; k++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(k int) {
			defer wg.Done()
			defer func() { <-sem }()
			errs[k] = httpGetJSON(c, fmt.Sprintf("%s/api/block/%d", peer, start+int64(k)), &fetched[k])
		}(k)
	}
	wg.Wait()
	for _, e := range errs {
		if e != nil {
			return 0, e
		}
	}

	cand := append([]Block{}, local[:start]...)
	cand[0] = RealGenesisBlock()
	for i := range fetched {
		cand = append(cand, fetched[i].toBlock())
	}

	balances, pool, nonces, err := n.ReplayAndVerifyLedger(cand)
	if err != nil {
		return 0, fmt.Errorf("peer chain failed verification: %w", err)
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	if int64(len(n.state.Blocks)) >= int64(len(cand)) {
		return 0, nil // someone else already advanced us
	}
	staged := n.cloneStateLocked()
	staged.Blocks = cand
	staged.BalancesSat = balances
	staged.PoolRemainingSat = pool
	staged.AccountNonces = nonces
	confirmed := map[string]bool{}
	for _, b := range cand[start:] {
		for _, tx := range b.Txs {
			confirmed[tx.TxID] = true
		}
	}
	var rest []Transaction
	for _, tx := range staged.Mempool {
		if !confirmed[tx.TxID] {
			rest = append(rest, tx)
		}
	}
	staged.Mempool = rest
	if err := n.saveStateToDiskAtomic(&staged); err != nil {
		return 0, err
	}
	n.state = staged
	return count, nil
}

// StartSyncLoop keeps the node synchronised with the given peers until stop is closed.
func (n *NodeEngine) StartSyncLoop(peers []string, interval time.Duration, logf func(string, ...interface{}), stop <-chan struct{}) {
	go func() {
		for {
			for _, p := range peers {
				added, err := n.SyncFromPeer(p)
				switch {
				case err != nil:
					logf("sync %s: %v", p, err)
				case added > 0:
					logf("sync %s: +%d blocks, tip %d", p, added, n.TipHeight())
				}
			}
			select {
			case <-stop:
				return
			case <-time.After(interval):
			}
		}
	}()
}
