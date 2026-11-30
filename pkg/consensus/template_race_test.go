package consensus

import (
	"math/big"
	"testing"
	"time"
)

// A miner keeps hashing a template while a transaction enters the mempool; its block must be accepted.
func TestSubmitBlockMinedOnEarlierTemplate(t *testing.T) {
	n := NewNodeEngine(t.TempDir()+"/s.json", nil)
	n.SetTargetHex(TargetCapHex)
	tmpl := n.GetMiningTemplate()
	idx := tmpl["block_index"].(int64)
	prev := tmpl["prev_hash"].(string)
	merkle := tmpl["merkle_root"].(string)

	n.mu.Lock()
	n.state.Mempool = append(n.state.Mempool, Transaction{TxID: "late_tx", Sender: GenesisVaultAddr,
		Recipient: "WNX11111111111111111111111111111111", AmountSat: SatoshiPerCoin, Timestamp: time.Now().Unix()})
	n.mu.Unlock()

	miner := "WNX296E0AA4C56D18E7CF6B70AD462BA2BF"
	ts := float64(time.Now().Unix())
	capInt, _ := new(big.Int).SetString(TargetCapHex, 16)
	for nonce := int64(1); nonce < 10_000_000; nonce++ {
		h := ComputePowHash(idx, prev, merkle, miner, ts, nonce)
		if hv, _ := new(big.Int).SetString(h, 16); hv.Cmp(capInt) <= 0 {
			ok, msg := n.SubmitBlock(miner, idx, nonce, ts, h)
			if !ok {
				t.Fatalf("block mined on earlier template rejected: %s", msg)
			}
			if len(n.state.Mempool) != 1 || n.state.Mempool[0].TxID != "late_tx" {
				t.Fatal("transaction that arrived after the template must stay in the mempool")
			}
			return
		}
	}
	t.Fatal("no nonce")
}
