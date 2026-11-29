package consensus

import "sort"

// TipHeight returns the Bitcoin-style chain height (index of the tip block; genesis = 0).
func (n *NodeEngine) TipHeight() int64 {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return int64(len(n.state.Blocks)) - 1
}

// HotWalletBalances returns, under lock, confirmed/unconfirmed-incoming/spendable satoshis for each wallet address.
func (n *NodeEngine) HotWalletBalances() (confirmed, pendingIn, spendable int64, per map[string][3]int64) {
	per = map[string][3]int64{}
	n.mu.RLock()
	defer n.mu.RUnlock()
	if n.wallet == nil {
		return
	}
	addrs := n.wallet.GetAddresses()
	sort.Strings(addrs)
	for _, a := range addrs {
		c := n.state.BalancesSat[a]
		var pin int64
		for _, tx := range n.state.Mempool {
			if tx.Recipient == a {
				pin += tx.AmountSat
			}
		}
		s := n.GetSpendableBalanceLocked(a)
		per[a] = [3]int64{c, pin, s}
		confirmed += c
		pendingIn += pin
		spendable += s
	}
	return
}

// ChainSnapshot returns tip hash, chain height, tip timestamp and mempool size under lock.
func (n *NodeEngine) ChainSnapshot() (tipHash string, height int64, tipTime float64, mempool int) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	height = int64(len(n.state.Blocks)) - 1
	tipHash = GenesisHash
	if height >= 0 {
		tip := n.state.Blocks[height]
		tipHash, tipTime = tip.Hash, tip.Timestamp
	}
	mempool = len(n.state.Mempool)
	return
}
