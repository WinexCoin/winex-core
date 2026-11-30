package consensus

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// Go <-> Python parity: tests/vectors/v41_vectors.json is produced by the Python
// reference (tests/gen_v41_vectors.py); every value must be reproduced exactly here.
// ---------------------------------------------------------------------------

type v41Vectors struct {
	Constants struct {
		ForkHeight      int64  `json:"fork_height"`
		TargetBlockTime int64  `json:"target_block_time"`
		RewardSat       int64  `json:"reward_sat"`
		LWMAWindow      int64  `json:"lwma_window"`
		DecayStart      int64  `json:"decay_start"`
		DecayStep       int64  `json:"decay_step"`
		FloorAfter      int64  `json:"floor_after"`
		MaxFutureDrift  int64  `json:"max_future_drift"`
		MTPWindow       int    `json:"mtp_window"`
		InitialTarget   string `json:"initial_target"`
		MinTarget       string `json:"min_target"`
		DAA900Height    int64  `json:"daa900_height"`
		DAA900Initial   string `json:"daa900_initial_target"`
	} `json:"constants"`
	TwoPhase struct {
		DAA900Height int64     `json:"daa900_height"`
		ForkHeight   int64     `json:"fork_height"`
		Timestamps   []float64 `json:"timestamps"`
		Bases        []string  `json:"bases"`
		Required     []string  `json:"required"`
	} `json:"two_phase"`
	Rewards []struct {
		Height    int64 `json:"height"`
		RewardSat int64 `json:"reward_sat"`
	} `json:"rewards"`
	Decay []struct {
		Base     string  `json:"base"`
		ParentTs float64 `json:"parent_ts"`
		BlockTs  float64 `json:"block_ts"`
		Required string  `json:"required"`
	} `json:"decay"`
	Chains map[string]struct {
		ForkHeight int64     `json:"fork_height"`
		Timestamps []float64 `json:"timestamps"`
		Bases      []string  `json:"bases"`
		Required   []string  `json:"required"`
	} `json:"chains"`
	Timestamps []struct {
		PrevTs  []float64 `json:"prev_ts"`
		BlockTs float64   `json:"block_ts"`
		Now     float64   `json:"now"`
		OK      bool      `json:"ok"`
	} `json:"timestamps"`
	LegacyTargets []struct {
		PoolSat  int64     `json:"pool_sat"`
		RecentTs []float64 `json:"recent_ts"`
		Now      float64   `json:"now"`
		Target   string    `json:"target"`
	} `json:"legacy_targets"`
}

func loadV41Vectors(t *testing.T) v41Vectors {
	t.Helper()
	b, err := os.ReadFile("../../tests/vectors/v41_vectors.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var v v41Vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func hexInt(t *testing.T, s string) *big.Int {
	t.Helper()
	x, ok := new(big.Int).SetString(s, 16)
	if !ok {
		t.Fatalf("bad hex %q", s)
	}
	return x
}

func TestV41ConstantsMatchPython(t *testing.T) {
	c := loadV41Vectors(t).Constants
	got := []int64{ForkV41Height, V41TargetBlockTime, V41RewardSat, V41LWMAWindow, V41DecayStart, V41DecayStep, V41FloorAfter, V41MaxFutureDrift, int64(V41MTPWindow)}
	want := []int64{c.ForkHeight, c.TargetBlockTime, c.RewardSat, c.LWMAWindow, c.DecayStart, c.DecayStep, c.FloorAfter, c.MaxFutureDrift, int64(c.MTPWindow)}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("constant %d: go %d, python %d", i, got[i], want[i])
		}
	}
	if fmtTarget(V41InitialTargetInt) != c.InitialTarget || TargetCapHex != c.MinTarget {
		t.Fatal("initial/min target mismatch")
	}
}

func TestV41RewardParity(t *testing.T) {
	for _, r := range loadV41Vectors(t).Rewards {
		if got := GetBlockRewardSat(r.Height); got != r.RewardSat {
			t.Fatalf("height %d: go %d, python %d", r.Height, got, r.RewardSat)
		}
	}
}

func TestV41DecayParity(t *testing.T) {
	for i, d := range loadV41Vectors(t).Decay {
		got := fmtTarget(V41RequiredTarget(hexInt(t, d.Base), d.BlockTs, d.ParentTs))
		if got != d.Required {
			t.Fatalf("decay case %d (dt=%.4f): go %s, python %s", i, d.BlockTs-d.ParentTs, got, d.Required)
		}
	}
}

// Chains are replayed through the engine's cached incremental path (v41ExpectedTarget), not just the pure LWMA.
func TestV41ChainParity(t *testing.T) {
	for name, c := range loadV41Vectors(t).Chains {
		old, oldD := ForkV41Height, DAA900Height
		ForkV41Height = c.ForkHeight
		DAA900Height = c.ForkHeight // these vectors exercise the 90s phase alone
		defer func() { ForkV41Height, DAA900Height = old, oldD }()
		blocks := make([]Block, c.ForkHeight-1)
		for i := range blocks {
			blocks[i] = Block{Index: int64(i), Hash: fmt.Sprintf("h%d", i)}
		}
		for i, ts := range c.Timestamps {
			blocks = append(blocks, Block{Index: c.ForkHeight - 1 + int64(i), Hash: fmt.Sprintf("%s-%d", name, i), Timestamp: ts})
		}
		cache := map[int64]v41CacheEntry{}
		for j := range c.Bases {
			h := c.ForkHeight + int64(j)
			if got := fmtTarget(v41BaseTarget(blocks, h, cache)); got != c.Bases[j] {
				t.Fatalf("%s block %d base: go %s, python %s", name, h, got, c.Bases[j])
			}
			if got := fmtTarget(v41ExpectedTarget(blocks, h, blocks[h].Timestamp, cache)); got != c.Required[j] {
				t.Fatalf("%s block %d required: go %s, python %s", name, h, got, c.Required[j])
			}
		}
		// A fresh cache computed only at the tip must agree too.
		tip := c.ForkHeight + int64(len(c.Bases)) - 1
		if got := fmtTarget(v41BaseTarget(blocks, tip, map[int64]v41CacheEntry{})); got != c.Bases[len(c.Bases)-1] {
			t.Fatalf("%s cold-cache tip base mismatch", name)
		}
		ForkV41Height, DAA900Height = old, oldD
	}
}

// 900s LWMA phase from DAA900Height, then the 10x-easier switch to the 90s phase at the fork.
func TestTwoPhaseDAAParity(t *testing.T) {
	v := loadV41Vectors(t)
	c := v.TwoPhase
	if c.DAA900Height != DAA900Height || c.ForkHeight != ForkV41Height || v.Constants.DAA900Initial != DAA900InitialTargetHex {
		t.Fatal("phase heights/initial target differ between Go and Python")
	}
	blocks := make([]Block, c.DAA900Height-1)
	for i := range blocks {
		blocks[i] = Block{Index: int64(i), Hash: fmt.Sprintf("h%d", i)}
	}
	for i, ts := range c.Timestamps {
		blocks = append(blocks, Block{Index: c.DAA900Height - 1 + int64(i), Hash: fmt.Sprintf("tp-%d", i), Timestamp: ts})
	}
	cache := map[int64]v41CacheEntry{}
	for j := range c.Bases {
		h := c.DAA900Height + int64(j)
		if got := fmtTarget(v41BaseTarget(blocks, h, cache)); got != c.Bases[j] {
			t.Fatalf("block %d base: go %s, python %s", h, got, c.Bases[j])
		}
		if got := fmtTarget(v41ExpectedTarget(blocks, h, blocks[h].Timestamp, cache)); got != c.Required[j] {
			t.Fatalf("block %d required: go %s, python %s", h, got, c.Required[j])
		}
	}
	fb := hexInt(t, c.Bases[c.ForkHeight-c.DAA900Height])
	pb := hexInt(t, c.Bases[c.ForkHeight-c.DAA900Height-1])
	if fb.Cmp(new(big.Int).Mul(pb, big.NewInt(10))) != 0 {
		t.Fatal("target must become exactly 10x easier at the 90s fork")
	}
}

func TestV41TimestampParity(t *testing.T) {
	for i, c := range loadV41Vectors(t).Timestamps {
		err := V41CheckTimestamp(c.BlockTs, c.PrevTs, c.Now)
		if (err == nil) != c.OK {
			t.Fatalf("timestamp case %d: go ok=%v, python ok=%v", i, err == nil, c.OK)
		}
	}
}

func TestLegacyTargetParity(t *testing.T) {
	for i, c := range loadV41Vectors(t).LegacyTargets {
		recent := make([]Block, len(c.RecentTs))
		for j, ts := range c.RecentTs {
			recent[j] = Block{Timestamp: ts}
		}
		got, _ := CurrentTarget(c.PoolSat, recent, c.Now)
		if got != c.Target {
			t.Fatalf("legacy case %d: go %s, python %s", i, got, c.Target)
		}
	}
}

// ---------------------------------------------------------------------------
// Behaviour across the fork with real PoW.
// ---------------------------------------------------------------------------

func TestV41DecayScheduleShape(t *testing.T) {
	base := new(big.Int).Set(V41InitialTargetInt)
	parent := 1796100000.0
	if V41RequiredTarget(base, parent+180, parent).Cmp(base) != 0 {
		t.Fatal("no decay expected at exactly 180s")
	}
	if V41RequiredTarget(base, parent+181, parent).Cmp(new(big.Int).Lsh(base, 1)) != 0 {
		t.Fatal("target must double right after 180s")
	}
	prev := base
	for dt := 181.0; dt < 360; dt += 30 {
		cur := V41RequiredTarget(base, parent+dt, parent)
		if cur.Cmp(prev) < 0 {
			t.Fatalf("decay must be monotonic (dt=%v)", dt)
		}
		prev = cur
	}
	if fmtTarget(V41RequiredTarget(base, parent+360, parent)) != TargetCapHex {
		t.Fatal("360s must hit the minimum-difficulty floor")
	}
}

func TestV41SteadyHashrateKeepsTarget(t *testing.T) {
	ts := []float64{1796100000}
	var bases []*big.Int
	for j := 0; j < 60; j++ {
		k := j
		if k > V41LWMAWindow {
			k = V41LWMAWindow
		}
		bases = append(bases, V41NextBaseTarget(ts[len(ts)-k-1:], bases[len(bases)-k:]))
		ts = append(ts, ts[len(ts)-1]+90)
	}
	if bases[len(bases)-1].Cmp(V41InitialTargetInt) != 0 {
		t.Fatalf("exact 90s blocks must keep the target unchanged: %s vs %s", fmtTarget(bases[len(bases)-1]), fmtTarget(V41InitialTargetInt))
	}
}

const testMiner = "WNX296E0AA4C56D18E7CF6B70AD462BA2BF"

// mineBlock finds a real PoW nonce for the block against target.
func mineBlock(t *testing.T, prev Block, idx int64, ts float64, target string) Block {
	t.Helper()
	merkle := BlockMerkleRoot(idx, nil)
	tgt := hexInt(t, target)
	for nonce := int64(1); nonce < 50_000_000; nonce++ {
		h := ComputePowHash(idx, prev.Hash, merkle, testMiner, ts, nonce)
		if hexInt(t, h).Cmp(tgt) <= 0 {
			return Block{Index: idx, PrevHash: prev.Hash, MerkleRoot: merkle, Miner: testMiner, Difficulty: DefaultDifficulty,
				Nonce: nonce, Timestamp: ts, Hash: h, RewardSat: GetBlockRewardSat(idx)}
		}
	}
	t.Fatalf("no nonce found for #%d", idx)
	return Block{}
}

func TestV41ReplayAcrossForkWithRealPoW(t *testing.T) {
	old := ForkV41Height
	ForkV41Height = 4
	defer func() { ForkV41Height = old }()

	g := RealGenesisBlock()
	chain := []Block{g}
	ts := g.Timestamp
	// Legacy blocks 1..3 (validated against the historical cap during replay), 40 WNX each.
	for i := int64(1); i < 4; i++ {
		ts += 900
		chain = append(chain, mineBlock(t, chain[len(chain)-1], i, ts, TargetCapHex))
	}
	if chain[3].RewardSat != 40*SatoshiPerCoin {
		t.Fatalf("pre-fork reward must be 40 WNX, got %d", chain[3].RewardSat)
	}
	// Post-fork blocks: >= 360s gap -> minimum-difficulty floor, so real PoW is cheap in a test.
	for i := int64(4); i < 8; i++ {
		ts += 360
		n := &NodeEngine{}
		want := fmtTarget(n.v41Target(chain, i, ts))
		if want != TargetCapHex {
			t.Fatalf("expected floor target at 360s, got %s", want)
		}
		chain = append(chain, mineBlock(t, chain[len(chain)-1], i, ts, want))
	}
	if chain[4].RewardSat != 4*SatoshiPerCoin {
		t.Fatalf("post-fork reward must be 4 WNX, got %d", chain[4].RewardSat)
	}
	n := NewNodeEngine(t.TempDir()+"/s.json", nil)
	if _, _, _, err := n.ReplayAndVerifyLedger(chain); err != nil {
		t.Fatalf("valid chain across the fork rejected: %v", err)
	}

	// A post-fork block 90s after its parent must meet the LWMA target, not the floor.
	ts90 := chain[7].Timestamp + 90
	weak := mineBlock(t, chain[7], 8, ts90, TargetCapHex)
	required := n.v41Target(chain, 8, ts90)
	if hexInt(t, weak.Hash).Cmp(required) <= 0 {
		t.Skip("weak hash happened to meet the real target; astronomically unlikely")
	}
	if _, _, _, err := n.ReplayAndVerifyLedger(append(append([]Block{}, chain...), weak)); err == nil || !strings.Contains(err.Error(), "exceeds numerical target") {
		t.Fatalf("block below the post-fork target must be rejected, got %v", err)
	}

	// Timestamp at/below median-time-past is rejected.
	bad := chain[7]
	bad.Timestamp = chain[1].Timestamp
	badChain := append(append([]Block{}, chain[:7]...), bad)
	if _, _, _, err := n.ReplayAndVerifyLedger(badChain); err == nil {
		t.Fatal("timestamp below median-time-past must be rejected")
	}

	// Inflated post-fork subsidy is rejected.
	inflated := append([]Block{}, chain...)
	inflated[5].RewardSat = 40 * SatoshiPerCoin
	if _, _, _, err := n.ReplayAndVerifyLedger(inflated); err == nil {
		t.Fatal("40 WNX subsidy after the fork must be rejected")
	}
}

func TestV41SupplyCap(t *testing.T) {
	// Sum of every subsidy from height 1 until rewards reach 0 must not exceed the 10M PoW pool.
	var total int64
	h := int64(1)
	for h < ForkV41Height {
		total += GetBlockRewardSat(h)
		h++
	}
	for era := int64(0); ; era++ {
		r := GetBlockRewardSat(h)
		if r == 0 {
			break
		}
		// Advance to the end of this era in one step: all heights in the era share the same reward.
		equiv := ForkV41Height + (h-ForkV41Height)/V41BlocksPerLegacyBlock
		eraEndEquiv := ((equiv-1)/HalvingInterval+1)*HalvingInterval + 1
		next := ForkV41Height + (eraEndEquiv-ForkV41Height)*V41BlocksPerLegacyBlock
		total += r * (next - h)
		h = next
	}
	if total > InitialPoolSat {
		t.Fatalf("total PoW emission %d sat exceeds the 10M WNX pool", total)
	}
	if total+GenesisSupplySat > MaxSupplySat {
		t.Fatal("max supply exceeded")
	}
	t.Logf("total PoW emission: %.8f WNX", float64(total)/float64(SatoshiPerCoin))
}
