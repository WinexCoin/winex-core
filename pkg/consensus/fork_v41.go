package consensus

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"sort"
)

// ---------------------------------------------------------------------------
// Hard fork v4.1.0: 90-second blocks.
//
// Every rule here is mirrored bit-for-bit in winex_core.py (block_reward_sat,
// v41_next_base_target, v41_required_target, v41_check_timestamp). Targets are
// pure functions of chain data and the block's own timestamp, so every
// post-fork block is checked against its exact target during replay.
// ---------------------------------------------------------------------------

// ForkV41Height is the activation height. Blocks below it keep every legacy rule.
// It is a var only so tests can move it; it must equal FORK_V41_HEIGHT in winex_core.py.
var ForkV41Height int64 = 1200

const (
	V41TargetBlockTime       = 90                        // seconds
	V41RewardSat             = int64(4) * SatoshiPerCoin // 4.0 WNX
	V41BlocksPerLegacyBlock  = 10                        // 900s / 90s
	V41LWMAWindow            = 30
	V41DecayStart            = 180 // seconds since parent before the target starts easing
	V41DecayStep             = 30  // target doubles every 30s after V41DecayStart
	V41FloorAfter            = 360 // seconds since parent: minimum difficulty
	V41MaxFutureDrift        = 120 // seconds
	V41MTPWindow             = 11
	legacyHalvingEraCutoff   = 20 // winex_core.get_block_reward legacy cutoff
	legacyEmergencyFloorSecs = 2700.0
)

var (
	minDifficultyTargetInt, _ = new(big.Int).SetString(TargetCapHex, 16)
	baseTargetInt, _          = new(big.Int).SetString(BaseTargetHex, 16)
	// V41InitialTargetInt is the target of the first post-fork block: legacy base // 300, ten times easier.
	V41InitialTargetInt = new(big.Int).Div(baseTargetInt, big.NewInt(30))
)

// blockRewardSatV41 returns the subsidy for heights at/above the fork. Post-fork heights map to a
// legacy-equivalent height so halving eras start at the same time and PoW emission stays at 10M WNX.
func blockRewardSatV41(height int64) int64 {
	equiv := ForkV41Height + (height-ForkV41Height)/V41BlocksPerLegacyBlock
	era := (equiv - 1) / HalvingInterval
	if era >= 64 {
		return 0
	}
	return V41RewardSat >> uint(era)
}

func floorTs(ts float64) int64 { return int64(math.Floor(ts)) }

// V41NextBaseTarget is the LWMA base target for the next post-fork block.
// ts: timestamps of blocks h-k-1 .. h-1 (k+1 values, oldest first);
// bases: base targets of blocks h-k .. h-1 (k values, oldest first). k == 0 at the fork height.
func V41NextBaseTarget(ts []float64, bases []*big.Int) *big.Int {
	k := int64(len(bases))
	if k == 0 {
		return new(big.Int).Set(V41InitialTargetInt)
	}
	var weighted int64
	for i := int64(1); i <= k; i++ {
		st := floorTs(ts[i]) - floorTs(ts[i-1])
		if st < 1 {
			st = 1
		}
		if st > 6*V41TargetBlockTime {
			st = 6 * V41TargetBlockTime
		}
		weighted += i * st
	}
	total := new(big.Int)
	for _, b := range bases {
		total.Add(total, b)
	}
	num := new(big.Int).Mul(total, big.NewInt(weighted*2))
	den := big.NewInt(k * k * (k + 1) * V41TargetBlockTime)
	next := num.Div(num, den)
	if next.Sign() < 1 {
		next = big.NewInt(1)
	}
	if next.Cmp(minDifficultyTargetInt) > 0 {
		next = new(big.Int).Set(minDifficultyTargetInt)
	}
	return next
}

// V41RequiredTarget applies the emergency decay: after 180s the target doubles every 30s, and at
// >= 360s since the parent it is the minimum-difficulty cap.
func V41RequiredTarget(base *big.Int, blockTs, parentTs float64) *big.Int {
	dt := floorTs(blockTs) - floorTs(parentTs)
	if dt >= V41FloorAfter {
		return new(big.Int).Set(minDifficultyTargetInt)
	}
	if dt > V41DecayStart {
		shift := (dt - V41DecayStart + V41DecayStep - 1) / V41DecayStep
		t := new(big.Int).Lsh(base, uint(shift))
		if t.Cmp(minDifficultyTargetInt) > 0 {
			return new(big.Int).Set(minDifficultyTargetInt)
		}
		return t
	}
	return new(big.Int).Set(base)
}

// V41MedianTimePast returns the median of the last V41MTPWindow timestamps (oldest first input).
func V41MedianTimePast(ts []float64) float64 {
	if len(ts) > V41MTPWindow {
		ts = ts[len(ts)-V41MTPWindow:]
	}
	s := append([]float64(nil), ts...)
	sort.Float64s(s)
	return s[len(s)/2]
}

// V41CheckTimestamp enforces median-time-past and the 120s future-drift limit.
func V41CheckTimestamp(blockTs float64, prevTs []float64, now float64) error {
	if len(prevTs) > 0 && blockTs <= V41MedianTimePast(prevTs) {
		return errors.New("block timestamp must be greater than median-time-past")
	}
	if blockTs > now+V41MaxFutureDrift {
		return errors.New("block timestamp is too far in the future")
	}
	return nil
}

func fmtTarget(t *big.Int) string { return fmt.Sprintf("%064x", t) }

type v41CacheEntry struct {
	parentHash string
	base       *big.Int
}

// v41BaseTarget returns the LWMA base target of post-fork block h on the given chain
// (blocks[i].Index == i), computed incrementally and cached by parent hash.
func v41BaseTarget(blocks []Block, h int64, cache map[int64]v41CacheEntry) *big.Int {
	if h <= ForkV41Height {
		return new(big.Int).Set(V41InitialTargetInt)
	}
	valid := func(j int64) bool {
		c, ok := cache[j]
		return ok && j-1 < int64(len(blocks)) && c.parentHash == blocks[j-1].Hash
	}
	if valid(h) {
		return cache[h].base
	}
	start := h
	for start > ForkV41Height && !valid(start-1) {
		start--
	}
	for j := start; j <= h; j++ {
		k := j - ForkV41Height
		if k > V41LWMAWindow {
			k = V41LWMAWindow
		}
		ts := make([]float64, 0, k+1)
		for i := j - k - 1; i < j; i++ {
			ts = append(ts, blocks[i].Timestamp)
		}
		bases := make([]*big.Int, 0, k)
		for i := j - k; i < j; i++ {
			bases = append(bases, cache[i].base)
		}
		cache[j] = v41CacheEntry{parentHash: blocks[j-1].Hash, base: V41NextBaseTarget(ts, bases)}
	}
	if len(cache) > 5000 {
		for key := range cache {
			if key < h-1000 {
				delete(cache, key)
			}
		}
	}
	return cache[h].base
}

// v41ExpectedTarget is the exact required target of post-fork block h stamped blockTs.
func v41ExpectedTarget(blocks []Block, h int64, blockTs float64, cache map[int64]v41CacheEntry) *big.Int {
	return V41RequiredTarget(v41BaseTarget(blocks, h, cache), blockTs, blocks[h-1].Timestamp)
}

// v41CheckBlockTimestamp applies the post-fork timestamp rules to block h against its parents.
func v41CheckBlockTimestamp(blocks []Block, h int64, blockTs, now float64) error {
	lo := h - V41MTPWindow
	if lo < 0 {
		lo = 0
	}
	prev := make([]float64, 0, V41MTPWindow)
	for i := lo; i < h; i++ {
		prev = append(prev, blocks[i].Timestamp)
	}
	return V41CheckTimestamp(blockTs, prev, now)
}
