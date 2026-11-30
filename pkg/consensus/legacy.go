package consensus

import (
	"crypto/ecdsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
)

// ---------------------------------------------------------------------------
// WINEX network wire rules shared with the live Python reference node
// (winex_core.py).  Everything in this file must stay byte-for-byte compatible.
// ---------------------------------------------------------------------------

const (
	// TargetCapHex is the easiest target any block may ever use (0000ffff...).
	TargetCapHex = "0000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	// BaseTargetHex is the target at 0% of the mining pool mined.
	BaseTargetHex = "0000007fffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	// MaxFutureDriftSec matches the reference node's 24h timestamp tolerance.
	MaxFutureDriftSec = 86400.0
)

// BlockMerkleRoot is the network Merkle rule:
//
//	sha256("block_<index>_merkle" + ":" + txid1 + ":" + txid2 ...)
//
// over the non-coinbase transactions of the block.
func BlockMerkleRoot(index int64, txs []Transaction) string {
	parts := make([]string, 0, len(txs)+1)
	parts = append(parts, fmt.Sprintf("block_%d_merkle", index))
	for _, t := range txs {
		parts = append(parts, t.TxID)
	}
	h := sha256.Sum256([]byte(strings.Join(parts, ":")))
	return hex.EncodeToString(h[:])
}

func bigToFloat(x *big.Int) float64 {
	f, _ := new(big.Float).SetInt(x).Float64()
	return f
}

func floatToBig(f float64) *big.Int {
	b, _ := new(big.Float).SetFloat64(math.Trunc(f)).Int(nil)
	return b
}

// DynamicBaseTarget ports calculate_dynamic_target(): scarcity-scaled target by pool progress.
func DynamicBaseTarget(poolRemainingSat int64) (*big.Int, float64) {
	pool := float64(poolRemainingSat) / float64(SatoshiPerCoin)
	pool = math.Max(0.0, math.Min(10000000.0, pool))
	mined := 10000000.0 - pool
	progress := mined / 10000000.0
	p3 := math.Pow(progress, 3)
	mult := float64(1.0+float64(progress*3.0)) + float64(p3*15.0)
	base, _ := new(big.Int).SetString(BaseTargetHex, 16)
	return floatToBig(bigToFloat(base) / mult), mult
}

// CurrentTarget ports winex_core.legacy_current_target(): the pre-fork live target.
// recent must hold up to the last 8 blocks, newest first. now is unix seconds.
func CurrentTarget(poolRemainingSat int64, recent []Block, now float64) (string, float64) {
	baseInt, baseMult := DynamicBaseTarget(poolRemainingSat)
	baseHex := fmt.Sprintf("%064x", baseInt)
	if len(recent) == 0 {
		return baseHex, baseMult
	}
	if len(recent) > 8 {
		recent = recent[:8]
	}
	const target = float64(TargetBlockTime)
	elapsed := math.Max(0.0, now-recent[0].Timestamp)
	if elapsed >= legacyEmergencyFloorSecs {
		return TargetCapHex, 0.01
	}
	var deltas []float64
	for i := 0; i+1 < len(recent); i++ {
		if d := recent[i].Timestamp - recent[i+1].Timestamp; d > 0 {
			deltas = append(deltas, d)
		}
	}
	if elapsed > target {
		deltas = append(deltas, elapsed)
	}
	avg := target
	if len(deltas) > 0 {
		sum := 0.0
		for _, d := range deltas {
			sum += d
		}
		avg = sum / float64(len(deltas))
	}
	ratio := math.Max(1e-18, math.Min(4.0, avg/target))
	if elapsed > target {
		ratio = math.Min(16.0, ratio*(elapsed/target))
	}
	capInt, _ := new(big.Int).SetString(TargetCapHex, 16)
	adj := floatToBig(bigToFloat(new(big.Int).Div(baseInt, big.NewInt(300))) * ratio)
	if adj.Sign() < 1 {
		adj = big.NewInt(1)
	}
	if adj.Cmp(capInt) > 0 {
		adj = capInt
	}
	return fmt.Sprintf("%064x", adj), math.Round(baseMult/math.Max(0.001, ratio)*100) / 100
}

// satFromFloat converts a legacy float WNX amount to satoshis.
func satFromFloat(f float64) int64 { return int64(math.Round(f * float64(SatoshiPerCoin))) }

// verifyLegacyTx verifies a v1-network transaction (Python ecdsa, raw r||s, any S, sha256 or sha1).
func verifyLegacyTx(tx *Transaction) error {
	if tx.Signature == "SIG_CONFIRMED" && strings.TrimSpace(tx.PublicKey) == "" {
		return nil
	}
	pubBytes, err := hex.DecodeString(strings.TrimSpace(tx.PublicKey))
	if err != nil || len(pubBytes) != 64 {
		return errors.New("invalid 64-byte public key hex")
	}
	sigBytes, err := hex.DecodeString(strings.TrimSpace(tx.Signature))
	if err != nil || len(sigBytes) != 64 {
		return errors.New("invalid 64-byte signature hex")
	}
	ah := sha256.Sum256(pubBytes)
	if "WNX"+strings.ToUpper(hex.EncodeToString(ah[:16])) != tx.Sender {
		return errors.New("public key does not match sender address")
	}
	pub, err := btcec.ParsePubKey(append([]byte{0x04}, pubBytes...))
	if err != nil {
		return err
	}
	r := new(big.Int).SetBytes(sigBytes[:32])
	s := new(big.Int).SetBytes(sigBytes[32:])
	amt := float64(tx.AmountSat) / float64(SatoshiPerCoin)
	fee := float64(tx.FeeSat) / float64(SatoshiPerCoin)
	var msgs []string
	if tx.TimestampF != 0 {
		msgs = append(msgs,
			fmt.Sprintf("%s:%s:%.8f:%.8f:%.4f", tx.Sender, tx.Recipient, amt, fee, tx.TimestampF),
			fmt.Sprintf("%s:%s:%.4f:%.4f:%.4f", tx.Sender, tx.Recipient, amt, fee, tx.TimestampF))
	}
	msgs = append(msgs,
		fmt.Sprintf("%s:%s:%.8f:%.8f", tx.Sender, tx.Recipient, amt, fee),
		fmt.Sprintf("%s:%s:%.4f:%.4f", tx.Sender, tx.Recipient, amt, fee),
		fmt.Sprintf("%s:%s:%s:%s", tx.Sender, tx.Recipient, pyFloat(amt), pyFloat(fee)))
	if tx.TimestampF != 0 {
		msgs = append(msgs, fmt.Sprintf("%s:%s:%s:%s:%s", tx.Sender, tx.Recipient, pyFloat(amt), pyFloat(fee), pyFloat(tx.TimestampF)))
	}
	for _, m := range msgs {
		h1 := sha256.Sum256([]byte(m))
		h2 := sha1.Sum([]byte(m))
		if ecdsa.Verify(pub.ToECDSA(), h1[:], r, s) || ecdsa.Verify(pub.ToECDSA(), h2[:], r, s) {
			return nil
		}
	}
	return errors.New("legacy signature mismatch")
}

// pyFloat approximates Python's repr(float) (shortest round-trip, always with a decimal point).
func pyFloat(f float64) string {
	s := fmt.Sprintf("%v", f)
	if math.Abs(f) >= 1e16 || (f != 0 && math.Abs(f) < 1e-4) {
		s = strings.Replace(fmt.Sprintf("%e", f), "e", "e", 1)
		return s
	}
	s = strings.TrimSuffix(strconvShortest(f), "")
	if !strings.ContainsAny(s, ".e") {
		s += ".0"
	}
	return s
}

func strconvShortest(f float64) string { return fmt.Sprintf("%s", trimFloat(f)) }

func trimFloat(f float64) string {
	b := big.NewFloat(f)
	return b.Text('f', -1)
}

// RealGenesisBlock returns the canonical mainnet genesis block exactly as mined on the live network.
func RealGenesisBlock() Block {
	return Block{
		Index:      0,
		PrevHash:   "0000000000000000000000000000000000000000000000000000000000000000",
		MerkleRoot: "6f8e9ed55b388f6304e8a9ed49f99772230693592c465f380b09fd4361b154e0",
		Miner:      "GENESIS_NODE",
		Difficulty: 4,
		Nonce:      61811,
		Timestamp:  1792423924.3823802,
		Hash:       GenesisHash,
		RewardSat:  0,
		TxCount:    0,
	}
}
