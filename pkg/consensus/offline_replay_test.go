package consensus

import (
	"encoding/json"
	"os"
	"testing"
)

// TestOfflineChainReplay replays a chain export (as written by scripts/recover_pubkeys.py --export,
// i.e. the /api/block/{n} JSON format) through the exact verification path SyncFromPeer uses
// (remoteBlock.toBlock + ReplayAndVerifyLedger). It is fully offline and is skipped unless
// WINEX_REPLAY_FILE points at an export file.
//
//	WINEX_REPLAY_FILE=blocks.json go test ./pkg/consensus -run TestOfflineChainReplay -v
func TestOfflineChainReplay(t *testing.T) {
	path := os.Getenv("WINEX_REPLAY_FILE")
	if path == "" {
		t.Skip("WINEX_REPLAY_FILE not set")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var blocks []remoteBlock
	if err := json.Unmarshal(data, &blocks); err != nil {
		t.Fatal(err)
	}
	if len(blocks) == 0 || blocks[0].Index != 0 {
		t.Fatal("export must start at genesis (block 0)")
	}
	cand := []Block{RealGenesisBlock()}
	for i := 1; i < len(blocks); i++ {
		cand = append(cand, blocks[i].toBlock())
	}
	n := NewNodeEngine(t.TempDir()+"/replay_state.json", nil)
	if _, _, _, err := n.ReplayAndVerifyLedger(cand); err != nil {
		t.Fatalf("chain rejected: %v", err)
	}
	t.Logf("chain accepted: genesis..#%d", cand[len(cand)-1].Index)
}
