package node

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// TestAuditR12_StartBFTLoopTimeoutInitRaceReliableLoop repeats the concurrent
// EnsureBFTHeight-vs-StartBFTLoop startup race window multiple times inside a
// single test run (Round-12 P2 #10) so reverting a8eb36b fails reliably under
// a single `-race` CI invocation while fixed HEAD remains 0/20 clean.
func TestAuditR12_StartBFTLoopTimeoutInitRaceReliableLoop(t *testing.T) {
	tmp := t.TempDir()
	kp, err := ValidatorKeyFromSeed("r12-race-loop")
	if err != nil {
		t.Fatal(err)
	}
	kf := filepath.Join(tmp, "k.json")
	raw, _ := json.Marshal(map[string]string{"seed_hex": "r12-race-loop"})
	if err := os.WriteFile(kf, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	gSpec, err := BuildFairLaunchGenesisWithCommittee(NetworkTestnet, "r12-race-loop", 1770000000, []ValidatorPubEntry{FormatValidatorPubEntry(kp, 0)})
	if err != nil {
		t.Fatal(err)
	}
	gp := filepath.Join(tmp, "genesis.json")
	rg, _ := json.Marshal(gSpec)
	if err := os.WriteFile(gp, rg, 0o644); err != nil {
		t.Fatal(err)
	}

	const iterations = 24
	for iter := 0; iter < iterations; iter++ {
		n, err := NewDevnetNodeWithConfig(Config{
			GenesisFile:            gp,
			NodeID:                 fmt.Sprintf("r12-loop-%d", iter),
			DataDir:                filepath.Join(tmp, fmt.Sprintf("d-%d", iter)),
			P2PAddr:                "127.0.0.1:0",
			ValidatorKeyFile:       kf,
			InitValidatorSignState: true,
			RealityFeeds:           map[string]string{"arxiv": "http://127.0.0.1:1/x"},
		})
		if err != nil {
			t.Fatalf("iter %d boot: %v", iter, err)
		}

		stop := make(chan struct{})
		ready := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			close(ready)
			h := uint64(1)
			for {
				select {
				case <-stop:
					return
				default:
				}
				n.Peer.EnsureBFTHeight(h)
				h++
			}
		}()
		<-ready
		n.StartBFTLoop(120 * time.Millisecond)
		time.Sleep(15 * time.Millisecond)
		close(stop)
		wg.Wait()
		_ = n.Close()
	}
}
