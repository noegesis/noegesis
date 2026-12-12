package node

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// Attacker-side: concurrent BFT-state readers (EnsureBFTHeight -> scheduleProposeTimerLocked
// -> timeoutProposeDuration) racing StartBFTLoop's default-timeout initialisation.
// Run with -race: base (pre-#49) must report DATA RACE; #49 must be clean.
func TestAuditR11D_StartBFTLoopTimeoutInitVsConcurrentReaders(t *testing.T) {
	tmp := t.TempDir()
	kp, err := ValidatorKeyFromSeed("r11d-race")
	if err != nil {
		t.Fatal(err)
	}
	kf := filepath.Join(tmp, "k.json")
	raw, _ := json.Marshal(map[string]string{"seed_hex": "r11d-race"})
	if err := os.WriteFile(kf, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	gSpec, err := BuildFairLaunchGenesisWithCommittee(NetworkTestnet, "r11d-race", 1770000000, []ValidatorPubEntry{FormatValidatorPubEntry(kp, 0)})
	if err != nil {
		t.Fatal(err)
	}
	gp := filepath.Join(tmp, "genesis.json")
	rg, _ := json.Marshal(gSpec)
	if err := os.WriteFile(gp, rg, 0o644); err != nil {
		t.Fatal(err)
	}
	n, err := NewDevnetNodeWithConfig(Config{
		GenesisFile: gp, NodeID: "r11d", DataDir: filepath.Join(tmp, "d"), P2PAddr: "127.0.0.1:0",
		ValidatorKeyFile: kf, InitValidatorSignState: true,
		RealityFeeds: map[string]string{"arxiv": "http://127.0.0.1:1/x"},
	})
	if err != nil {
		t.Fatalf("boot: %v", err)
	}
	defer n.Close()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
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
	time.Sleep(20 * time.Millisecond)
	n.StartBFTLoop(120 * time.Millisecond)
	time.Sleep(300 * time.Millisecond)
	close(stop)
	wg.Wait()
}
