package node

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

func TestZeroPremineTestnetAndMainnet(t *testing.T) {
	tn, err := NewDevnetNodeWithConfig(Config{Network: NetworkTestnet})
	if err != nil {
		t.Fatalf("init testnet: %v", err)
	}
	defer tn.Close()

	mn, err := NewDevnetNodeWithConfig(Config{Network: NetworkMainnet})
	if err != nil {
		t.Fatalf("init mainnet: %v", err)
	}
	defer mn.Close()

	for name, n := range map[string]*DevnetNode{"testnet": tn, "mainnet": mn} {
		if !n.Network.ZeroPremine {
			t.Fatalf("%s must have ZeroPremine=true", name)
		}
		if len(n.Accounts) != 0 {
			t.Fatalf("%s must not seed demo accounts, got %d", name, len(n.Accounts))
		}
		if got := n.Chain.Ledger.TotalGenesis; got != 0 {
			t.Fatalf("%s TotalGenesis must be 0, got %d", name, got)
		}
		if got := n.Chain.Ledger.CirculatingSupply(); got != 0 {
			t.Fatalf("%s CirculatingSupply must be 0, got %d", name, got)
		}
	}

	if tn.Network.NetworkID == mn.Network.NetworkID {
		t.Fatalf("testnet and mainnet NetworkID must differ")
	}
	if tn.Chain.Blocks[0].Hash() == mn.Chain.Blocks[0].Hash() {
		t.Fatalf("testnet and mainnet GenesisHash must differ")
	}
	if mn.Chain.Schedule.EpochDuration() != 10_080 {
		t.Fatalf("mainnet epoch duration = %d, want 10080 (7 days)", mn.Chain.Schedule.EpochDuration())
	}
	if tn.CorpusRoot != mn.CorpusRoot {
		t.Fatalf("canonical CWD-free corpus root mismatch between testnet and mainnet")
	}
}

func TestCWDIndependentReplayWithRealityCorpusSnapshot(t *testing.T) {
	dataDir := t.TempDir()

	// Start in workspace CWD, run a full evolutionary epoch (10 blocks)
	n1, err := NewDevnetNodeWithConfig(Config{
		Network: NetworkDevnet,
		DataDir: dataDir,
	})
	if err != nil {
		t.Fatalf("init n1: %v", err)
	}
	if _, err := n1.TrainAndRunEpoch("Alice", "unigram", ""); err != nil {
		t.Fatalf("TrainAndRunEpoch: %v", err)
	}
	wantHeight := n1.Chain.Height()
	wantTip := n1.Chain.Tip().Hash()
	wantRoot := n1.CorpusRoot
	n1.Close()

	// Switch process CWD to an empty temp dir (where spec/SPEC-001-DETERMINISTIC-VM.md does not exist)
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	emptyWD := t.TempDir()
	if err := os.Chdir(emptyWD); err != nil {
		t.Fatalf("chdir emptyWD: %v", err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	// Restart from emptyWD: must load <dataDir>/reality_corpus.bin and replay bit-identically!
	n2, err := NewDevnetNodeWithConfig(Config{
		Network: NetworkDevnet,
		DataDir: dataDir,
	})
	if err != nil {
		t.Fatalf("cold replay from different CWD failed: %v", err)
	}
	defer n2.Close()

	if n2.Chain.Height() != wantHeight || n2.Chain.Tip().Hash() != wantTip {
		t.Fatalf("replayed state mismatch: got h=%d tip=%s, want h=%d tip=%s",
			n2.Chain.Height(), n2.Chain.Tip().Hash().Hex()[:16], wantHeight, wantTip.Hex()[:16])
	}
	if n2.CorpusRoot != wantRoot {
		t.Fatalf("corpus root mismatch across CWD restart")
	}
}

func TestStatusExposesNetworkAndUpgradeAdvisory(t *testing.T) {
	seed, err := NewDevnetNodeWithConfig(Config{
		Network:         NetworkTestnet,
		NodeID:          "testnet-v4-seed",
		P2PAddr:         "127.0.0.1:0",
		ProtocolVersion: 4,
		ClientVersion:   "noegesis-node/0.4.0",
	})
	if err != nil {
		t.Fatalf("init seed: %v", err)
	}
	defer seed.Close()

	follower, err := NewDevnetNodeWithConfig(Config{
		Network:         NetworkTestnet,
		NodeID:          "testnet-v3-node",
		P2PAddr:         "127.0.0.1:0",
		Peers:           []string{seed.P2PAddr()},
		ProtocolVersion: 3,
		ClientVersion:   "noegesis-node/0.3.1",
	})
	if err != nil {
		t.Fatalf("init follower: %v", err)
	}
	defer follower.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
		follower.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/status returned %d", rec.Code)
		}
		var st StatusResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
			t.Fatalf("unmarshal status: %v", err)
		}
		if st.Upgrade != nil && st.Upgrade.UpgradeRecommended {
			if st.Network != NetworkTestnet || st.NetworkID != "noegesis-testnet-1" || !st.ZeroPremine {
				t.Fatalf("unexpected network metadata: %+v", st)
			}
			if st.Upgrade.HighestPeerProtocol != 4 || st.Upgrade.HighestPeerClient != "noegesis-node/0.4.0" {
				t.Fatalf("unexpected upgrade payload: %+v", st.Upgrade)
			}
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for GET /api/status upgrade advisory")
}
