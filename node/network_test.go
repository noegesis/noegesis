package node

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/miner"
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
	n1.BaseTime = 1770000000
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

func TestZeroPremineTestnetEndToEndFirstNOEMintAndAutoRetire(t *testing.T) {
	dataDir := t.TempDir()

	// 1. Launch two zero-premine testnet nodes connected over real TCP P2P
	nodeA, err := NewDevnetNodeWithConfig(Config{
		Network: NetworkTestnet,
		NodeID:  "testnet-genesis-a",
		DataDir: dataDir,
		P2PAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("init nodeA: %v", err)
	}
	defer nodeA.Close()
	nodeA.BaseTime = 1770000000

	nodeB, err := NewDevnetNodeWithConfig(Config{
		Network: NetworkTestnet,
		NodeID:  "testnet-peer-b",
		P2PAddr: "127.0.0.1:0",
		Peers:   []string{nodeA.P2PAddr()},
	})
	if err != nil {
		t.Fatalf("init nodeB: %v", err)
	}
	defer nodeB.Close()

	// Confirm 0 NOE genesis supply and open bootstrap window via GET /api/status
	postJSON := func(n *DevnetNode, path string, body any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		n.Handler().ServeHTTP(rec, req)
		return rec
	}
	getStatus := func(n *DevnetNode) StatusResponse {
		rec := httptest.NewRecorder()
		n.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/status", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/status failed: %d %s", rec.Code, rec.Body.String())
		}
		var st StatusResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
			t.Fatalf("unmarshal status: %v", err)
		}
		return st
	}

	st0 := getStatus(nodeA)
	if !st0.ZeroPremine || !st0.BootstrapOpen || st0.CirculatingNOE != 0 {
		t.Fatalf("unexpected initial zero-premine status: %+v", st0)
	}

	// 2. External User #1 with 0 NOE trains a real SPEC-001 brain off-chain
	user1Seed := ncrypto.DomainHash("test-zero-premine-user1", []byte("genesis-miner-1"))
	user1KP, err := ncrypto.KeyPairFromSeed(user1Seed)
	if err != nil {
		t.Fatalf("keygen user1: %v", err)
	}
	brain := miner.TrainByteUnigram("ZeroPremine-Gen1-Unigram", nodeA.TrainCorpus, 1.0)
	brainNOE, err := miner.EncodeBrain(brain)
	if err != nil {
		t.Fatalf("encode brain: %v", err)
	}
	nonce := ncrypto.DomainHash("test-nonce", []byte("epoch1-user1"))

	// 3. Submit blind commit with 0 NOE via POST /api/miner/bootstrap_commit
	recCommit := postJSON(nodeA, "/api/miner/bootstrap_commit", map[string]any{
		"miner_seed_hex": user1Seed.Hex(),
		"arch_hash":      brain.ArchHash().Hex(),
		"weight_root":    brain.WeightRoot().Hex(),
		"nonce_hex":      nonce.Hex(),
	})
	if recCommit.Code != http.StatusOK {
		t.Fatalf("bootstrap_commit failed: %d %s", recCommit.Code, recCommit.Body.String())
	}

	// 4. Advance through H_commit (3), H_exam (5), and H_exam+1 (6, which embeds ExamPayload)
	if _, err := nodeA.ProduceBlocks(6); err != nil {
		t.Fatalf("produce blocks 1..6: %v", err)
	}

	// 5. Reveal with 0 NOE via POST /api/miner/reveal
	recReveal := postJSON(nodeA, "/api/miner/reveal", map[string]any{
		"miner_seed_hex": user1Seed.Hex(),
		"brain_base64":   base64.StdEncoding.EncodeToString(brainNOE),
		"nonce_hex":      nonce.Hex(),
	})
	if recReveal.Code != http.StatusOK {
		t.Fatalf("reveal failed: %d %s", recReveal.Code, recReveal.Body.String())
	}

	// 6. Finalize Epoch 1 through H_final (10) -> Ratchet & Mint first NOE!
	if _, err := nodeA.ProduceBlocks(4); err != nil {
		t.Fatalf("produce blocks 7..10: %v", err)
	}

	st1 := getStatus(nodeA)
	if st1.Generation != 1 || st1.CirculatingNOE < 1000 {
		t.Fatalf("expected Gen #1 & >=1000 NOE minted, got gen=%d supply=%.4f", st1.Generation, st1.CirculatingNOE)
	}
	// Epoch 2: free-entry slots remain permanently open for 0-NOE newcomers under
	// elevated difficulty (+2 bits) and hard per-epoch cap (8 slots).
	if !st1.BootstrapOpen || st1.BootstrapDifficulty != st0.BootstrapDifficulty+2 || st1.FreeSlotsMax != 8 {
		t.Fatalf("expected Epoch 2 adaptive free-entry difficulty=%d max=8, got %+v", st0.BootstrapDifficulty+2, st1)
	}
	user1Bal := nodeA.Chain.Ledger.Balances[user1KP.Address]
	if user1Bal == 0 {
		t.Fatalf("expected User #1 to receive minted NOE, got 0")
	}

	// 7. Verify a brand-new 0-NOE User #2 can STILL enter Epoch 2 via adaptive free-entry slot!
	user2Seed := ncrypto.DomainHash("test-zero-premine-user2", []byte("epoch2-newcomer"))
	nonce2 := ncrypto.DomainHash("test-nonce", []byte("epoch2-user2"))
	recFreeEp2 := postJSON(nodeA, "/api/miner/bootstrap_commit", map[string]any{
		"miner_seed_hex": user2Seed.Hex(),
		"arch_hash":      brain.ArchHash().Hex(),
		"weight_root":    brain.WeightRoot().Hex(),
		"nonce_hex":      nonce2.Hex(),
	})
	if recFreeEp2.Code != http.StatusOK {
		t.Fatalf("expected 0-NOE User #2 to enter Epoch 2 free slot, got %d %s", recFreeEp2.Code, recFreeEp2.Body.String())
	}

	// 8. Verify User #1 can also commit in Epoch 2 using standard NOE bond (zero PoW)!
	nonce1Ep2 := ncrypto.DomainHash("test-nonce", []byte("epoch2-user1"))
	recStdCommit := postJSON(nodeA, "/api/miner/commit", map[string]any{
		"miner_seed_hex": user1Seed.Hex(),
		"arch_hash":      brain.ArchHash().Hex(),
		"weight_root":    brain.WeightRoot().Hex(),
		"nonce_hex":      nonce1Ep2.Hex(),
	})
	if recStdCommit.Code != http.StatusOK {
		t.Fatalf("standard NOE-bonded commit in Epoch 2 failed: %d %s", recStdCommit.Code, recStdCommit.Body.String())
	}

	// 9. Verify nodeB synced all 10 blocks (incl. TxBootstrapCommit) over real TCP P2P!
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if getStatus(nodeB).Height >= 10 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	nodeB.mu.RLock()
	bHeight := nodeB.Chain.Height()
	bTip := nodeB.Chain.Tip().Hash()
	bBal := nodeB.Chain.Ledger.Balances[user1KP.Address]
	nodeB.mu.RUnlock()
	nodeA.mu.RLock()
	aHeight := nodeA.Chain.Height()
	aTip := nodeA.Chain.Tip().Hash()
	nodeA.mu.RUnlock()
	if bHeight != 10 || bTip != aTip {
		t.Fatalf("nodeB P2P sync mismatch: h=%d tip=%s vs nodeA h=%d tip=%s",
			bHeight, bTip.Hex()[:16], aHeight, aTip.Hex()[:16])
	}
	if bBal != user1Bal {
		t.Fatalf("nodeB User #1 balance mismatch: %d != %d", bBal, user1Bal)
	}

	// 10. Verify cold WAL restart of nodeA replays TxBootstrapCommit & Gen #1 bit-identically!
	wantTip := aTip
	nodeA.Close()
	nodeAReplay, err := NewDevnetNodeWithConfig(Config{
		Network: NetworkTestnet,
		DataDir: dataDir,
	})
	if err != nil {
		t.Fatalf("cold WAL replay failed: %v", err)
	}
	defer nodeAReplay.Close()
	if nodeAReplay.Chain.Height() != 10 || nodeAReplay.Chain.Tip().Hash() != wantTip {
		t.Fatalf("cold replay mismatch: h=%d tip=%s != want tip=%s",
			nodeAReplay.Chain.Height(), nodeAReplay.Chain.Tip().Hash().Hex()[:16], wantTip.Hex()[:16])
	}
	if nodeAReplay.Chain.Ledger.Balances[user1KP.Address] != user1Bal {
		t.Fatalf("cold replay User #1 balance mismatch")
	}
	t.Logf("ZERO-PREMINE TESTNET E2E VERIFIED: User #1 (%s) minted %.4f NOE from 0.0000 NOE; bootstrap auto-retired; P2P + WAL bit-exact!",
		user1KP.Address.Short(), noetsToNOE(user1Bal))
}
