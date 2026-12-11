package node

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
)

func mustProposerForRound(t *testing.T, vs *ledger.ValidatorSet, h uint64, r uint32, prev ncrypto.Hash) ledger.Validator {
	t.Helper()
	v, err := vs.ProposerForRound(h, r, prev)
	if err != nil {
		t.Fatalf("ProposerForRound(h=%d, r=%d): %v", h, r, err)
	}
	return v
}

func mustProposerForHeight(t *testing.T, vs *ledger.ValidatorSet, h uint64, prev ncrypto.Hash) ledger.Validator {
	t.Helper()
	v, err := vs.ProposerForHeight(h, prev)
	if err != nil {
		t.Fatalf("ProposerForHeight(h=%d): %v", h, err)
	}
	return v
}

func TestNodeValidatorStakeAPIAndMultiValidatorBFTRotation(t *testing.T) {
	aliceKP := clientMustDemoKey(t, "Alice")
	bobKP := clientMustDemoKey(t, "VerifierBob")

	dn, err := NewDevnetNode()
	if err != nil {
		t.Fatal(err)
	}
	defer dn.Close()
	dn.BaseTime = 1770000000
	bootVS, err := ledger.NewValidatorSet([]ledger.Validator{
		{Address: aliceKP.Address, PubKey: aliceKP.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := dn.Chain.EnableBFT(bootVS); err != nil {
		t.Fatal(err)
	}
	if err := dn.Chain.EnableDynamicStakedBFT(); err != nil {
		t.Fatal(err)
	}
	dn.ValidatorKey = aliceKP
	dn.PublishSnapshot()
	srv := httptest.NewServer(dn.Handler())
	defer srv.Close()

	// 1. Client-signed TxValidatorStake for Alice (200 NOE) and VerifierBob (200 NOE) via POST /api/tx/submit!
	for _, kp := range []*ncrypto.KeyPair{aliceKP, bobKP} {
		tx, err := ledger.NewValidatorStakeTx(kp, 200*protocol.NoetsPerNOE, DefaultBaseFee, 0)
		if err != nil {
			t.Fatal(err)
		}
		clientSubmitTxOverHTTP(t, srv.URL, tx)
	}
	// Seal stake block (H=1) + transition block (H=2) under genesis BFT committee {Alice} so H+2 committee {Alice, Bob} activates at height 3.
	if _, err := dn.ProduceBlocks(2); err != nil {
		t.Fatalf("seal stake + H+2 transition blocks: %v", err)
	}

	// 2. Inspect GET /api/validators -> BFT active with 2 validators (400 NOE total stake)
	resp, err := http.Get(srv.URL + "/api/validators")
	if err != nil {
		t.Fatal(err)
	}
	var vDTO struct {
		BFTActive      bool    `json:"bft_active"`
		ValidatorCount int     `json:"validator_count"`
		TotalStakeNOE  float64 `json:"total_stake_noe"`
		FeeProposerBps uint64  `json:"fee_proposer_share_bps"`
		FeeBurnBps     uint64  `json:"fee_burn_bps"`
		TotalPropFees  float64 `json:"total_proposer_fees"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&vDTO); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !vDTO.BFTActive || vDTO.ValidatorCount != 2 || vDTO.TotalStakeNOE != 400.0 || vDTO.FeeProposerBps != 5000 || vDTO.FeeBurnBps != 5000 {
		t.Fatalf("unexpected /api/validators payload: %+v", vDTO)
	}

	// 3. Produce 4 rotating BFT blocks signed directly by the client validator keys (node never holds user private keys!)
	signers := []*ncrypto.KeyPair{aliceKP, bobKP}
	kpByAddr := map[ncrypto.Address]*ncrypto.KeyPair{aliceKP.Address: aliceKP, bobKP.Address: bobKP}
	for i := 0; i < 4; i++ {
		nextH := dn.Chain.Height() + 1
		sched := mustProposerForHeight(t, dn.Chain.Validators(), nextH, dn.Chain.Tip().Hash())
		blk, err := dn.Chain.ProduceBFTBlock(kpByAddr[sched.Address], signers, dn.BaseTime+int64(nextH))
		if err != nil {
			t.Fatalf("ProduceBFTBlock height %d: %v", nextH, err)
		}
		if blk.QC == nil || len(blk.QC.Votes) < 2 {
			t.Fatalf("expected 2-validator BFT QC on height %d, got %+v", blk.Header.Height, blk.QC)
		}
	}
	if err := dn.Chain.VerifyChain(); err != nil {
		t.Fatalf("VerifyChain after client-signed BFT staking & rotation failed: %v", err)
	}
	t.Logf("NODE CLIENT-SIGNED BFT VALIDATOR STAKING & ROTATION VERIFIED: vals=%d stake=%.0f NOE proposer_fees=%.6f NOE",
		vDTO.ValidatorCount, vDTO.TotalStakeNOE, vDTO.TotalPropFees)
}

func TestAutonomousThreeNodeBFTClusterWithPublicCommitteeFileAndWAL(t *testing.T) {
	tmp := t.TempDir()

	// 1. Create 3 isolated secret key files (each node reads ONLY its own file!)
	//    and 1 shared secret-free public committee.json file.
	seeds := []string{"auto-bft-1", "auto-bft-2", "auto-bft-3"}
	keyFiles := make([]string, 3)
	pubEntries := make([]ValidatorPubEntry, 3)
	for i, s := range seeds {
		kp, err := ValidatorKeyFromSeed(s)
		if err != nil {
			t.Fatal(err)
		}
		pubEntries[i] = FormatValidatorPubEntry(kp, 0)
		kf := filepath.Join(tmp, s+".json")
		rawKey, _ := json.Marshal(map[string]string{"seed_hex": s})
		if err := os.WriteFile(kf, rawKey, 0o600); err != nil {
			t.Fatal(err)
		}
		keyFiles[i] = kf
	}
	// Embed the genesis committee directly into genesis.json (SPEC-003 §3.8)
	// so GenesisHash cryptographically commits every validator's pubkey & weight.
	gSpec, err := BuildFairLaunchGenesisWithCommittee(NetworkTestnet, "btc:950010:0000000000000000000000000000000000000000000000000000000000000010 | auto-bft-cluster-test", 1770000000, pubEntries)
	if err != nil {
		t.Fatalf("BuildFairLaunchGenesisWithCommittee: %v", err)
	}
	genesisPath := filepath.Join(tmp, "genesis.json")
	rawGen, _ := json.MarshalIndent(gSpec, "", "  ")
	if err := os.WriteFile(genesisPath, rawGen, 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Spin up two local post-cutoff Atom feeds (P0 #3: testnet proposers require configured feeds)
	//    and boot 3 independent zero-premine testnet nodes from the SAME genesis.json.
	pubTime := time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339)
	mkFeedSrv := func(tag string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/atom+xml")
			fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><feed xmlns="http://www.w3.org/2005/Atom">`)
			for i := 0; i < 8; i++ {
				fmt.Fprintf(w, `<entry><id>%s-bft-%02d</id><published>%s</published><title>Autonomous BFT %s Article %02d</title><summary>Post-cutoff deterministic reality article #%02d from %s testing three-node ML-DSA-65 quorum finality without any compiled-in static exam corpus.</summary></entry>`,
					tag, i, pubTime, tag, i, i, tag)
			}
			fmt.Fprintf(w, `</feed>`)
		}))
	}
	feedArxiv := mkFeedSrv("arxiv")
	defer feedArxiv.Close()
	feedGH := mkFeedSrv("github")
	defer feedGH.Close()
	feeds := map[string]string{
		"arxiv":  feedArxiv.URL,
		"github": feedGH.URL,
	}

	dataDirs := []string{filepath.Join(tmp, "d1"), filepath.Join(tmp, "d2"), filepath.Join(tmp, "d3")}
	n1, err := NewDevnetNodeWithConfig(Config{
		GenesisFile:            genesisPath,
		NodeID:                 "auto-val-1",
		DataDir:                dataDirs[0],
		P2PAddr:                "127.0.0.1:0",
		ValidatorKeyFile:       keyFiles[0],
		InitValidatorSignState: true,
		RealityFeeds:           feeds,
		BFTInterval:            120 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("boot n1: %v", err)
	}
	defer n1.Close()

	n2, err := NewDevnetNodeWithConfig(Config{
		GenesisFile:            genesisPath,
		NodeID:                 "auto-val-2",
		DataDir:                dataDirs[1],
		P2PAddr:                "127.0.0.1:0",
		Peers:                  []string{n1.P2PAddr()},
		ValidatorKeyFile:       keyFiles[1],
		InitValidatorSignState: true,
		RealityFeeds:           feeds,
		BFTInterval:            120 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("boot n2: %v", err)
	}
	defer n2.Close()

	n3, err := NewDevnetNodeWithConfig(Config{
		GenesisFile:            genesisPath,
		NodeID:                 "auto-val-3",
		DataDir:                dataDirs[2],
		P2PAddr:                "127.0.0.1:0",
		Peers:                  []string{n1.P2PAddr(), n2.P2PAddr()},
		ValidatorKeyFile:       keyFiles[2],
		InitValidatorSignState: true,
		RealityFeeds:           feeds,
		BFTInterval:            120 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("boot n3: %v", err)
	}
	defer n3.Close()

	// 3. Wait WITHOUT ANY manual ProduceBlocks call until all 3 nodes autonomously
	//    rotate proposals, collect 2/3+ ML-DSA-65 QCs, and finalize Height >= 6!
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		n1.mu.RLock()
		h1 := n1.Chain.Height()
		n1.mu.RUnlock()
		n2.mu.RLock()
		h2 := n2.Chain.Height()
		n2.mu.RUnlock()
		n3.mu.RLock()
		h3 := n3.Chain.Height()
		n3.mu.RUnlock()
		if h1 >= 6 && h2 >= 6 && h3 >= 6 {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}

	// Stop autonomous ticks cleanly before inspecting converged height 6
	n1.stopBFTLoop()
	n2.stopBFTLoop()
	n3.stopBFTLoop()

	n1.mu.RLock()
	h1 := n1.Chain.Height()
	if h1 < 6 {
		n1.mu.RUnlock()
		t.Fatalf("expected autonomous BFT cluster to reach height >= 6, got %d", h1)
	}
	blk6 := n1.Chain.BlocksSnapshot()[6]
	if blk6.QC == nil || len(blk6.QC.Votes) < 3 {
		n1.mu.RUnlock()
		t.Fatalf("expected >= 3 ML-DSA-65 votes in autonomous BFT QC at height 6, got %+v", blk6.QC)
	}
	if blk6.Header.ExamRoot.IsZero() {
		n1.mu.RUnlock()
		t.Fatalf("expected non-zero consensus ExamRoot anchored at height 6")
	}
	if err := n1.Chain.VerifyChain(); err != nil {
		n1.mu.RUnlock()
		t.Fatalf("n1 VerifyChain failed: %v", err)
	}
	wantBlk6Hash := blk6.Hash()
	n1.mu.RUnlock()

	for idx, nd := range []*DevnetNode{n2, n3} {
		nd.mu.RLock()
		if nd.Chain.Height() < 6 || nd.Chain.BlocksSnapshot()[6].Hash() != wantBlk6Hash {
			gotH := nd.Chain.Height()
			nd.mu.RUnlock()
			t.Fatalf("node %d diverged at height 6 (h=%d)", idx+2, gotH)
		}
		if err := nd.Chain.VerifyChain(); err != nil {
			nd.mu.RUnlock()
			t.Fatalf("node %d VerifyChain failed: %v", idx+2, err)
		}
		nd.mu.RUnlock()
	}

	t.Logf("3-NODE AUTONOMOUS BFT CLUSTER VERIFIED: Height=#%d | Blk#6=%s | ExamRoot=%s | QC Votes=%d/3",
		h1, wantBlk6Hash.Short(), blk6.Header.ExamRoot.Short(), len(blk6.QC.Votes))
}

func TestAutonomousFourNodeBFTViewChangeFailoverWhenPrimaryLeaderCrashes(t *testing.T) {
	seeds := []string{"vc-auto-1", "vc-auto-2", "vc-auto-3", "vc-auto-4"}
	vs, err := BuildBFTCommitteeFromSeeds(seeds, 0)
	if err != nil {
		t.Fatal(err)
	}

	// Probe GenesisHash to identify the EXACT Round-0 primary leader for Height #1
	probe, err := NewDevnetNodeWithConfig(Config{
		Network:                NetworkTestnet,
		GenesisAnchor:          "btc:950011:0000000000000000000000000000000000000000000000000000000000000011 | vc-auto-failover-test",
		BFTCommitteeSeeds:      seeds,
		AllowInsecureDemoSeeds: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	genHash := probe.Chain.GenesisHash()
	_ = probe.Close()

	deadPrimary := mustProposerForRound(t, vs, 1, 0, genHash)

	// Boot ONLY the 3 surviving validators (leaving the scheduled Round-0 primary leader
	// completely crashed/offline!) with autonomous BFT ticker = 120ms (view-change at 350ms).
	var alive []*DevnetNode
	for i, s := range seeds {
		kp, err := ValidatorKeyFromSeed(s)
		if err != nil {
			t.Fatal(err)
		}
		if kp.Address == deadPrimary.Address {
			continue // Crashed primary leader!
		}
		var peers []string
		for _, prev := range alive {
			peers = append(peers, prev.P2PAddr())
		}
		nd, err := NewDevnetNodeWithConfig(Config{
			Network:                NetworkTestnet,
			GenesisAnchor:          "btc:950011:0000000000000000000000000000000000000000000000000000000000000011 | vc-auto-failover-test",
			NodeID:                 s,
			DataDir:                filepath.Join(t.TempDir(), s),
			P2PAddr:                "127.0.0.1:0",
			Peers:                  peers,
			ValidatorSeed:          s,
			InitValidatorSignState: true,
			BFTCommitteeSeeds:      seeds,
			AllowInsecureDemoSeeds: true,
			BFTInterval:            120 * time.Millisecond,
			RealityFeeds: map[string]string{
				"arxiv":  "https://export.arxiv.org/api/query",
				"github": "https://github.com/noegesis/noegesis/commits.atom",
			},
		})
		if err != nil {
			t.Fatalf("boot surviving validator %d: %v", i, err)
		}
		defer nd.Close()
		alive = append(alive, nd)
	}

	// Wait with ZERO manual intervention until the 3 survivors automatically detect the
	// crashed Round-0 leader, execute MsgViewChange -> Round >= 1, and advance to Height >= 3!
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		ok := true
		for _, nd := range alive {
			nd.mu.RLock()
			h := nd.Chain.Height()
			nd.mu.RUnlock()
			if h < 3 {
				ok = false
			}
		}
		if ok {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}

	for _, nd := range alive {
		nd.stopBFTLoop()
	}

	alive[0].mu.RLock()
	h0 := alive[0].Chain.Height()
	if h0 < 3 {
		alive[0].mu.RUnlock()
		t.Fatalf("expected autonomous view-change failover to reach height >= 3, got %d", h0)
	}
	blk1 := alive[0].Chain.BlocksSnapshot()[1]
	if blk1.Header.Round == 0 || blk1.Header.Proposer == deadPrimary.Address {
		alive[0].mu.RUnlock()
		t.Fatalf("expected Height #1 to finalize via View-Change Round >= 1 backup proposer, got round=%d proposer=%s",
			blk1.Header.Round, blk1.Header.Proposer.Short())
	}
	wantBlk3 := alive[0].Chain.BlocksSnapshot()[3].Hash()
	alive[0].mu.RUnlock()

	for i, nd := range alive {
		nd.mu.RLock()
		if nd.Chain.Height() < 3 || nd.Chain.BlocksSnapshot()[3].Hash() != wantBlk3 {
			nd.mu.RUnlock()
			t.Fatalf("surviving validator %d diverged at height 3", i)
		}
		if err := nd.Chain.VerifyChain(); err != nil {
			nd.mu.RUnlock()
			t.Fatalf("surviving validator %d VerifyChain failed: %v", i, err)
		}
		nd.mu.RUnlock()
	}

	t.Logf("AUTONOMOUS CRASHED-LEADER VIEW-CHANGE FAILOVER VERIFIED: DeadPrimary=%s | Blk#1(Round=%d, Backup=%s) | Height=#%d | Blk#3=%s",
		deadPrimary.Address.Short(), blk1.Header.Round, blk1.Header.Proposer.Short(), h0, wantBlk3.Short())
}

// TestP0_2ValidatorRefusesMissingWALAndEmptyDataDirAndSkipsHeightOnInit verifies P0 #2:
//  1. Empty DataDir with ValidatorKey refuses startup (ErrSignStateRequired).
//  2. Non-empty DataDir with missing priv_validator_state.json refuses startup (ErrSignStateMissing).
//  3. Explicit InitValidatorSignState on a chain with persisted blocks skips the
//     current in-progress height (tip + 1) in priv_validator_state.json.
func TestP0_2ValidatorRefusesMissingWALAndEmptyDataDirAndSkipsHeightOnInit(t *testing.T) {
	// 1. Empty DataDir -> ErrSignStateRequired
	if _, err := NewDevnetNodeWithConfig(Config{
		Network:       NetworkDevnet,
		ValidatorSeed: "val-no-datadir",
		P2PAddr:       "127.0.0.1:0",
	}); !errors.Is(err, p2p.ErrSignStateRequired) {
		t.Fatalf("expected ErrSignStateRequired for validator with empty DataDir, got %v", err)
	}

	// 2. Non-empty DataDir with missing WAL -> ErrSignStateMissing
	dir := t.TempDir()
	if _, err := NewDevnetNodeWithConfig(Config{
		Network:           NetworkDevnet,
		DataDir:           dir,
		ValidatorSeed:     "val-missing-wal",
		BFTCommitteeSeeds: []string{"val-missing-wal"},
		P2PAddr:           "127.0.0.1:0",
	}); !errors.Is(err, p2p.ErrSignStateMissing) {
		t.Fatalf("expected ErrSignStateMissing when WAL absent without explicit init, got %v", err)
	}

	// 2b. Round-7 P1 #5: BFT validator mode or DynamicStakedBFT without genesis committee MUST fail startup.
	if _, err := NewDevnetNodeWithConfig(Config{
		Network:          NetworkDevnet,
		DynamicStakedBFT: true,
	}); !errors.Is(err, ledger.ErrEmptyValidatorSet) {
		t.Fatalf("expected ErrEmptyValidatorSet for -dynamic-bft without genesis committee, got %v", err)
	}
	if _, err := NewDevnetNodeWithConfig(Config{
		Network:                NetworkDevnet,
		DataDir:                t.TempDir(),
		ValidatorSeed:          "val-no-committee",
		InitValidatorSignState: true,
	}); !errors.Is(err, ledger.ErrEmptyValidatorSet) {
		t.Fatalf("expected ErrEmptyValidatorSet for validator without genesis committee, got %v", err)
	}

	// 3. Advance a devnet chain to height 2, delete WAL (simulating WAL loss),
	//    then explicitly init -> MUST record LastHeight=3 (tip+1) with SkippedHeight=true!
	n0, err := NewDevnetNodeWithConfig(Config{
		Network:                NetworkDevnet,
		DataDir:                dir,
		BFTCommitteeSeeds:      []string{"val-recover"},
		ValidatorSeed:          "val-recover",
		InitValidatorSignState: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n0.ProduceBlocks(2); err != nil {
		t.Fatal(err)
	}
	genHash := n0.Chain.GenesisHash()
	n0.Close()
	_ = os.Remove(filepath.Join(dir, "priv_validator_state.json"))

	n1, err := NewDevnetNodeWithConfig(Config{
		Network:                NetworkDevnet,
		DataDir:                dir,
		ValidatorSeed:          "val-recover",
		BFTCommitteeSeeds:      []string{"val-recover"},
		InitValidatorSignState: true,
		P2PAddr:                "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("explicit init on tip=2 failed: %v", err)
	}
	n1.Close()

	st, err := p2p.OpenSignStateStore(filepath.Join(dir, "priv_validator_state.json"), genHash)
	if err != nil {
		t.Fatalf("OpenSignStateStore after init: %v", err)
	}
	snap := st.State()
	if snap.LastHeight != 3 || !snap.SkippedHeight {
		t.Fatalf("expected WAL to skip in-progress height 3 (tip+1), got %+v", snap)
	}
	kp, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("test-skip-val", []byte("v1")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SignAndPersistVote(kp, genHash, 3, 0, ledger.VoteTypeCommit, ncrypto.DomainHash("h3", []byte("a"))); !errors.Is(err, p2p.ErrDoubleSignPrevented) {
		t.Fatalf("expected skipped height 3 to be refused, got %v", err)
	}
	if _, err := st.SignAndPersistVote(kp, genHash, 4, 0, ledger.VoteTypeCommit, ncrypto.DomainHash("h4", []byte("b"))); err != nil {
		t.Fatalf("expected height 4 after skip to succeed, got %v", err)
	}
}
