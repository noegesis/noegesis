package node

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/p2p"
)

func getRawAndTypedStatus(t *testing.T, n *DevnetNode) (map[string]any, StatusResponse, []byte) {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8090/api/status", nil)
	n.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/status returned %d: %s", rec.Code, rec.Body.String())
	}
	body := append([]byte(nil), rec.Body.Bytes()...)
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatalf("unmarshal raw status JSON: %v", err)
	}
	var st StatusResponse
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatalf("unmarshal StatusResponse: %v", err)
	}
	return raw, st, body
}

func makeCommitteeKeysAndEntries(t *testing.T, prefix string, n int) ([]*ncrypto.KeyPair, []ValidatorPubEntry) {
	t.Helper()
	kps := make([]*ncrypto.KeyPair, n)
	entries := make([]ValidatorPubEntry, n)
	for i := 0; i < n; i++ {
		kp, err := ValidatorKeyFromSeed(fmt.Sprintf("%s-val-%d", prefix, i))
		if err != nil {
			t.Fatalf("ValidatorKeyFromSeed(%d): %v", i, err)
		}
		kps[i] = kp
		entries[i] = ValidatorPubEntry{
			Address:     kp.Address.String(),
			PubKeyHex:   fmt.Sprintf("%x", kp.PublicKeyBytes()),
			VotingPower: 100,
		}
	}
	return kps, entries
}

// commitSignedBFTBlock builds and applies a valid BFT block at tip+1 signed by
// signers (a >2/3 subset of committee keys), optionally persisting it to Disk.
func commitSignedBFTBlock(t *testing.T, n *DevnetNode, committee []*ncrypto.KeyPair, signers []*ncrypto.KeyPair, round uint32) *ledger.Block {
	t.Helper()
	n.mu.Lock()
	nextH := n.Chain.Height() + 1
	tip := n.Chain.Tip()
	vs := n.Chain.Validators()
	genHash := n.Chain.GenesisHash()
	schedVal, err := vs.ProposerForRound(nextH, round, tip.Hash())
	if err != nil {
		n.mu.Unlock()
		t.Fatalf("ProposerForRound(h=%d,r=%d): %v", nextH, round, err)
	}
	var propKP *ncrypto.KeyPair
	for _, kp := range committee {
		if kp.Address == schedVal.Address {
			propKP = kp
			break
		}
	}
	if propKP == nil {
		n.mu.Unlock()
		t.Fatalf("proposer %s not found in committee keys", schedVal.Address)
	}
	ts := tip.Header.TimestampUnix + 10
	blk, err := n.Chain.BuildCandidateBlockForRoundWithExam(propKP, round, ts, nil)
	if err != nil {
		n.mu.Unlock()
		t.Fatalf("BuildCandidateBlockWithExam(h=%d): %v", nextH, err)
	}
	bHash := blk.Hash()
	qc := &ledger.QuorumCertificate{
		Height:    nextH,
		Round:     round,
		BlockHash: bHash,
		Votes:     make([]ledger.CommitVote, 0, len(signers)),
	}
	for _, sk := range signers {
		cv, err := ledger.SignBFTVote(sk, genHash, nextH, round, ledger.VoteTypeCommit, bHash)
		if err != nil {
			n.mu.Unlock()
			t.Fatalf("SignBFTVote(h=%d): %v", nextH, err)
		}
		qc.Votes = append(qc.Votes, cv)
	}
	blk.QC = qc
	if n.Disk != nil {
		if err := n.Disk.AppendBlock(blk); err != nil {
			n.mu.Unlock()
			t.Fatalf("Disk.AppendBlock(h=%d): %v", nextH, err)
		}
	}
	if err := n.Chain.ApplyBlock(blk); err != nil {
		n.mu.Unlock()
		t.Fatalf("ApplyBlock(h=%d): %v", nextH, err)
	}
	n.publishCommittedSnapshotLocked()
	n.mu.Unlock()
	return blk
}

func signingHeightMap(t *testing.T, rows []ValidatorSigningStatus) map[string]*uint64 {
	t.Helper()
	out := make(map[string]*uint64, len(rows))
	for _, r := range rows {
		out[r.Address] = r.LastSignedHeight
	}
	return out
}

// TestT3Status_BFTDisabledOmitsBFTFieldsAndReportsStateRoot verifies that on a
// non-BFT devnet node, /api/status reports the committed tip StateRoot and
// omits current_round, current_step, and validator_signing (never faking 0).
func TestT3Status_BFTDisabledOmitsBFTFieldsAndReportsStateRoot(t *testing.T) {
	n, err := NewDevnetNodeWithConfig(Config{Network: NetworkDevnet})
	if err != nil {
		t.Fatalf("NewDevnetNodeWithConfig: %v", err)
	}
	defer n.Close()

	raw, st, _ := getRawAndTypedStatus(t, n)
	wantGenesisSR := n.Chain.Tip().Header.StateRoot.Hex()
	if st.StateRoot != wantGenesisSR || len(st.StateRoot) != 64 {
		t.Fatalf("genesis state_root = %q, want %q", st.StateRoot, wantGenesisSR)
	}
	if st.BFTActive {
		t.Fatalf("expected bft_active=false on non-BFT devnet")
	}
	if st.CurrentRound != nil || st.CurrentStep != nil || len(st.ValidatorSigning) != 0 {
		t.Fatalf("non-BFT node must omit BFT status fields: round=%v step=%v signing=%v",
			st.CurrentRound, st.CurrentStep, st.ValidatorSigning)
	}
	for _, forbidden := range []string{"current_round", "current_step", "validator_signing", "validator_count", "validator_signing_truncated"} {
		if _, exists := raw[forbidden]; exists {
			t.Fatalf("non-BFT /api/status JSON must omit %q (got %v)", forbidden, raw[forbidden])
		}
	}

	// Produce block 1 and verify state_root advances to the committed height-1 StateRoot.
	n.mu.Lock()
	blk1, err := n.Chain.ProduceBlock(n.Proposer, n.Chain.Tip().Header.TimestampUnix+10)
	if err != nil {
		n.mu.Unlock()
		t.Fatalf("ProduceBlock(1): %v", err)
	}
	n.publishCommittedSnapshotLocked()
	n.mu.Unlock()

	_, st1, _ := getRawAndTypedStatus(t, n)
	if st1.Height != 1 {
		t.Fatalf("height = %d, want 1", st1.Height)
	}
	if st1.StateRoot != blk1.Header.StateRoot.Hex() {
		t.Fatalf("height-1 state_root = %q, want %q", st1.StateRoot, blk1.Header.StateRoot.Hex())
	}
}

// TestT3Status_JustBootedBFTNodeHonestNilFields verifies a freshly started BFT
// node at height 0: state_root is genesis StateRoot, all validators report
// null last_signed_height (never fake 0), and current_round is omitted until
// the BFT state machine enters height 1.
func TestT3Status_JustBootedBFTNodeHonestNilFields(t *testing.T) {
	kps, committee := makeCommitteeKeysAndEntries(t, "t3-boot", 4)
	n, err := NewDevnetNodeWithConfig(Config{
		Network:          NetworkDevnet,
		GenesisCommittee: committee,
		P2PAddr:          "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("NewDevnetNodeWithConfig: %v", err)
	}
	defer n.Close()

	// Before entering height 1, current_round MUST be absent (not faked as 0).
	raw, st, _ := getRawAndTypedStatus(t, n)
	if !st.BFTActive {
		t.Fatalf("expected bft_active=true")
	}
	if st.Height != 0 {
		t.Fatalf("expected height=0, got %d", st.Height)
	}
	if st.StateRoot != n.Chain.Tip().Header.StateRoot.Hex() {
		t.Fatalf("genesis state_root = %q, want %q", st.StateRoot, n.Chain.Tip().Header.StateRoot.Hex())
	}
	if st.CurrentRound != nil {
		t.Fatalf("expected nil current_round before BFT engine enters height 1, got %d", *st.CurrentRound)
	}
	if _, exists := raw["current_round"]; exists {
		t.Fatalf("expected JSON current_round omitted before BFT enters height 1, got %v", raw["current_round"])
	}
	if st.ValidatorCount != 4 || len(st.ValidatorSigning) != 4 {
		t.Fatalf("validator_count=%d len(validator_signing)=%d, want 4", st.ValidatorCount, len(st.ValidatorSigning))
	}
	byAddr := signingHeightMap(t, st.ValidatorSigning)
	for i, kp := range kps {
		h, exists := byAddr[kp.Address.String()]
		if !exists {
			t.Fatalf("validator %d (%s) missing from validator_signing", i, kp.Address)
		}
		if h != nil {
			t.Fatalf("validator %d just booted at height 0: last_signed_height = %d, want nil (null)", i, *h)
		}
	}
	// Verify JSON literally encodes null for last_signed_height (not 0).
	rawVals, ok := raw["validator_signing"].([]any)
	if !ok || len(rawVals) != 4 {
		t.Fatalf("expected 4 JSON validator_signing entries, got %T %v", raw["validator_signing"], raw["validator_signing"])
	}
	for i, item := range rawVals {
		m, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("entry %d not object", i)
		}
		val, present := m["last_signed_height"]
		if !present || val != nil {
			t.Fatalf("entry %d last_signed_height = %v (present=%v), want explicit JSON null", i, val, present)
		}
	}

	// Once the BFT engine enters height 1 round 0, current_round is honestly reported as 0.
	n.Peer.EnsureBFTHeight(1)
	raw2, st2, _ := getRawAndTypedStatus(t, n)
	if st2.CurrentRound == nil || *st2.CurrentRound != 0 {
		t.Fatalf("after EnsureBFTHeight(1): current_round = %v, want 0", st2.CurrentRound)
	}
	if _, exists := raw2["current_round"]; !exists {
		t.Fatalf("expected current_round present in JSON after EnsureBFTHeight(1)")
	}
}

// TestT3Status_ValidatorAbsentAndRoundAdvance verifies:
//   - an absent validator that never signed reports null while active signers advance;
//   - a validator that signed heights 1..2 and then went absent freezes at 2 while
//     remaining >2/3 validators advance to 4;
//   - round advancement (round 0 -> round 1) is immediately visible in current_round.
func TestT3Status_ValidatorAbsentAndRoundAdvance(t *testing.T) {
	t.Run("ValidatorAbsentFromGenesis", func(t *testing.T) {
		kps, committee := makeCommitteeKeysAndEntries(t, "t3-abs-gen", 4)
		n, err := NewDevnetNodeWithConfig(Config{
			Network:          NetworkDevnet,
			GenesisCommittee: committee,
			P2PAddr:          "127.0.0.1:0",
		})
		if err != nil {
			t.Fatalf("NewDevnetNodeWithConfig: %v", err)
		}
		defer n.Close()

		// V3 is absent from height 1..3; V0, V1, V2 sign every QC.
		var lastBlk *ledger.Block
		for h := 1; h <= 3; h++ {
			lastBlk = commitSignedBFTBlock(t, n, kps, kps[:3], 0)
		}

		_, st, _ := getRawAndTypedStatus(t, n)
		if st.Height != 3 || st.StateRoot != lastBlk.Header.StateRoot.Hex() {
			t.Fatalf("height=%d state_root=%s, want 3 / %s", st.Height, st.StateRoot, lastBlk.Header.StateRoot.Hex())
		}
		byAddr := signingHeightMap(t, st.ValidatorSigning)
		for i := 0; i < 3; i++ {
			h := byAddr[kps[i].Address.String()]
			if h == nil || *h != 3 {
				t.Fatalf("active validator %d last_signed_height = %v, want 3", i, h)
			}
		}
		if h3 := byAddr[kps[3].Address.String()]; h3 != nil {
			t.Fatalf("absent validator 3 (never signed) last_signed_height = %d, want nil", *h3)
		}
	})

	t.Run("ValidatorDropsOutMidChainAndRoundAdvances", func(t *testing.T) {
		kps, committee := makeCommitteeKeysAndEntries(t, "t3-abs-mid", 4)
		n, err := NewDevnetNodeWithConfig(Config{
			Network:          NetworkDevnet,
			GenesisCommittee: committee,
			P2PAddr:          "127.0.0.1:0",
		})
		if err != nil {
			t.Fatalf("NewDevnetNodeWithConfig: %v", err)
		}
		defer n.Close()

		// Heights 1..2: all 4 validators sign.
		commitSignedBFTBlock(t, n, kps, kps, 0)
		commitSignedBFTBlock(t, n, kps, kps, 0)
		// Heights 3..4: V3 goes offline, V0..V2 continue signing.
		commitSignedBFTBlock(t, n, kps, kps[:3], 0)
		blk4 := commitSignedBFTBlock(t, n, kps, kps[:3], 0)

		// Advance BFT consensus engine at height 5 from round 0 -> round 1 via
		// real TCP vote delivery from a connected peer.
		helper, err := NewDevnetNodeWithConfig(Config{
			Network:          NetworkDevnet,
			GenesisCommittee: committee,
			P2PAddr:          "127.0.0.1:0",
			Peers:            []string{n.P2PAddr()},
		})
		if err != nil {
			t.Fatalf("boot helper: %v", err)
		}
		defer helper.Close()
		// Wait for helper to connect and sync to height 4 via P2P.
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if n.PeerCount() >= 1 && helper.PeerCount() >= 1 && helper.loadSnapshot().Height == 4 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if n.PeerCount() < 1 || helper.loadSnapshot().Height != 4 {
			t.Fatalf("helper did not connect/sync to height 4 (peers=%d height=%d)", n.PeerCount(), helper.loadSnapshot().Height)
		}

		n.Peer.SetValidatorKey(kps[0])
		n.Peer.EnsureBFTHeight(5)
		n.Peer.BroadcastNewRoundStep(p2p.NewRoundStepMsg{Height: 5, Round: 0, Step: 0})
		time.Sleep(30 * time.Millisecond)

		n.Peer.OnTimeoutPropose(5, 0)
		genHash := n.Chain.GenesisHash()
		for _, vk := range kps[1:3] {
			pv, err := ledger.SignPrevote(vk, genHash, 5, 0, ncrypto.Hash{})
			if err != nil {
				t.Fatalf("SignPrevote: %v", err)
			}
			helper.Peer.BroadcastBFTVote(p2p.MsgPrevote, p2p.BFTVoteMsg{
				Height: 5, Round: 0, VoteType: ledger.VoteTypePrevote, BlockHash: ncrypto.Hash{}, Vote: pv,
			}, nil)
		}
		for _, vk := range kps[1:3] {
			pcv, err := ledger.SignBFTVote(vk, genHash, 5, 0, ledger.VoteTypeCommit, ncrypto.Hash{})
			if err != nil {
				t.Fatalf("SignPrecommit: %v", err)
			}
			helper.Peer.BroadcastBFTVote(p2p.MsgPrecommit, p2p.BFTVoteMsg{
				Height: 5, Round: 0, VoteType: ledger.VoteTypeCommit, BlockHash: ncrypto.Hash{}, Vote: pcv,
			}, nil)
		}
		deadline = time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			n.Peer.OnTimeoutPrecommit(5, 0)
			_, st, _ := getRawAndTypedStatus(t, n)
			if st.CurrentRound != nil && *st.CurrentRound == 1 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}

		_, st, _ := getRawAndTypedStatus(t, n)
		if st.Height != 4 {
			t.Fatalf("height = %d, want 4", st.Height)
		}
		if st.StateRoot != blk4.Header.StateRoot.Hex() {
			t.Fatalf("state_root = %q, want %q", st.StateRoot, blk4.Header.StateRoot.Hex())
		}
		if st.CurrentRound == nil || *st.CurrentRound != 1 {
			t.Fatalf("current_round = %v, want 1 after height-5 round-0 timeout", st.CurrentRound)
		}
		byAddr := signingHeightMap(t, st.ValidatorSigning)
		for i := 0; i < 3; i++ {
			h := byAddr[kps[i].Address.String()]
			if h == nil || *h != 4 {
				t.Fatalf("validator %d last_signed_height = %v, want 4", i, h)
			}
		}
		h3 := byAddr[kps[3].Address.String()]
		if h3 == nil || *h3 != 2 {
			t.Fatalf("absent validator 3 last_signed_height = %v, want 2", h3)
		}
	})
}

// TestT3Status_AfterRestartRestoresStateRootSigningHeightsAndWALRound verifies
// that restarting a node from its persisted DataDir replays blocks.log QCs and
// priv_validator_state.json WAL so /api/status immediately reports exact
// height, state_root, per-validator last_signed_height (including an absent
// validator's older height), and current_round without producing a new block.
func TestT3Status_AfterRestartRestoresStateRootSigningHeightsAndWALRound(t *testing.T) {
	dataDir := t.TempDir()
	kps, committee := makeCommitteeKeysAndEntries(t, "t3-restart", 4)

	cfg := Config{
		Network:                NetworkDevnet,
		DataDir:                dataDir,
		GenesisCommittee:       committee,
		ValidatorSeed:          "t3-restart-val-0",
		InitValidatorSignState: true,
		P2PAddr:                "127.0.0.1:0",
	}
	n1, err := NewDevnetNodeWithConfig(cfg)
	if err != nil {
		t.Fatalf("boot n1: %v", err)
	}

	// Commit heights 1..2 with all 4 validators, heights 3..4 with V3 absent.
	commitSignedBFTBlock(t, n1, kps, kps, 0)
	commitSignedBFTBlock(t, n1, kps, kps, 0)
	commitSignedBFTBlock(t, n1, kps, kps[:3], 0)
	blk4 := commitSignedBFTBlock(t, n1, kps, kps[:3], 0)
	wantSR := blk4.Header.StateRoot.Hex()

	// Advance n1 to height 5 round 2 via real P2P votes and persist a WAL vote
	// at round 2 before shutting down n1.
	helper, err := NewDevnetNodeWithConfig(Config{
		Network:          NetworkDevnet,
		GenesisCommittee: committee,
		P2PAddr:          "127.0.0.1:0",
		Peers:            []string{n1.P2PAddr()},
	})
	if err != nil {
		t.Fatalf("boot helper: %v", err)
	}
	defer helper.Close()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if n1.PeerCount() >= 1 && helper.PeerCount() >= 1 && helper.loadSnapshot().Height == 4 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if n1.PeerCount() < 1 || helper.loadSnapshot().Height != 4 {
		t.Fatalf("helper did not connect/sync to height 4 (peers=%d height=%d)", n1.PeerCount(), helper.loadSnapshot().Height)
	}

	n1.Peer.EnsureBFTHeight(5)
	n1.Peer.BroadcastNewRoundStep(p2p.NewRoundStepMsg{Height: 5, Round: 0, Step: 0})
	time.Sleep(30 * time.Millisecond)
	genHash := n1.Chain.GenesisHash()
	for r := uint32(0); r < 2; r++ {
		n1.Peer.OnTimeoutPropose(5, r)
		for _, vk := range kps[1:3] {
			pv, err := ledger.SignPrevote(vk, genHash, 5, r, ncrypto.Hash{})
			if err != nil {
				t.Fatalf("SignPrevote(r=%d): %v", r, err)
			}
			helper.Peer.BroadcastBFTVote(p2p.MsgPrevote, p2p.BFTVoteMsg{
				Height: 5, Round: r, VoteType: ledger.VoteTypePrevote, BlockHash: ncrypto.Hash{}, Vote: pv,
			}, nil)
			pcv, err := ledger.SignBFTVote(vk, genHash, 5, r, ledger.VoteTypeCommit, ncrypto.Hash{})
			if err != nil {
				t.Fatalf("SignPrecommit(r=%d): %v", r, err)
			}
			helper.Peer.BroadcastBFTVote(p2p.MsgPrecommit, p2p.BFTVoteMsg{
				Height: 5, Round: r, VoteType: ledger.VoteTypeCommit, BlockHash: ncrypto.Hash{}, Vote: pcv,
			}, nil)
		}
		waitR := time.Now().Add(3 * time.Second)
		for time.Now().Before(waitR) {
			n1.Peer.OnTimeoutPrecommit(5, r)
			_, st, _ := getRawAndTypedStatus(t, n1)
			if st.CurrentRound != nil && *st.CurrentRound >= r+1 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	// Trigger a height-5 round-2 prevote so WAL records LastHeight=5, LastRound=2.
	n1.Peer.OnTimeoutPropose(5, 2)
	_, stBefore, _ := getRawAndTypedStatus(t, n1)
	if stBefore.CurrentRound == nil || *stBefore.CurrentRound != 2 {
		t.Fatalf("pre-restart current_round = %v, want 2", stBefore.CurrentRound)
	}
	if err := n1.Close(); err != nil {
		t.Fatalf("n1.Close(): %v", err)
	}

	// Restart fresh node n2 against the same DataDir (InitValidatorSignState=false
	// because priv_validator_state.json already exists).
	cfgRestart := cfg
	cfgRestart.InitValidatorSignState = false
	n2, err := NewDevnetNodeWithConfig(cfgRestart)
	if err != nil {
		t.Fatalf("restart n2: %v", err)
	}
	defer n2.Close()

	_, stAfter, _ := getRawAndTypedStatus(t, n2)
	if stAfter.Height != 4 {
		t.Fatalf("post-restart height = %d, want 4", stAfter.Height)
	}
	if stAfter.StateRoot != wantSR {
		t.Fatalf("post-restart state_root = %q, want %q", stAfter.StateRoot, wantSR)
	}
	if !stAfter.BFTActive {
		t.Fatalf("post-restart expected bft_active=true")
	}
	if stAfter.CurrentRound == nil || *stAfter.CurrentRound != 2 {
		t.Fatalf("post-restart current_round = %v, want 2 (from WAL)", stAfter.CurrentRound)
	}
	byAddr := signingHeightMap(t, stAfter.ValidatorSigning)
	for i := 0; i < 3; i++ {
		h := byAddr[kps[i].Address.String()]
		if h == nil || *h != 4 {
			t.Fatalf("post-restart validator %d last_signed_height = %v, want 4", i, h)
		}
	}
	h3 := byAddr[kps[3].Address.String()]
	if h3 == nil || *h3 != 2 {
		t.Fatalf("post-restart absent validator 3 last_signed_height = %v, want 2", h3)
	}
}

// TestT3Status_NoConsensusLockHoldAndBoundedResponseSize verifies that
// GET /api/status never acquires the consensus write lock (n.mu) and strictly
// bounds validator_signing, known_peers, and serialized payload bytes.
func TestT3Status_NoConsensusLockHoldAndBoundedResponseSize(t *testing.T) {
	_, committee := makeCommitteeKeysAndEntries(t, "t3-bound", 4)
	n, err := NewDevnetNodeWithConfig(Config{
		Network:          NetworkDevnet,
		GenesisCommittee: committee,
		P2PAddr:          "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("NewDevnetNodeWithConfig: %v", err)
	}
	defer n.Close()

	// 1. Hold consensus write lock n.mu.Lock() and prove GET /api/status still
	//    serves promptly without blocking on n.mu.
	n.mu.Lock()
	done := make(chan StatusResponse, 1)
	go func() {
		_, st, _ := getRawAndTypedStatus(t, n)
		done <- st
	}()
	select {
	case st := <-done:
		if st.StateRoot == "" {
			n.mu.Unlock()
			t.Fatal("expected non-empty state_root while n.mu held")
		}
	case <-time.After(250 * time.Millisecond):
		n.mu.Unlock()
		t.Fatal("GET /api/status blocked while consensus write lock n.mu was held")
	}
	n.mu.Unlock()

	// 2. Verify hard size bounds with > MaxStatusValidators validators and
	//    > MaxStatusKnownPeers known peers.
	bigVals := make([]ValidatorSigningStatus, 0, MaxStatusValidators)
	for i := 0; i < MaxStatusValidators; i++ {
		h := uint64(100000 + i)
		addr := ncrypto.Address(ncrypto.DomainHash("t3-bound-val", []byte(fmt.Sprintf("%d", i))))
		bigVals = append(bigVals, ValidatorSigningStatus{
			Address:          addr.String(),
			LastSignedHeight: &h,
		})
	}
	origSnap := *n.loadSnapshot()
	origSnap.BFTActive = true
	origSnap.ValidatorCount = MaxStatusValidators + 44
	origSnap.ValidatorSigning = bigVals
	origSnap.ValidatorSigningTruncated = true
	n.snap.Store(&origSnap)

	addrs := make([]string, 0, MaxStatusKnownPeers+100)
	for i := 0; i < MaxStatusKnownPeers+100; i++ {
		// Distinct public routable /16 IPv4 subnets (avoiding RFC1918/RFC5737/etc.)
		addrs = append(addrs, fmt.Sprintf("%d.%d.1.1:%d", 20+(i/200), (i%200)+1, 9000+i))
	}
	n.Peer.AddPersistentPeers(addrs)
	if got := len(n.Peer.KnownPeers()); got <= MaxStatusKnownPeers {
		t.Fatalf("setup expected >%d peers in addrBook, got %d", MaxStatusKnownPeers, got)
	}

	_, st, body := getRawAndTypedStatus(t, n)
	if len(st.ValidatorSigning) > MaxStatusValidators {
		t.Fatalf("len(validator_signing) = %d > MaxStatusValidators (%d)", len(st.ValidatorSigning), MaxStatusValidators)
	}
	if !st.ValidatorSigningTruncated || st.ValidatorCount != MaxStatusValidators+44 {
		t.Fatalf("expected truncated=true count=%d, got truncated=%v count=%d",
			MaxStatusValidators+44, st.ValidatorSigningTruncated, st.ValidatorCount)
	}
	if len(st.KnownPeers) > MaxStatusKnownPeers {
		t.Fatalf("len(known_peers) = %d > MaxStatusKnownPeers (%d)", len(st.KnownPeers), MaxStatusKnownPeers)
	}
	if !st.KnownPeersTruncated || st.KnownPeersTotal <= MaxStatusKnownPeers {
		t.Fatalf("expected known_peers_truncated=true total>%d, got truncated=%v total=%d",
			MaxStatusKnownPeers, st.KnownPeersTruncated, st.KnownPeersTotal)
	}
	if len(body) > MaxStatusResponseBytes {
		t.Fatalf("serialized /api/status size = %d bytes > MaxStatusResponseBytes (%d)", len(body), MaxStatusResponseBytes)
	}
}
