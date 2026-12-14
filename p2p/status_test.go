package p2p

import (
	"bytes"
	"encoding/gob"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

// TestT3_ObservedCommitSignedHeightsPostCommitLateArrival verifies the
// post-commit handleBFTVote (vm.Height == curH) LastCommit path directly:
//  1. A verified precommit for the committed block arriving AFTER commit
//     updates ObservedCommitSignedHeights monotonically.
//  2. Precommits voting for another block, voting nil, or with invalid
//     signatures NEVER update ObservedCommitSignedHeights.
//  3. Advancing to a later height never erases an earlier validator's recorded
//     signing height.
func TestT3_ObservedCommitSignedHeightsPostCommitLateArrival(t *testing.T) {
	kps := make([]*ncrypto.KeyPair, 4)
	vals := make([]ledger.Validator, 4)
	alloc := make(map[ncrypto.Address]uint64, 4)
	for i := 0; i < 4; i++ {
		kps[i] = p2pSecKey(t, "t3-obs-val-"+string(rune('0'+i)))
		vals[i] = ledger.Validator{
			Address:     kps[i].Address,
			PubKey:      kps[i].PublicKeyBytes(),
			VotingPower: 100 * protocol.NoetsPerNOE,
		}
		alloc[kps[i].Address] = 100_000_000_000
	}
	vs, err := ledger.NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := ledger.NewChainWithCommittee(
		ledger.DefaultTestnetSchedule(),
		protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()),
		kps[0],
		alloc,
		testfixtures.NewBigramBrain(),
		vs,
	)
	if err != nil {
		t.Fatal(err)
	}
	pn := NewPeerNode("t3-obs-node", ch)
	pn.DisableAutoTimers = true
	pn.DisablePBTSClock = true

	genHash := ch.GenesisHash()
	encodeVote := func(vm BFTVoteMsg) []byte {
		var buf bytes.Buffer
		if err := gob.NewEncoder(&buf).Encode(vm); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	// Produce & commit block 1 with QC signed ONLY by kps[0..2].
	ts := ch.Tip().Header.TimestampUnix + 10
	prop1, err := ch.Validators().ProposerForRound(1, 0, ch.TipHash())
	if err != nil {
		t.Fatal(err)
	}
	var propKP1 *ncrypto.KeyPair
	for _, kp := range kps {
		if kp.Address == prop1.Address {
			propKP1 = kp
		}
	}
	blk1, err := ch.BuildCandidateBlock(propKP1, ts)
	if err != nil {
		t.Fatal(err)
	}
	qcVotes1 := make([]ledger.CommitVote, 0, 3)
	for i := 0; i < 3; i++ {
		cv, err := ledger.SignBFTVote(kps[i], genHash, 1, 0, ledger.VoteTypeCommit, blk1.Hash())
		if err != nil {
			t.Fatal(err)
		}
		qcVotes1 = append(qcVotes1, cv)
	}
	blk1.QC = &ledger.QuorumCertificate{Height: 1, Round: 0, BlockHash: blk1.Hash(), Votes: qcVotes1}
	if err := ch.ApplyBlock(blk1); err != nil {
		t.Fatal(err)
	}
	pn.onBFTHeightCommitted(blk1)

	obs := pn.ObservedCommitSignedHeights()
	if obs[kps[3].Address] != 0 {
		t.Fatalf("before late vote: expected kps[3] observed=0, got %d", obs[kps[3].Address])
	}

	// Negative 1: valid precommit for another block hash -> MUST NOT record.
	otherHash := ncrypto.DomainHash("t3-obs-other", []byte("other"))
	cvOther, err := ledger.SignBFTVote(kps[3], genHash, 1, 0, ledger.VoteTypeCommit, otherHash)
	if err != nil {
		t.Fatal(err)
	}
	pn.handleBFTVote(nil, MsgPrecommit, encodeVote(BFTVoteMsg{
		Height: 1, Round: 0, VoteType: ledger.VoteTypeCommit, BlockHash: otherHash, Vote: cvOther,
	}))
	if got := pn.ObservedCommitSignedHeights()[kps[3].Address]; got != 0 {
		t.Fatalf("other-block precommit MUST NOT update observed height, got %d", got)
	}

	// Negative 2: valid precommit for nil -> MUST NOT record.
	cvNil, err := ledger.SignBFTVote(kps[3], genHash, 1, 0, ledger.VoteTypeCommit, ncrypto.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	pn.handleBFTVote(nil, MsgPrecommit, encodeVote(BFTVoteMsg{
		Height: 1, Round: 0, VoteType: ledger.VoteTypeCommit, BlockHash: ncrypto.Hash{}, Vote: cvNil,
	}))
	if got := pn.ObservedCommitSignedHeights()[kps[3].Address]; got != 0 {
		t.Fatalf("nil precommit MUST NOT update observed height, got %d", got)
	}

	// Negative 3: invalid signature for committed block -> MUST NOT record.
	cvBad, err := ledger.SignBFTVote(kps[3], genHash, 1, 0, ledger.VoteTypeCommit, blk1.Hash())
	if err != nil {
		t.Fatal(err)
	}
	cvBad.Signature = append([]byte(nil), cvBad.Signature...)
	cvBad.Signature[0] ^= 0xff
	pn.handleBFTVote(nil, MsgPrecommit, encodeVote(BFTVoteMsg{
		Height: 1, Round: 0, VoteType: ledger.VoteTypeCommit, BlockHash: blk1.Hash(), Vote: cvBad,
	}))
	if got := pn.ObservedCommitSignedHeights()[kps[3].Address]; got != 0 {
		t.Fatalf("invalid-sig precommit MUST NOT update observed height, got %d", got)
	}

	// Positive: valid late precommit for committed block 1 arrives AFTER commit
	// -> MUST update ObservedCommitSignedHeights[kps[3]] to 1.
	cvGood, err := ledger.SignBFTVote(kps[3], genHash, 1, 0, ledger.VoteTypeCommit, blk1.Hash())
	if err != nil {
		t.Fatal(err)
	}
	pn.handleBFTVote(nil, MsgPrecommit, encodeVote(BFTVoteMsg{
		Height: 1, Round: 0, VoteType: ledger.VoteTypeCommit, BlockHash: blk1.Hash(), Vote: cvGood,
	}))
	if got := pn.ObservedCommitSignedHeights()[kps[3].Address]; got != 1 {
		t.Fatalf("late valid precommit MUST update observed height to 1, got %d", got)
	}

	// Commit block 2 with ONLY kps[0..2]; kps[3] MUST still retain height 1.
	ts += 10
	prop2, err := ch.Validators().ProposerForRound(2, 0, ch.TipHash())
	if err != nil {
		t.Fatal(err)
	}
	var propKP2 *ncrypto.KeyPair
	for _, kp := range kps {
		if kp.Address == prop2.Address {
			propKP2 = kp
		}
	}
	blk2, err := ch.BuildCandidateBlock(propKP2, ts)
	if err != nil {
		t.Fatal(err)
	}
	qcVotes2 := make([]ledger.CommitVote, 0, 3)
	for i := 0; i < 3; i++ {
		cv, err := ledger.SignBFTVote(kps[i], genHash, 2, 0, ledger.VoteTypeCommit, blk2.Hash())
		if err != nil {
			t.Fatal(err)
		}
		qcVotes2 = append(qcVotes2, cv)
	}
	blk2.QC = &ledger.QuorumCertificate{Height: 2, Round: 0, BlockHash: blk2.Hash(), Votes: qcVotes2}
	if err := ch.ApplyBlock(blk2); err != nil {
		t.Fatal(err)
	}
	pn.onBFTHeightCommitted(blk2)

	obs2 := pn.ObservedCommitSignedHeights()
	for i := 0; i < 3; i++ {
		if obs2[kps[i].Address] != 2 {
			t.Fatalf("kps[%d] observed=%d, want 2", i, obs2[kps[i].Address])
		}
	}
	if obs2[kps[3].Address] != 1 {
		t.Fatalf("kps[3] observed=%d after height 2 commit, want retained 1", obs2[kps[3].Address])
	}
}

// TestT3_PrevoteNeverRecordedAsObservedCommitSignatureGuard verifies that BOTH
// LastCommit vote ingestion paths in p2p/bft_consensus.go (the post-commit
// vm.Height==curH path AND the post-verify p.bft.height>vm.Height concurrent-
// commit path) ignore VoteTypePrevote when recording ObservedCommitSignedHeights.
// Removing `vm.VoteType == ledger.VoteTypeCommit` from EITHER location MUST
// fail this test.
func TestT3_PrevoteNeverRecordedAsObservedCommitSignatureGuard(t *testing.T) {
	setupCluster := func(tag string) (*PeerNode, *ledger.Chain, []*ncrypto.KeyPair, *ledger.Block) {
		t.Helper()
		kps := make([]*ncrypto.KeyPair, 4)
		vals := make([]ledger.Validator, 4)
		alloc := make(map[ncrypto.Address]uint64, 4)
		for i := 0; i < 4; i++ {
			kps[i] = p2pSecKey(t, tag+"-v-"+string(rune('0'+i)))
			vals[i] = ledger.Validator{
				Address:     kps[i].Address,
				PubKey:      kps[i].PublicKeyBytes(),
				VotingPower: 100 * protocol.NoetsPerNOE,
			}
			alloc[kps[i].Address] = 100_000_000_000
		}
		vs, err := ledger.NewValidatorSet(vals)
		if err != nil {
			t.Fatal(err)
		}
		ch, err := ledger.NewChainWithCommittee(
			ledger.DefaultTestnetSchedule(),
			protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()),
			kps[0],
			alloc,
			testfixtures.NewBigramBrain(),
			vs,
		)
		if err != nil {
			t.Fatal(err)
		}
		pn := NewPeerNode(tag+"-node", ch)
		pn.DisableAutoTimers = true
		pn.DisablePBTSClock = true

		genHash := ch.GenesisHash()
		ts := ch.Tip().Header.TimestampUnix + 10
		prop1, err := ch.Validators().ProposerForRound(1, 0, ch.TipHash())
		if err != nil {
			t.Fatal(err)
		}
		var propKP1 *ncrypto.KeyPair
		for _, kp := range kps {
			if kp.Address == prop1.Address {
				propKP1 = kp
			}
		}
		blk1, err := ch.BuildCandidateBlock(propKP1, ts)
		if err != nil {
			t.Fatal(err)
		}
		qcVotes1 := make([]ledger.CommitVote, 0, 3)
		for i := 0; i < 3; i++ {
			cv, err := ledger.SignBFTVote(kps[i], genHash, 1, 0, ledger.VoteTypeCommit, blk1.Hash())
			if err != nil {
				t.Fatal(err)
			}
			qcVotes1 = append(qcVotes1, cv)
		}
		blk1.QC = &ledger.QuorumCertificate{Height: 1, Round: 0, BlockHash: blk1.Hash(), Votes: qcVotes1}
		return pn, ch, kps, blk1
	}

	// Path 1: late prevote arriving AFTER height 1 is committed (vm.Height == curH).
	t.Run("PostCommitLatePrevotePath", func(t *testing.T) {
		pn, ch, kps, blk1 := setupCluster("t3-prevote-p1")
		if err := ch.ApplyBlock(blk1); err != nil {
			t.Fatal(err)
		}
		pn.onBFTHeightCommitted(blk1)

		pv, err := ledger.SignBFTVote(kps[3], ch.GenesisHash(), 1, 0, ledger.VoteTypePrevote, blk1.Hash())
		if err != nil {
			t.Fatal(err)
		}
		pn.processBFTVote(nil, MsgPrevote, BFTVoteMsg{
			Height:    1,
			Round:     0,
			VoteType:  ledger.VoteTypePrevote,
			BlockHash: blk1.Hash(),
			Vote:      pv,
		})
		pn.bftMu.Lock()
		_, seenP1 := pn.bft.lastCommitSeenPrevotes[hrKey{Height: 1, Round: 0}][kps[3].Address]
		pn.bftMu.Unlock()
		if !seenP1 {
			t.Fatal("post-commit path did not reach LastCommit prevote handling")
		}
		if got := pn.ObservedCommitSignedHeights()[kps[3].Address]; got != 0 {
			t.Fatalf("post-commit path: prevote MUST NOT be recorded as commit signature, got height %d", got)
		}
	})

	// Path 2: prevote verified while curH==0, then enters bftMu after p.bft.height
	// has already advanced to 2 with LastCommit archived for height 1
	// (p.bft.height > vm.Height concurrent-commit path).
	t.Run("ConcurrentCommitAfterVerifyPath", func(t *testing.T) {
		pn, ch, kps, blk1 := setupCluster("t3-prevote-p2")
		// Simulate height 1 having committed into BFT LastCommit state (p.bft.height==2,
		// lastCommitHeight==1) while Chain.Height() is still 0, deterministically routing
		// vm.Height==1 past line `vm.Height == curH`, through VerifyBFTVote, and into
		// the post-lock `if p.bft.height > vm.Height` LastCommit branch.
		vs := ch.Validators()
		valIdx := make(map[ncrypto.Address]int, len(vs.Validators))
		for i, v := range vs.Validators {
			valIdx[v.Address] = i
		}
		pn.bftMu.Lock()
		pn.bft.height = 2
		pn.bft.lastCommitHeight = 1
		pn.bft.lastCommitBlockHash = blk1.Hash()
		pn.bft.lastCommitCommitRound = 0
		pn.bft.lastCommitValSet = vs
		pn.bft.lastCommitValIdx = valIdx
		pn.bft.lastCommitVotes = make([]*BFTVoteMsg, len(vs.Validators))
		pn.bft.lastCommitSeenPrevotes = make(map[hrKey]map[ncrypto.Address]BFTVoteMsg)
		pn.bft.lastCommitSeenPrecommits = make(map[hrKey]map[ncrypto.Address]BFTVoteMsg)
		pn.bftMu.Unlock()
		if ch.Height() != 0 {
			t.Fatalf("expected Chain.Height()==0 to exercise post-verify concurrent-commit path, got %d", ch.Height())
		}

		pv, err := ledger.SignBFTVote(kps[3], ch.GenesisHash(), 1, 0, ledger.VoteTypePrevote, blk1.Hash())
		if err != nil {
			t.Fatal(err)
		}
		pn.processBFTVote(nil, MsgPrevote, BFTVoteMsg{
			Height:    1,
			Round:     0,
			VoteType:  ledger.VoteTypePrevote,
			BlockHash: blk1.Hash(),
			Vote:      pv,
		})
		pn.bftMu.Lock()
		_, seenP2 := pn.bft.lastCommitSeenPrevotes[hrKey{Height: 1, Round: 0}][kps[3].Address]
		pn.bftMu.Unlock()
		if !seenP2 {
			t.Fatal("post-verify concurrent-commit path did not reach LastCommit prevote handling")
		}
		if got := pn.ObservedCommitSignedHeights()[kps[3].Address]; got != 0 {
			t.Fatalf("post-verify concurrent-commit path: prevote MUST NOT be recorded as commit signature, got height %d", got)
		}
	})
}
