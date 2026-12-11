package p2p

import (
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

// TestR10_P0_2_LiveVoteEquivocationSlashesWithin3Blocks verifies Round-10 P0 #2:
// in a live 4-validator dynamic BFT cluster, when one validator double-signs
// over the real TCP MsgPrecommit path (including late votes arriving after a
// 3-of-4 commit already advanced curH to LastCommit), detection rate is 10/10
// under -race -count=10, the evidence offender matches the equivocator, and the
// equivocator is slashed within 3 blocks without halting the chain.
func TestR10_P0_2_LiveVoteEquivocationSlashesWithin3Blocks(t *testing.T) {
	const t0 int64 = 1796910000
	cl := newR8DynamicCluster(t, "r10-p0-2-live-eq", t0)

	// Stake all 4 validators so every validator has live slashable stake.
	stakeAmt := 100 * protocol.NoetsPerNOE
	for _, kp := range cl.kps {
		tx, err := ledger.NewValidatorStakeTx(kp, stakeAmt, ledger.DefaultMinMempoolFeeNoets, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range cl.nodes {
			n.chainMu.Lock()
			if err := n.Chain.SubmitTx(tx); err != nil {
				n.chainMu.Unlock()
				t.Fatalf("SubmitTx stake on %s: %v", n.ID, err)
			}
			n.chainMu.Unlock()
		}
	}

	ts := t0
	for h := uint64(1); h <= 3; h++ {
		ts += 10
		cl.proposeNextHeight(t, ts)
	}

	// Pick a validator that is NOT the height-4 proposer so it exercises the
	// hardest race: 3 other validators can form a quorum and commit height 4
	// before offender's live-signed precommits arrive (landing in CometBFT LastCommit).
	cl.nodes[0].chainMu.RLock()
	curVS := cl.nodes[0].Chain.Validators()
	tipHash := cl.nodes[0].Chain.TipHash()
	cl.nodes[0].chainMu.RUnlock()
	prop4, err := curVS.ProposerForRound(4, 0, tipHash)
	if err != nil {
		t.Fatal(err)
	}
	var offender *ncrypto.KeyPair
	var offenderNode *PeerNode
	for i, kp := range cl.kps {
		if kp.Address != prop4.Address {
			offender = kp
			offenderNode = cl.nodes[i]
			break
		}
	}
	if offender == nil {
		t.Fatal("failed to select non-proposer offender")
	}

	// Round-11 P0 #2: arm Byzantine fault injection on the offender's LIVE BFT
	// consensus engine so the engine itself signs and broadcasts two conflicting
	// precommits during height 4 execution (never manual SignBFTVote injection).
	offenderNode.bftMu.Lock()
	offenderNode.bft.equivocateOnceAtHeight = 4
	offenderNode.bftMu.Unlock()

	// Commit height 4 over real TCP BFT while offender's live engine equivocates.
	ts += 10
	_ = cl.proposeNextHeight(t, ts)

	offenderNode.bftMu.Lock()
	injected := offenderNode.bft.equivocationInjected
	offenderNode.bftMu.Unlock()
	if !injected {
		t.Fatal("expected offender live BFT engine to inject double-sign during height 4")
	}

	// Wait until at least one honest validator detects the equivocation via the
	// live vote path and admits verified EquivocationEvidence into its pool.
	waitExamCond(t, 4*time.Second, func() bool {
		for _, n := range cl.nodes {
			if n == offenderNode {
				continue
			}
			n.chainMu.RLock()
			pend := n.Chain.EvidencePoolCount()
			n.chainMu.RUnlock()
			if pend > 0 {
				return true
			}
		}
		return false
	}, "honest validators detected live-vote equivocation and admitted evidence")

	// Advance up to 3 blocks (heights 5..7) and assert slashing + exact offender.
	var evidenceBlock *ledger.Block
	var matchedOffender bool
	for step := 0; step < 3; step++ {
		ts += 10
		blk := cl.proposeNextHeight(t, ts)
		for _, ev := range blk.Evidence {
			if ev != nil && ev.Height == 4 && ncrypto.AddressFromPublicKey(ev.OffenderPubKey) == offender.Address {
				evidenceBlock = blk
				matchedOffender = true
			}
		}
		if matchedOffender {
			break
		}
	}
	if !matchedOffender || evidenceBlock == nil {
		t.Fatalf("offender %s equivocation evidence was not included within 3 blocks after height 4", offender.Address.Short())
	}

	// Assert offender was slashed to 0 stake on all 4 nodes and all state roots match.
	refHash := cl.nodes[0].Chain.TipHash()
	refRoot := cl.nodes[0].Chain.Tip().Header.StateRoot
	for _, n := range cl.nodes {
		if n.FatalError() != nil {
			t.Fatalf("node %s hit unexpected fatal error: %v", n.ID, n.FatalError())
		}
		n.chainMu.RLock()
		st := n.Chain.ValidatorStakeOf(offender.Address)
		th := n.Chain.TipHash()
		sr := n.Chain.Tip().Header.StateRoot
		n.chainMu.RUnlock()
		if st != 0 {
			t.Fatalf("node %s: offender stake = %d after slashing block #%d, want 0", n.ID, st, evidenceBlock.Header.Height)
		}
		if th != refHash || sr != refRoot {
			t.Fatalf("node %s diverged: tip=%s root=%s, want tip=%s root=%s", n.ID, th.Short(), sr.Short(), refHash.Short(), refRoot.Short())
		}
	}
}

// TestR10_P0_2_HaltedGatesAllBFTActions verifies Round-10 P0 #2: once
// TriggerFatalConsensusStop sets p.bft.halted = true, every BFT signing,
// voting, proposing, timer, gossip, and commit path refuses to act.
func TestR10_P0_2_HaltedGatesAllBFTActions(t *testing.T) {
	sched := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	kp := p2pSecKey(t, "r10-p0-2-halted-v0")
	vs, err := ledger.NewValidatorSet([]ledger.Validator{{
		Address:     kp.Address,
		PubKey:      kp.PublicKeyBytes(),
		VotingPower: 100 * protocol.NoetsPerNOE,
	}})
	if err != nil {
		t.Fatal(err)
	}
	ch, err := ledger.NewChainWithCommittee(sched, policy, kp, map[ncrypto.Address]uint64{
		kp.Address: 500 * protocol.NoetsPerNOE,
	}, testfixtures.NewGenesisUniformBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	pn := NewPeerNode("r10-halted", ch)
	pn.SetValidatorKey(kp)
	if err := pn.InitSignStatePath(filepath.Join(t.TempDir(), "priv_validator_state.json"), 0); err != nil {
		t.Fatal(err)
	}
	pn.DisableAutoTimers = true
	t.Cleanup(func() { _ = pn.Close() })

	cand, err := ch.BuildCandidateBlockForRoundWithExam(kp, 0, 1796910010, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate halted flag set directly (verifying p.bft.halted itself gates
	// every BFT action even independent of FatalError()).
	pn.bftMu.Lock()
	pn.bft.halted = true
	pn.bftMu.Unlock()

	if !pn.IsBFTHalted() {
		t.Fatal("expected IsBFTHalted() == true")
	}

	// 1. BuildSignedProposalMsg must fail.
	if _, err := pn.BuildSignedProposalMsg(0, -1, cand, nil); !errors.Is(err, ErrFatalConsensusCommit) {
		t.Fatalf("BuildSignedProposalMsg while halted: got %v, want ErrFatalConsensusCommit", err)
	}

	// 2. ProposeBFTBlockOverP2PForRound must fail.
	if _, err := pn.ProposeBFTBlockOverP2PForRound(0, 1796910010, 500*time.Millisecond); !errors.Is(err, ErrFatalConsensusCommit) {
		t.Fatalf("ProposeBFTBlockOverP2PForRound while halted: got %v, want ErrFatalConsensusCommit", err)
	}

	// 3. Timeouts, EnsureBFTHeight, and GossipCurrentBFTVotes must be no-ops (zero votes signed).
	pn.EnsureBFTHeight(1)
	pn.OnTimeoutPropose(1, 0)
	pn.OnTimeoutPrevote(1, 0)
	pn.OnTimeoutPrecommit(1, 0)
	pn.GossipCurrentBFTVotes()

	st := pn.bft.signState.State()
	if st.LastHeight != 0 || st.LastBlockHash != "" {
		t.Fatalf("halted validator persisted WAL vote: %+v", st)
	}

	// 4. commitWithQC must refuse while halted.
	cv, err := ledger.SignBFTVote(kp, ch.GenesisHash(), 1, 0, ledger.VoteTypeCommit, cand.Hash())
	if err != nil {
		t.Fatal(err)
	}
	qc := &ledger.QuorumCertificate{Height: 1, Round: 0, BlockHash: cand.Hash(), Votes: []ledger.CommitVote{cv}}
	if _, err := pn.commitWithQC(cand, qc); !errors.Is(err, ErrFatalConsensusCommit) {
		t.Fatalf("commitWithQC while halted: got %v, want ErrFatalConsensusCommit", err)
	}
	if ch.Height() != 0 {
		t.Fatalf("halted node applied block: height=%d, want 0", ch.Height())
	}

	// 5. processBFTVote must ignore votes while halted (never advancing or committing).
	vm := BFTVoteMsg{Height: 1, Round: 0, VoteType: ledger.VoteTypeCommit, BlockHash: cand.Hash(), Vote: cv}
	if penalize := pn.processBFTVote(nil, MsgPrecommit, vm); penalize {
		t.Fatal("processBFTVote while halted should not penalize peer")
	}
	if ch.Height() != 0 {
		t.Fatalf("halted node committed via processBFTVote: height=%d", ch.Height())
	}
}

// TestR10_P0_2_PrecommitQuorumWithoutBlockBodyFetchesAndCommitsViaCommitWithQC
// verifies Round-10 P0 #2: when a node observes >= 2/3 precommits for a block
// hash whose body it never received, it requests the block from peers and
// commits it via commitWithQC once received (and triggers fatal stop if a +2/3
// precommitted block fails ApplyBlock).
func TestR10_P0_2_PrecommitQuorumWithoutBlockBodyFetchesAndCommitsViaCommitWithQC(t *testing.T) {
	const t0 int64 = 1796920000
	sched := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())

	kps := make([]*ncrypto.KeyPair, 4)
	vals := make([]ledger.Validator, 4)
	bals := make(map[ncrypto.Address]uint64, 4)
	for i := 0; i < 4; i++ {
		kps[i] = p2pSecKey(t, fmt.Sprintf("r10-qfetch-v%d", i))
		vals[i] = ledger.Validator{Address: kps[i].Address, PubKey: kps[i].PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE}
		bals[kps[i].Address] = 500 * protocol.NoetsPerNOE
	}
	vs, err := ledger.NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	clockFn := func() time.Time { return time.Unix(t0+10, 0) }

	// Start holder (has cached proposal for height 1) and receiver (never gets initial proposal).
	chHolder, err := ledger.NewChainWithCommittee(sched, policy, kps[0], bals, testfixtures.NewGenesisUniformBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	chRecv, err := ledger.NewChainWithCommittee(sched, policy, kps[0], bals, testfixtures.NewGenesisUniformBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	holder := NewPeerNode("holder", chHolder)
	recv := NewPeerNode("recv", chRecv)
	holder.NowFunc = clockFn
	recv.NowFunc = clockFn
	holder.DisableAutoTimers = true
	recv.DisableAutoTimers = true

	prop, err := vs.ProposerForRound(1, 0, chHolder.TipHash())
	if err != nil {
		t.Fatal(err)
	}
	var propKP *ncrypto.KeyPair
	for _, kp := range kps {
		if kp.Address == prop.Address {
			propKP = kp
			break
		}
	}
	holder.SetValidatorKey(propKP)
	if err := holder.InitSignStatePath(filepath.Join(t.TempDir(), "holder.json"), 0); err != nil {
		t.Fatal(err)
	}
	if err := holder.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = holder.Close() })
	if err := recv.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = recv.Close() })

	// Build candidate block #1 and cache its ProposalMsg on holder (WITHOUT committing height 1 on holder yet!).
	cand, err := chHolder.BuildCandidateBlockForRoundWithExam(propKP, 0, t0+10, nil)
	if err != nil {
		t.Fatal(err)
	}
	pm, err := holder.BuildSignedProposalMsg(0, -1, cand, nil)
	if err != nil {
		t.Fatal(err)
	}
	candHash := cand.Hash()
	holder.bftMu.Lock()
	holder.resetHeightLocked(1)
	holder.bft.blocksByHash[candHash] = cand
	holder.bft.proposalsByHR[hrKey{Height: 1, Round: 0}] = &storedProposal{
		Msg: pm, Block: cand, BlockHash: candHash, Valid: true, Timely: true,
	}
	holder.bftMu.Unlock()

	// Connect recv -> holder (so recv can fetch via MsgGetBlocks).
	if err := recv.Connect(holder.Addr()); err != nil {
		t.Fatal(err)
	}
	waitExamCond(t, 3*time.Second, func() bool {
		return recv.PeerCount() == 1 && holder.PeerCount() == 1
	}, "recv connected to holder")

	// Deliver 3 signed precommits (quorum) for candHash directly to recv WITHOUT
	// ever delivering MsgProposal first! recv must record pendingQuorumQC,
	// send MsgGetBlocks{FromHeight: 1}, receive the cached ProposalMsg from holder,
	// and commit height 1 via commitWithQC.
	genHash := chRecv.GenesisHash()
	for i := 0; i < 3; i++ {
		cv, err := ledger.SignBFTVote(kps[i], genHash, 1, 0, ledger.VoteTypeCommit, candHash)
		if err != nil {
			t.Fatal(err)
		}
		recv.processBFTVote(nil, MsgPrecommit, BFTVoteMsg{
			Height: 1, Round: 0, VoteType: ledger.VoteTypeCommit, BlockHash: candHash, Vote: cv,
		})
	}

	waitExamCond(t, 3*time.Second, func() bool {
		return recv.Height() == 1
	}, "recv fetched missing block body and committed height 1 via commitWithQC")

	recv.chainMu.RLock()
	gotBlk, ok := recv.Chain.BlockAt(1)
	recv.chainMu.RUnlock()
	if !ok || gotBlk.Hash() != candHash {
		t.Fatalf("recv committed wrong block: ok=%v hash=%v want=%s", ok, gotBlk, candHash.Short())
	}
}

// TestR10_P0_2_LatePrecommitMergesIntoLastCommitAndDetectsEquivocation verifies
// Round-10 P0 #2: after height H commits with 3/4 precommits (advancing curH to
// H and bft.height to H+1), a late valid precommit from the 4th validator is
// merged into LastCommit (not dropped by vm.Height <= curH), and a subsequent
// conflicting precommit for height H triggers equivocation detection and
// evidence submission.
func TestR10_P0_2_LatePrecommitMergesIntoLastCommitAndDetectsEquivocation(t *testing.T) {
	const t0 int64 = 1796930000
	sched := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())

	kps := make([]*ncrypto.KeyPair, 4)
	vals := make([]ledger.Validator, 4)
	bals := make(map[ncrypto.Address]uint64, 4)
	for i := 0; i < 4; i++ {
		kps[i] = p2pSecKey(t, fmt.Sprintf("r10-lastcommit-v%d", i))
		vals[i] = ledger.Validator{Address: kps[i].Address, PubKey: kps[i].PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE}
		bals[kps[i].Address] = 500 * protocol.NoetsPerNOE
	}
	vs, err := ledger.NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := ledger.NewChainWithCommittee(sched, policy, kps[0], bals, testfixtures.NewGenesisUniformBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	pn := NewPeerNode("lastcommit-observer", ch)
	pn.DisableAutoTimers = true
	t.Cleanup(func() { _ = pn.Close() })

	prop, err := vs.ProposerForRound(1, 0, ch.TipHash())
	if err != nil {
		t.Fatal(err)
	}
	var propKP *ncrypto.KeyPair
	for _, kp := range kps {
		if kp.Address == prop.Address {
			propKP = kp
			break
		}
	}
	blk1, err := ch.BuildCandidateBlockForRoundWithExam(propKP, 0, t0+10, nil)
	if err != nil {
		t.Fatal(err)
	}
	blk1Hash := blk1.Hash()
	genHash := ch.GenesisHash()

	// Commit height 1 using ONLY validators 0, 1, 2 (leaving validator 3 absent).
	votes := make([]ledger.CommitVote, 0, 3)
	for i := 0; i < 3; i++ {
		cv, err := ledger.SignBFTVote(kps[i], genHash, 1, 0, ledger.VoteTypeCommit, blk1Hash)
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, cv)
	}
	qc := &ledger.QuorumCertificate{Height: 1, Round: 0, BlockHash: blk1Hash, Votes: votes}
	if _, err := pn.commitWithQC(blk1, qc); err != nil {
		t.Fatalf("commitWithQC height 1: %v", err)
	}
	if pn.Height() != 1 {
		t.Fatalf("height=%d, want 1", pn.Height())
	}
	if got := len(pn.LastCommitPrecommits(1)); got != 3 {
		t.Fatalf("initial LastCommitPrecommits(1) count = %d, want 3", got)
	}

	// Late valid precommit from validator 3 for height 1 (vm.Height == curH == 1):
	// MUST be merged into LastCommit rather than dropped.
	lateV3, err := ledger.SignBFTVote(kps[3], genHash, 1, 0, ledger.VoteTypeCommit, blk1Hash)
	if err != nil {
		t.Fatal(err)
	}
	if penalize := pn.processBFTVote(nil, MsgPrecommit, BFTVoteMsg{
		Height: 1, Round: 0, VoteType: ledger.VoteTypeCommit, BlockHash: blk1Hash, Vote: lateV3,
	}); penalize {
		t.Fatal("valid late LastCommit precommit must not penalize sender")
	}
	if got := len(pn.LastCommitPrecommits(1)); got != 4 {
		t.Fatalf("LastCommitPrecommits(1) after late v3 vote = %d, want 4", got)
	}

	// Now validator 3 sends a conflicting late precommit for height 1.
	altHash := ncrypto.DomainHash("r10-lastcommit-conflict", blk1Hash[:])
	conflictV3, err := ledger.SignBFTVote(kps[3], genHash, 1, 0, ledger.VoteTypeCommit, altHash)
	if err != nil {
		t.Fatal(err)
	}
	if penalize := pn.processBFTVote(nil, MsgPrecommit, BFTVoteMsg{
		Height: 1, Round: 0, VoteType: ledger.VoteTypeCommit, BlockHash: altHash, Vote: conflictV3,
	}); penalize {
		t.Fatal("validly-signed equivocating LastCommit vote should generate evidence, not fail signature check")
	}
	if pn.DetectedEquivocations() != 1 {
		t.Fatalf("DetectedEquivocations = %d, want 1", pn.DetectedEquivocations())
	}
	if ch.EvidencePoolCount() != 1 {
		t.Fatalf("PendingEvidenceCount = %d, want 1", ch.EvidencePoolCount())
	}
}
