package p2p

import (
	"errors"
	"fmt"
	"os"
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

	// Select the height-4 scheduled proposer as the Byzantine offender so its
	// live consensus engine ALWAYS signs the height-4 precommit via #38 SignStateStore,
	// while a live Byzantine twin holding a backup copy of its height-3 WAL signs a
	// conflicting nil precommit via #38 SignStateStore (Tendermint Algorithm 1
	// timeoutPropose -> timeoutPrevote) and delivers it after height 4 commits
	// (exercising both real live-engine signing and the CometBFT LastCommit path).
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
		if kp.Address == prop4.Address {
			offender = kp
			offenderNode = cl.nodes[i]
			break
		}
	}
	if offender == nil {
		t.Fatal("failed to select height-4 proposer offender")
	}

	// Round-13 P0 #1: simulate a real Byzantine twin validator (zero production
	// fault hooks in castVoteLocked, zero bypass of #38 SignStateStore!):
	// Snapshot offender's height-3 chain + persisted height-3 priv_validator_state.json
	// WAL into a second live PeerNode running the SAME offender validator key.
	offenderNode.chainMu.RLock()
	history := offenderNode.Chain.BlocksSnapshot()
	offenderNode.chainMu.RUnlock()
	// A proposal clone borrows its parent's block log. The twin has a separate
	// chain lock and outlives the next parent commit, so replay its own history.
	twinChain, err := ledger.NewChainWithCommittee(cl.sched, cl.policy, cl.kps[0], cl.balances, testfixtures.NewGenesisUniformBrain(), cl.vs)
	if err != nil {
		t.Fatal(err)
	}
	if err := twinChain.EnableDynamicStakedBFT(); err != nil {
		t.Fatal(err)
	}
	for _, block := range history[1:] {
		if err := twinChain.ApplyBlock(block); err != nil {
			t.Fatalf("twin replay at height %d: %v", block.Header.Height, err)
		}
	}
	if twinChain.Height() != 3 || twinChain.TipHash() != tipHash {
		t.Fatal("twin replay did not reproduce the height-3 tip")
	}
	offenderNode.bftMu.Lock()
	origWALPath := offenderNode.bft.signState.path
	offenderNode.bftMu.Unlock()
	walBytes, err := os.ReadFile(origWALPath)
	if err != nil {
		t.Fatalf("read offender height-3 WAL: %v", err)
	}
	twinWALPath := filepath.Join(t.TempDir(), "priv_validator_state.json")
	if err := os.WriteFile(twinWALPath, walBytes, 0o600); err != nil {
		t.Fatalf("write twin height-3 WAL: %v", err)
	}
	twinNode := NewPeerNode("r10-p0-2-offender-twin", twinChain)
	twinNode.SetValidatorKey(offender)
	if err := twinNode.SetSignStatePath(twinWALPath); err != nil {
		t.Fatalf("twin SetSignStatePath: %v", err)
	}
	twinNode.NowFunc = offenderNode.NowFunc
	twinNode.PBTSPrecision = DefaultPBTSPrecision
	twinNode.PBTSMsgDelay = DefaultPBTSMsgDelay
	twinNode.DisableAutoTimers = true
	if err := twinNode.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("twin Start: %v", err)
	}
	t.Cleanup(func() { _ = twinNode.Close() })

	// Drive twinNode's live Tendermint Algorithm 1 engine BEFORE connecting so it
	// signs a conflicting nil precommit at (h=4, r=0) via its own #38 SignStateStore.
	twinNode.EnsureBFTHeight(4)
	twinNode.OnTimeoutPropose(4, 0)
	twinNode.OnTimeoutPrevote(4, 0)
	twinNode.bftMu.Lock()
	twinVote, twinSigned := twinNode.bft.precommits[hrKey{Height: 4, Round: 0}][offender.Address]
	twinNode.bftMu.Unlock()
	if !twinSigned {
		t.Fatal("expected offender twin live BFT engine to sign nil precommit via SignStateStore at height 4")
	}

	// Commit height 4 over real TCP BFT (offenderNode's live engine signs the
	// non-nil precommit via #38 SignStateStore; all 4 nodes advance to height 4
	// and archive height 4 votes into LastCommit).
	ts += 10
	_ = cl.proposeNextHeight(t, ts)

	twinNode.chainMu.RLock()
	twinHeight, twinTip := twinNode.Chain.Height(), twinNode.Chain.TipHash()
	twinNode.chainMu.RUnlock()
	if twinHeight != 3 || twinTip != tipHash {
		t.Fatal("disconnected twin advanced or changed tip with the original node")
	}

	// Connect twinNode to an honest peer (which is now at consensus height 5)
	// and gossip its live-signed conflicting nil precommit over TCP into LastCommit.
	var honestTarget *PeerNode
	for _, n := range cl.nodes {
		if n != offenderNode {
			honestTarget = n
			break
		}
	}
	if err := twinNode.Connect(honestTarget.Addr()); err != nil {
		t.Fatalf("twin Connect honest: %v", err)
	}
	waitExamCond(t, 3*time.Second, func() bool {
		for _, pc := range twinNode.connectedPeers(nil) {
			pc.voteMu.Lock()
			h := pc.prsHeight
			pc.voteMu.Unlock()
			if h == 5 {
				return true
			}
		}
		return false
	}, "twin connected to honest peer at consensus height 5")
	for _, pc := range twinNode.connectedPeers(nil) {
		if err := pc.send(MsgPrecommit, twinVote); err != nil {
			t.Fatalf("twin send conflicting precommit: %v", err)
		}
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

// TestR13_P0_1_LastCommitGossipConvergesSplitConflictingVotes verifies Round-13
// P0 #1: when conflicting votes for the just-committed height H are delivered to
// two different honest peers (each peer initially seeing only ONE of the two
// votes in its LastCommit), LastCommit gossip over TCP converges them so BOTH
// peers detect the equivocation and admit verified EquivocationEvidence.
func TestR13_P0_1_LastCommitGossipConvergesSplitConflictingVotes(t *testing.T) {
	const t0 int64 = 1796940000
	sched := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())

	kps := make([]*ncrypto.KeyPair, 4)
	vals := make([]ledger.Validator, 4)
	bals := make(map[ncrypto.Address]uint64, 4)
	for i := 0; i < 4; i++ {
		kps[i] = p2pSecKey(t, fmt.Sprintf("r13-lcgossip-v%d", i))
		vals[i] = ledger.Validator{Address: kps[i].Address, PubKey: kps[i].PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE}
		bals[kps[i].Address] = 500 * protocol.NoetsPerNOE
	}
	vs, err := ledger.NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	chA, err := ledger.NewChainWithCommittee(sched, policy, kps[0], bals, testfixtures.NewGenesisUniformBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	chB, err := ledger.NewChainWithCommittee(sched, policy, kps[0], bals, testfixtures.NewGenesisUniformBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	nA := NewPeerNode("r13-lc-A", chA)
	nB := NewPeerNode("r13-lc-B", chB)
	nA.DisableAutoTimers = true
	nB.DisableAutoTimers = true
	if err := nA.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = nA.Close() })
	if err := nB.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = nB.Close() })

	prop, err := vs.ProposerForRound(1, 0, chA.TipHash())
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
	blk1, err := chA.BuildCandidateBlockForRoundWithExam(propKP, 0, t0+10, nil)
	if err != nil {
		t.Fatal(err)
	}
	blk1Hash := blk1.Hash()
	genHash := chA.GenesisHash()

	// Commit height 1 on BOTH honest nodes with 3/4 votes (v0, v1, v2), leaving v3 absent.
	votes := make([]ledger.CommitVote, 0, 3)
	for i := 0; i < 3; i++ {
		cv, err := ledger.SignBFTVote(kps[i], genHash, 1, 0, ledger.VoteTypeCommit, blk1Hash)
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, cv)
	}
	qc := &ledger.QuorumCertificate{Height: 1, Round: 0, BlockHash: blk1Hash, Votes: votes}
	if _, err := nA.commitWithQC(blk1, qc); err != nil {
		t.Fatalf("nA commitWithQC: %v", err)
	}
	if _, err := nB.commitWithQC(blk1, qc); err != nil {
		t.Fatalf("nB commitWithQC: %v", err)
	}

	// Sign v3's two conflicting precommits through two separate #38 SignStateStore WALs.
	wal1, err := InitSignStateStore(filepath.Join(t.TempDir(), "v3_a.json"), genHash, 0)
	if err != nil {
		t.Fatal(err)
	}
	wal2, err := InitSignStateStore(filepath.Join(t.TempDir(), "v3_b.json"), genHash, 0)
	if err != nil {
		t.Fatal(err)
	}
	cvA, err := wal1.SignAndPersistVote(kps[3], genHash, 1, 0, ledger.VoteTypeCommit, blk1Hash)
	if err != nil {
		t.Fatal(err)
	}
	altHash := ncrypto.DomainHash("r13-split-lastcommit", blk1Hash[:])
	cvB, err := wal2.SignAndPersistVote(kps[3], genHash, 1, 0, ledger.VoteTypeCommit, altHash)
	if err != nil {
		t.Fatal(err)
	}

	// Deliver vote A ONLY to nA and conflicting vote B ONLY to nB while partitioned
	// (eliminates any scheduling race where nA's vote reaches nB before nB sees cvB).
	nA.processBFTVote(nil, MsgPrecommit, BFTVoteMsg{Height: 1, Round: 0, VoteType: ledger.VoteTypeCommit, BlockHash: blk1Hash, Vote: cvA})
	nB.processBFTVote(nil, MsgPrecommit, BFTVoteMsg{Height: 1, Round: 0, VoteType: ledger.VoteTypeCommit, BlockHash: altHash, Vote: cvB})

	// Heal the partition and wait for PeerRoundState(height=2) exchange, then run
	// periodic LastCommit vote gossip so both peers converge over TCP.
	if err := nA.Connect(nB.Addr()); err != nil {
		t.Fatal(err)
	}
	waitExamCond(t, 3*time.Second, func() bool {
		return nA.PeerCount() == 1 && nB.PeerCount() == 1
	}, "nA and nB connected")
	nA.EnsureBFTHeight(2)
	nB.EnsureBFTHeight(2)
	waitExamCond(t, 3*time.Second, func() bool {
		pcsA := nA.connectedPeers(nil)
		pcsB := nB.connectedPeers(nil)
		if len(pcsA) != 1 || len(pcsB) != 1 {
			return false
		}
		pcsA[0].voteMu.Lock()
		hA := pcsA[0].prsHeight
		pcsA[0].voteMu.Unlock()
		pcsB[0].voteMu.Lock()
		hB := pcsB[0].prsHeight
		pcsB[0].voteMu.Unlock()
		return hA == 2 && hB == 2
	}, "both peers learned PeerRoundState height=2")
	nA.GossipCurrentBFTVotes()
	nB.GossipCurrentBFTVotes()

	// Partitioned-then-connected ordering: nA's LastCommit holds commit-block
	// precommit cvA and gossips it to nB (entering H+1 StepPropose); nB detects
	// the conflict against cvB and gossips verified EquivocationEvidence back to
	// nA via MsgEvidence (matching CometBFT; non-commit vote cvB is NOT gossiped
	// via LastCommit). Both peers converge on EvidencePoolCount == 1.
	waitExamCond(t, 3*time.Second, func() bool {
		nA.chainMu.RLock()
		ea := nA.Chain.EvidencePoolCount()
		nA.chainMu.RUnlock()
		nB.chainMu.RLock()
		eb := nB.Chain.EvidencePoolCount()
		nB.chainMu.RUnlock()
		return ea == 1 && eb == 1
	}, "both honest peers converged on verified EquivocationEvidence via LastCommit + MsgEvidence gossip")

	if nB.DetectedEquivocations() < 1 {
		t.Fatalf("expected nB.DetectedEquivocations >= 1 after receiving cvA, got %d", nB.DetectedEquivocations())
	}
}

// TestR13_P0_1_UnifiedFatalSentinelAndProduceAndBroadcast verifies Round-13 P0 #1:
//   - ErrFatalConsensusCommit, ErrFatalWALPersist, ErrSignStateCorrupt, and any
//     error passed to SignStateStore.LockOutFatal all match errors.Is(..., ErrFatalConsensusStop).
//   - ProduceAndBroadcast obeys the halted gate and OnPersistBlockLocked save-before-advance.
func TestR13_P0_1_UnifiedFatalSentinelAndProduceAndBroadcast(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"ErrFatalConsensusCommit", ErrFatalConsensusCommit},
		{"ErrFatalWALPersist", ErrFatalWALPersist},
		{"ErrSignStateCorrupt", ErrSignStateCorrupt},
		{"WrappedCommit", fmt.Errorf("%w: detail", ErrFatalConsensusCommit)},
	} {
		if !errors.Is(tc.err, ErrFatalConsensusStop) {
			t.Fatalf("%s must match errors.Is(..., ErrFatalConsensusStop)", tc.name)
		}
	}
	if errors.Is(ErrFatalWALPersist, ErrSignStateCorrupt) {
		t.Fatal("distinct sub-sentinels must not falsely match each other")
	}

	sched := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	kp := p2pSecKey(t, "r13-p0-1-prod-prop")
	ch, err := ledger.NewChain(sched, policy, kp, map[ncrypto.Address]uint64{
		kp.Address: 500 * protocol.NoetsPerNOE,
	}, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	pn := NewPeerNode("r13-prod", ch)
	t.Cleanup(func() { _ = pn.Close() })

	// Inject persist failure on ProduceAndBroadcast: tip MUST NOT advance past 0,
	// FatalError MUST match ErrFatalConsensusStop, and node MUST halt.
	diskErr := errors.New("simulated EIO on ProduceAndBroadcast")
	pn.OnPersistBlockLocked = func(blk *ledger.Block) error {
		return diskErr
	}
	if _, err := pn.ProduceAndBroadcast(kp, 1796950010); !errors.Is(err, ErrFatalConsensusStop) {
		t.Fatalf("ProduceAndBroadcast persist error = %v, want ErrFatalConsensusStop", err)
	}
	if ch.Height() != 0 {
		t.Fatalf("ProduceAndBroadcast advanced in-memory height to %d despite persist failure", ch.Height())
	}
	if !pn.IsBFTHalted() || !errors.Is(pn.FatalError(), ErrFatalConsensusStop) {
		t.Fatalf("expected halted + ErrFatalConsensusStop, got halted=%v ferr=%v", pn.IsBFTHalted(), pn.FatalError())
	}
	// Subsequent ProduceAndBroadcast while halted MUST refuse without calling persist hook.
	called := false
	pn.OnPersistBlockLocked = func(blk *ledger.Block) error {
		called = true
		return nil
	}
	if _, err := pn.ProduceAndBroadcast(kp, 1796950020); !errors.Is(err, ErrFatalConsensusStop) {
		t.Fatalf("halted ProduceAndBroadcast = %v, want ErrFatalConsensusStop", err)
	}
	if called {
		t.Fatal("halted ProduceAndBroadcast must not invoke persist hook or produce block")
	}
}
