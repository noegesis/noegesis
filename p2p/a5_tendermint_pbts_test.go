package p2p

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

type a5Cluster struct {
	kps        []*ncrypto.KeyPair
	vs         *ledger.ValidatorSet
	nodes      []*PeerNode
	nodeByAddr map[ncrypto.Address]*PeerNode
	kpByAddr   map[ncrypto.Address]*ncrypto.KeyPair
	simNow     *atomic.Int64
	sched      ledger.EpochSchedule
	balances   map[ncrypto.Address]uint64
}

func newA5Cluster(t *testing.T, tag string, sched ledger.EpochSchedule, startUnix int64, connectAll bool, disableTimers bool) *a5Cluster {
	t.Helper()
	kps := make([]*ncrypto.KeyPair, 4)
	vals := make([]ledger.Validator, 4)
	kpByAddr := make(map[ncrypto.Address]*ncrypto.KeyPair, 4)
	for i := 0; i < 4; i++ {
		kp := p2pSecKey(t, fmt.Sprintf("%s-v%d", tag, i))
		kps[i] = kp
		kpByAddr[kp.Address] = kp
		vals[i] = ledger.Validator{
			Address:     kp.Address,
			PubKey:      kp.PublicKeyBytes(),
			VotingPower: 100 * protocol.NoetsPerNOE,
		}
	}
	vs, err := ledger.NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	simNow := &atomic.Int64{}
	simNow.Store(startUnix)
	clockFn := func() time.Time { return time.Unix(simNow.Load(), 0) }
	balances := map[ncrypto.Address]uint64{kps[0].Address: 100 * protocol.NoetsPerNOE}

	nodes := make([]*PeerNode, 4)
	nodeByAddr := make(map[ncrypto.Address]*PeerNode, 4)
	for i, kp := range kps {
		ch, err := ledger.NewChainWithCommittee(sched, protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations()), kps[0], balances, testfixtures.NewGenesisUniformBrain(), vs)
		if err != nil {
			t.Fatal(err)
		}
		pn := NewPeerNode(fmt.Sprintf("%s-%d", tag, i), ch)
		pn.SetValidatorKey(kp)
		if err := pn.InitSignStatePath(filepath.Join(t.TempDir(), "priv_validator_state.json"), 0); err != nil {
			t.Fatal(err)
		}
		pn.NowFunc = clockFn
		pn.PBTSPrecision = DefaultPBTSPrecision
		pn.PBTSMsgDelay = DefaultPBTSMsgDelay
		pn.DisableAutoTimers = disableTimers
		pn.TimeoutPropose = 1500 * time.Millisecond
		pn.TimeoutPrevote = 150 * time.Millisecond
		pn.TimeoutPrecommit = 120 * time.Millisecond
		pn.TimeoutDelta = 200 * time.Millisecond
		if err := pn.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pn.Close() })
		nodes[i] = pn
		nodeByAddr[kp.Address] = pn
	}
	if connectAll {
		for i := 0; i < 4; i++ {
			for j := i + 1; j < 4; j++ {
				if err := nodes[i].Connect(nodes[j].Addr()); err != nil {
					t.Fatal(err)
				}
			}
		}
		waitExamCond(t, 2*time.Second, func() bool {
			for _, n := range nodes {
				if n.PeerCount() < 3 {
					return false
				}
			}
			return true
		}, "all 4 A5 validators connected")
	}
	return &a5Cluster{
		kps:        kps,
		vs:         vs,
		nodes:      nodes,
		nodeByAddr: nodeByAddr,
		kpByAddr:   kpByAddr,
		simNow:     simNow,
		sched:      sched,
		balances:   balances,
	}
}

func makeSignedProposal(t *testing.T, kp *ncrypto.KeyPair, genHash ncrypto.Hash, round uint32, vr int64, blk *ledger.Block, pol []ledger.CommitVote) *ProposalMsg {
	t.Helper()
	wb, err := toWireBlock(blk)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := ledger.SignProposal(kp, genHash, blk.Header.Height, round, vr, blk.Hash())
	if err != nil {
		t.Fatal(err)
	}
	return &ProposalMsg{
		Height:         blk.Header.Height,
		Round:          round,
		ValidRound:     vr,
		Block:          wb,
		POLPrevotes:    pol,
		Proposer:       kp.Address,
		ProposerPubKey: kp.PublicKeyBytes(),
		ProposerSig:    sig,
	}
}

// TestA5TendermintSafetyNoConflictingCommits verifies Tendermint Lemma 1-2
// safety (SPEC-003 §4.5.7 #1): a Byzantine Round-0 proposer equivocates by
// sending conflicting proposals B_A and B_B to partitioned honest subsets.
// No two honest validators can ever commit conflicting blocks at height 1.
func TestA5TendermintSafetyNoConflictingCommits(t *testing.T) {
	const t0 int64 = 1_800_000_000
	cl := newA5Cluster(t, "a5-safety", ledger.DefaultTestnetSchedule(), t0, false, true)
	genHash := cl.nodes[0].Chain.GenesisHash()
	prop0Val := mustProposerForRound(t, cl.vs, 1, 0, genHash)
	prop0KP := cl.kpByAddr[prop0Val.Address]
	prop0Node := cl.nodeByAddr[prop0Val.Address]

	var honest []*PeerNode
	for _, n := range cl.nodes {
		if n != prop0Node {
			honest = append(honest, n)
		}
	}
	// Honest validators are connected to each other, while Byzantine proposer injects
	// B_A to honest[0..1] and B_B to honest[2].
	if err := honest[0].Connect(honest[1].Addr()); err != nil {
		t.Fatal(err)
	}
	if err := honest[1].Connect(honest[2].Addr()); err != nil {
		t.Fatal(err)
	}
	if err := honest[0].Connect(honest[2].Addr()); err != nil {
		t.Fatal(err)
	}
	waitExamCond(t, 2*time.Second, func() bool {
		return honest[0].PeerCount() >= 2 && honest[1].PeerCount() >= 2 && honest[2].PeerCount() >= 2
	}, "3 honest validators meshed")

	candA, err := prop0Node.Chain.BuildCandidateBlockForRound(prop0KP, 0, t0)
	if err != nil {
		t.Fatal(err)
	}
	candB, err := prop0Node.Chain.BuildCandidateBlockForRound(prop0KP, 0, t0+1)
	if err != nil {
		t.Fatal(err)
	}
	if candA.Hash() == candB.Hash() {
		t.Fatalf("candA and candB must have distinct hashes")
	}

	pmA := makeSignedProposal(t, prop0KP, genHash, 0, -1, candA, nil)
	pmB := makeSignedProposal(t, prop0KP, genHash, 0, -1, candB, nil)

	// Byzantine proposer equivocates: sends B_A to honest[0] and B_B to honest[2],
	// AND injects equivocating prevotes for BOTH B_A and B_B!
	honest[0].processProposalMsg(nil, pmA)
	honest[1].processProposalMsg(nil, pmA)
	honest[2].processProposalMsg(nil, pmB)

	pvA, _ := ledger.SignPrevote(prop0KP, genHash, 1, 0, candA.Hash())
	pvB, _ := ledger.SignPrevote(prop0KP, genHash, 1, 0, candB.Hash())
	for _, h := range honest[:2] {
		h.processBFTVote(nil, MsgPrevote, BFTVoteMsg{Height: 1, Round: 0, VoteType: ledger.VoteTypePrevote, BlockHash: candA.Hash(), Vote: pvA})
	}
	honest[2].processBFTVote(nil, MsgPrevote, BFTVoteMsg{Height: 1, Round: 0, VoteType: ledger.VoteTypePrevote, BlockHash: candB.Hash(), Vote: pvB})

	// Wait deterministically for Round-0 prevote gossip propagation so honest[0] and
	// honest[1] have either committed height 1 or locked on candA (2/3+ prevotes from
	// prop0 + honest[0] + honest[1]) before advancing round timeouts.
	waitExamCond(t, 2*time.Second, func() bool {
		for _, h := range honest[:2] {
			if h.Height() >= 1 {
				continue
			}
			h.bftMu.Lock()
			locked := h.bft.lockedRound == 0 && h.bft.lockedBlockHash == candA.Hash()
			h.bftMu.Unlock()
			if !locked {
				return false
			}
		}
		return true
	}, "honest[0..1] round-0 lock or commit on candA")

	// Check safety invariant: if ANY honest nodes committed height 1, they MUST agree
	// on the exact same BlockHash (never conflicting commits!).
	var committedHash ncrypto.Hash
	for _, h := range honest {
		h.chainMu.RLock()
		if h.Chain.Height() >= 1 {
			bh := h.Chain.BlocksSnapshot()[1].Hash()
			if committedHash.IsZero() {
				committedHash = bh
			} else if committedHash != bh {
				h.chainMu.RUnlock()
				t.Fatalf("SAFETY VIOLATION: honest node %s committed %s != %s", h.ID, bh.Short(), committedHash.Short())
			}
		}
		h.chainMu.RUnlock()
	}

	// Even if Round 0 didn't commit yet, honest[0..1] locked on candA (or all 3 can
	// advance to Round 1 and converge on a single hash). Verify all 3 converge safely!
	for _, h := range honest {
		h.OnTimeoutPrevote(1, 0)
		h.OnTimeoutPrecommit(1, 0)
	}
	r1Prop := mustProposerForRound(t, cl.vs, 1, 1, genHash)
	r1Node := cl.nodeByAddr[r1Prop.Address]
	if _, err := r1Node.ProposeBFTBlockOverP2PForRound(1, t0+2, 3*time.Second); err != nil {
		// If already committed in Round 0, height is already 1 -> check below.
		if r1Node.Height() == 0 {
			t.Fatalf("round-1 convergence failed after Byzantine equivocation: %v", err)
		}
	}
	waitExamCond(t, 2*time.Second, func() bool {
		for _, h := range honest {
			if h.Height() < 1 {
				return false
			}
		}
		return true
	}, "all 3 honest validators converged safely on height 1")

	ref := honest[0].Chain.BlocksSnapshot()[1].Hash()
	for _, h := range honest[1:] {
		if got := h.Chain.BlocksSnapshot()[1].Hash(); got != ref {
			t.Fatalf("SAFETY VIOLATION after Round 1: %s committed %s != %s", h.ID, got.Short(), ref.Short())
		}
	}
}

// TestA5TendermintLivenessAfterLockedProposerCrash verifies SPEC-003 §4.5.7 #2
// AND the PBTS+POL interaction requirement:
//  1. Round-0 proposer drives surviving honest validators into a prevote POL lock on B_0
//     (timestamp T0) and crashes BEFORE precommit quorum completes.
//  2. Wall clock advances +120 seconds (far beyond PBTS [now-P-D, now+P] for T0!).
//  3. Surviving 3/4 honest validators time out to Round 1.
//  4. Round-1 honest proposer automatically re-proposes B_0 with ValidRound=0 and
//     bundled POLPrevotes.
//  5. Honest validators bypass PBTS because ValidRound >= 0, prevote & precommit B_0
//     at Round 1, and finalize height 1 with Header.TimestampUnix == T0 and QC.Round == 1!
func TestA5TendermintLivenessAfterLockedProposerCrash(t *testing.T) {
	const t0 int64 = 1_800_000_000
	cl := newA5Cluster(t, "a5-lock-crash", ledger.DefaultTestnetSchedule(), t0, false, true)
	genHash := cl.nodes[0].Chain.GenesisHash()

	prop0Val := mustProposerForRound(t, cl.vs, 1, 0, genHash)
	prop0KP := cl.kpByAddr[prop0Val.Address]
	prop0Node := cl.nodeByAddr[prop0Val.Address]

	prop1Val := mustProposerForRound(t, cl.vs, 1, 1, genHash)
	if prop1Val.Address == prop0Val.Address {
		t.Fatalf("Round 1 proposer must differ from Round 0 proposer")
	}

	var survivors []*PeerNode
	for _, n := range cl.nodes {
		if n != prop0Node {
			survivors = append(survivors, n)
		}
	}

	// Build B_0 at timestamp T0.
	cand0, err := prop0Node.Chain.BuildCandidateBlockForRound(prop0KP, 0, t0)
	if err != nil {
		t.Fatal(err)
	}
	pm0 := makeSignedProposal(t, prop0KP, genHash, 0, -1, cand0, nil)

	// Step 1: Deliver Proposal(H=1, R=0, B_0, vr=-1) to survivors[0] & survivors[1]
	// (isolated so Round-0 precommits CANNOT reach 3/4 quorum) + deliver 3/4 prevotes
	// (prop0 + survivors[0] + survivors[1]) so survivors[0] & [1] LOCK on B_0 at Round 0!
	// survivors[2] missed B_0 and timed out on Round 0 (casting nil), so Round 0 stalls!
	survivors[0].processProposalMsg(nil, pm0)
	survivors[1].processProposalMsg(nil, pm0)
	survivors[2].OnTimeoutPropose(1, 0) // survivors[2] prevotes nil in Round 0

	pvProp0, _ := ledger.SignPrevote(prop0KP, genHash, 1, 0, cand0.Hash())
	s0KP := cl.kpByAddr[survivors[0].bft.validatorKey.Address]
	s1KP := cl.kpByAddr[survivors[1].bft.validatorKey.Address]
	pvS0, _ := ledger.SignPrevote(s0KP, genHash, 1, 0, cand0.Hash())
	pvS1, _ := ledger.SignPrevote(s1KP, genHash, 1, 0, cand0.Hash())

	polVotes := []BFTVoteMsg{
		{Height: 1, Round: 0, VoteType: ledger.VoteTypePrevote, BlockHash: cand0.Hash(), Vote: pvProp0},
		{Height: 1, Round: 0, VoteType: ledger.VoteTypePrevote, BlockHash: cand0.Hash(), Vote: pvS0},
		{Height: 1, Round: 0, VoteType: ledger.VoteTypePrevote, BlockHash: cand0.Hash(), Vote: pvS1},
	}
	for _, s := range survivors[:2] {
		for _, vm := range polVotes {
			s.processBFTVote(nil, MsgPrevote, vm)
		}
	}

	// Verify survivors[0..1] are LOCKED on B_0 at Round 0, height is still 0, and
	// Round-0 primary proposer CRASHES!
	for _, s := range survivors[:2] {
		lr, lh, vr, vh := s.BFTLockState(1)
		if lr != 0 || lh != cand0.Hash() || vr != 0 || vh != cand0.Hash() {
			t.Fatalf("%s expected lock/valid on B_0 at round 0, got lr=%d lh=%s vr=%d vh=%s",
				s.ID, lr, lh.Short(), vr, vh.Short())
		}
		if s.Height() != 0 {
			t.Fatalf("expected height 0 before Round 1 failover, got %d", s.Height())
		}
	}
	_ = prop0Node.Close()

	// Make sure prop1Node holds the validValue/validPOL (if prop1Node happened to be
	// survivors[2], give it pm0 + polVotes BEFORE timeout, or connect survivors now).
	prop1Node := cl.nodeByAddr[prop1Val.Address]
	if _, _, vr, _ := prop1Node.BFTLockState(1); vr < 0 {
		prop1Node.processProposalMsg(nil, pm0)
		for _, vm := range polVotes {
			prop1Node.processBFTVote(nil, MsgPrevote, vm)
		}
	}

	// Step 2: Advance wall clock +120 seconds! T0 is now 120s old — STALE under PBTS!
	cl.simNow.Add(120)
	if IsProposalTimestampTimely(cand0.Header.TimestampUnix, cl.simNow.Load(), int64(DefaultPBTSPrecision/time.Second), int64(DefaultPBTSMsgDelay/time.Second)) {
		t.Fatalf("sanity check failed: T0 must be stale after +120s clock advance")
	}

	// Step 3: Mesh the 3 surviving honest validators and time out Round 0 -> Round 1.
	if err := survivors[0].Connect(survivors[1].Addr()); err != nil {
		t.Fatal(err)
	}
	if err := survivors[0].Connect(survivors[2].Addr()); err != nil {
		t.Fatal(err)
	}
	if err := survivors[1].Connect(survivors[2].Addr()); err != nil {
		t.Fatal(err)
	}
	waitExamCond(t, 2*time.Second, func() bool {
		return survivors[0].PeerCount() >= 2 && survivors[1].PeerCount() >= 2 && survivors[2].PeerCount() >= 2
	}, "3 surviving validators connected")

	for _, s := range survivors {
		s.OnTimeoutPrevote(1, 0)
		s.OnTimeoutPrecommit(1, 0)
	}
	for _, s := range survivors {
		if r := s.CurrentRoundForHeight(1); r != 1 {
			t.Fatalf("expected %s at round 1, got %d", s.ID, r)
		}
	}

	// Step 4: Round-1 honest proposer re-proposes locked B_0 with ValidRound=0 + POLPrevotes!
	// Even though B_0.Header.TimestampUnix == T0 is 120s old (outside PBTS window),
	// ValidRound >= 0 bypasses PBTS and all 3 surviving validators finalize B_0!
	finalBlk, err := prop1Node.ProposeBFTBlockOverP2PForRound(1, cl.simNow.Load(), 3*time.Second)
	if err != nil {
		t.Fatalf("Round-1 POL re-proposal with old timestamp failed: %v", err)
	}
	if finalBlk.Hash() != cand0.Hash() {
		t.Fatalf("expected Round-1 to finalize locked B_0 (%s), got %s", cand0.Hash().Short(), finalBlk.Hash().Short())
	}
	if finalBlk.Header.TimestampUnix != t0 {
		t.Fatalf("expected preserved original timestamp %d, got %d", t0, finalBlk.Header.TimestampUnix)
	}
	if finalBlk.Header.Round != 0 || finalBlk.QC == nil || finalBlk.QC.Round != 1 || len(finalBlk.QC.Votes) < 3 {
		t.Fatalf("expected Header.Round=0 and QC.Round=1 with >=3 votes, got header.round=%d qc=%+v",
			finalBlk.Header.Round, finalBlk.QC)
	}

	waitExamCond(t, 2*time.Second, func() bool {
		for _, s := range survivors {
			if s.Height() < 1 {
				return false
			}
		}
		return true
	}, "all 3 surviving validators finalized old-timestamp POL block B_0 at Round 1")

	for _, s := range survivors {
		s.chainMu.RLock()
		err := s.Chain.VerifyChain()
		s.chainMu.RUnlock()
		if err != nil {
			t.Fatalf("%s VerifyChain failed after POL recovery: %v", s.ID, err)
		}
	}
}

// TestA5TendermintPOLUnlockOverridesStaleLock verifies SPEC-003 §4.5.7 #3:
// a validator locked on B_0 at round 0 receives Proposal(round=2, B_1, ValidRound=1, POLPrevotes)
// carrying a valid >= QuorumPower prevote POL for B_1 at round 1; it unlocks,
// prevotes B_1, and finalizes B_1!
func TestA5TendermintPOLUnlockOverridesStaleLock(t *testing.T) {
	const t0 int64 = 1_800_000_000
	cl := newA5Cluster(t, "a5-pol-unlock", ledger.DefaultTestnetSchedule(), t0, false, true)
	genHash := cl.nodes[0].Chain.GenesisHash()

	prop0KP := cl.kpByAddr[mustProposerForRound(t, cl.vs, 1, 0, genHash).Address]
	prop1KP := cl.kpByAddr[mustProposerForRound(t, cl.vs, 1, 1, genHash).Address]
	prop2KP := cl.kpByAddr[mustProposerForRound(t, cl.vs, 1, 2, genHash).Address]

	cand0, err := cl.nodes[0].Chain.BuildCandidateBlockForRound(prop0KP, 0, t0)
	if err != nil {
		t.Fatal(err)
	}
	cand1, err := cl.nodes[0].Chain.BuildCandidateBlockForRound(prop1KP, 1, t0+1)
	if err != nil {
		t.Fatal(err)
	}
	if cand0.Hash() == cand1.Hash() {
		t.Fatalf("cand0 and cand1 must differ")
	}

	// Pick victim validator locked on B_0 at Round 0.
	victim := cl.nodes[0]
	pm0 := makeSignedProposal(t, prop0KP, genHash, 0, -1, cand0, nil)
	victim.processProposalMsg(nil, pm0)
	for i := 0; i < 3; i++ {
		pv, _ := ledger.SignPrevote(cl.kps[i], genHash, 1, 0, cand0.Hash())
		victim.processBFTVote(nil, MsgPrevote, BFTVoteMsg{
			Height: 1, Round: 0, VoteType: ledger.VoteTypePrevote, BlockHash: cand0.Hash(), Vote: pv,
		})
	}
	lr, lh, _, _ := victim.BFTLockState(1)
	if lr != 0 || lh != cand0.Hash() {
		t.Fatalf("victim must be locked on B_0 at round 0, got lr=%d lh=%s", lr, lh.Short())
	}

	// Advance victim to Round 2 (while still locked on B_0 from Round 0!).
	victim.OnTimeoutPrecommit(1, 0)
	victim.OnTimeoutPropose(1, 1)
	victim.OnTimeoutPrevote(1, 1)
	victim.OnTimeoutPrecommit(1, 1)
	if r := victim.CurrentRoundForHeight(1); r != 2 {
		t.Fatalf("expected victim at round 2, got %d", r)
	}

	// Build a valid >= QuorumPower POL for B_1 at Round 1 (from validators 1, 2, 3).
	pol1 := make([]ledger.CommitVote, 0, 3)
	for i := 1; i < 4; i++ {
		pv, err := ledger.SignPrevote(cl.kps[i], genHash, 1, 1, cand1.Hash())
		if err != nil {
			t.Fatal(err)
		}
		pol1 = append(pol1, pv)
	}

	// Deliver Proposal(H=1, R=2, B_1, ValidRound=1, POLPrevotes=pol1) to victim.
	pm2 := makeSignedProposal(t, prop2KP, genHash, 2, 1, cand1, pol1)
	victim.processProposalMsg(nil, pm2)

	// Victim MUST unlock from B_0 and prevote B_1 in Round 2!
	victim.bftMu.Lock()
	pv2, hasPV2 := victim.bft.prevotes[hrKey{Height: 1, Round: 2}][victim.bft.validatorKey.Address]
	victim.bftMu.Unlock()
	if !hasPV2 || pv2.BlockHash != cand1.Hash() {
		t.Fatalf("POL at round 1 failed to unlock victim from round-0 lock: hasPV2=%v voted=%s want=%s",
			hasPV2, pv2.BlockHash.Short(), cand1.Hash().Short())
	}

	// Deliver 2 more Round-2 prevotes & precommits for B_1 -> victim locks on B_1 and commits B_1!
	for i := 1; i <= 2; i++ {
		pv, _ := ledger.SignPrevote(cl.kps[i], genHash, 1, 2, cand1.Hash())
		victim.processBFTVote(nil, MsgPrevote, BFTVoteMsg{Height: 1, Round: 2, VoteType: ledger.VoteTypePrevote, BlockHash: cand1.Hash(), Vote: pv})
	}
	for i := 1; i <= 2; i++ {
		pc, _ := ledger.SignPrecommit(cl.kps[i], genHash, 1, 2, cand1.Hash())
		victim.processBFTVote(nil, MsgPrecommit, BFTVoteMsg{Height: 1, Round: 2, VoteType: ledger.VoteTypeCommit, BlockHash: cand1.Hash(), Vote: pc})
	}
	if victim.Height() != 1 || victim.Chain.BlocksSnapshot()[1].Hash() != cand1.Hash() {
		t.Fatalf("victim failed to finalize POL-unlocked block B_1: height=%d", victim.Height())
	}
	if victim.Chain.BlocksSnapshot()[1].QC.Round != 2 || victim.Chain.BlocksSnapshot()[1].Header.Round != 1 {
		t.Fatalf("expected Header.Round=1 QC.Round=2, got header=%d qc=%d",
			victim.Chain.BlocksSnapshot()[1].Header.Round, victim.Chain.BlocksSnapshot()[1].QC.Round)
	}
	if err := victim.Chain.VerifyChain(); err != nil {
		t.Fatalf("VerifyChain failed after POL unlock commit: %v", err)
	}
}

// TestA5AdversarialFakePOLRejected verifies SPEC-003 §4.5.7 #4:
// a Byzantine proposer claims ValidRound=1 for B_evil without a genuine
// >= QuorumPower prevote set at round 1 (empty POL, insufficient 2/4 POL, and
// forged signature POL); locked honest validator rejects ALL of them, keeps its
// lock on B_0, and never prevotes or commits B_evil!
func TestA5AdversarialFakePOLRejected(t *testing.T) {
	const t0 int64 = 1_800_000_000
	cl := newA5Cluster(t, "a5-fake-pol", ledger.DefaultTestnetSchedule(), t0, false, true)
	genHash := cl.nodes[0].Chain.GenesisHash()

	prop0KP := cl.kpByAddr[mustProposerForRound(t, cl.vs, 1, 0, genHash).Address]
	prop1KP := cl.kpByAddr[mustProposerForRound(t, cl.vs, 1, 1, genHash).Address]
	prop2KP := cl.kpByAddr[mustProposerForRound(t, cl.vs, 1, 2, genHash).Address]

	cand0, err := cl.nodes[0].Chain.BuildCandidateBlockForRound(prop0KP, 0, t0)
	if err != nil {
		t.Fatal(err)
	}
	candEvil, err := cl.nodes[0].Chain.BuildCandidateBlockForRound(prop1KP, 1, t0+1)
	if err != nil {
		t.Fatal(err)
	}

	victim := cl.nodes[0]
	pm0 := makeSignedProposal(t, prop0KP, genHash, 0, -1, cand0, nil)
	victim.processProposalMsg(nil, pm0)
	for i := 0; i < 3; i++ {
		pv, _ := ledger.SignPrevote(cl.kps[i], genHash, 1, 0, cand0.Hash())
		victim.processBFTVote(nil, MsgPrevote, BFTVoteMsg{Height: 1, Round: 0, VoteType: ledger.VoteTypePrevote, BlockHash: cand0.Hash(), Vote: pv})
	}
	// Move victim to Round 2 while locked on B_0 (lockedRound == 0).
	victim.OnTimeoutPrecommit(1, 0)
	victim.OnTimeoutPropose(1, 1)
	victim.OnTimeoutPrevote(1, 1)
	victim.OnTimeoutPrecommit(1, 1)

	// Attack 1: Claim ValidRound=1 with empty POLPrevotes (no local POL either).
	pmEmpty := makeSignedProposal(t, prop2KP, genHash, 2, 1, candEvil, nil)
	victim.processProposalMsg(nil, pmEmpty)

	// Attack 2: Claim ValidRound=1 with only 2/4 (< QuorumPower=3) prevotes.
	pv1, _ := ledger.SignPrevote(cl.kps[1], genHash, 1, 1, candEvil.Hash())
	pv2, _ := ledger.SignPrevote(cl.kps[2], genHash, 1, 1, candEvil.Hash())
	pmUnderQuorum := makeSignedProposal(t, prop2KP, genHash, 2, 1, candEvil, []ledger.CommitVote{pv1, pv2})
	victim.processProposalMsg(nil, pmUnderQuorum)

	// Attack 3: Claim ValidRound=1 with 3 prevotes where the 3rd is a forged outsider signature.
	outsider := p2pSecKey(t, "a5-fake-pol-outsider")
	pvBad, _ := ledger.SignPrevote(outsider, genHash, 1, 1, candEvil.Hash())
	pmForged := makeSignedProposal(t, prop2KP, genHash, 2, 1, candEvil, []ledger.CommitVote{pv1, pv2, pvBad})
	victim.processProposalMsg(nil, pmForged)

	if victim.RejectedProposals() < 3 {
		t.Fatalf("expected all 3 fake-POL proposals to be rejected, got %d", victim.RejectedProposals())
	}
	victim.bftMu.Lock()
	_, votedEvil := victim.bft.prevotes[hrKey{Height: 1, Round: 2}][victim.bft.validatorKey.Address]
	victim.bftMu.Unlock()
	if votedEvil {
		t.Fatalf("SECURITY VIOLATION: victim prevoted B_evil on fake POL!")
	}
	lr, lh, _, _ := victim.BFTLockState(1)
	if lr != 0 || lh != cand0.Hash() {
		t.Fatalf("victim lost round-0 lock on fake POL: lr=%d lh=%s", lr, lh.Short())
	}
	if victim.Height() != 0 {
		t.Fatalf("victim must not commit B_evil")
	}
}

// TestA5PBTSThreeHourOutageRecovery verifies SPEC-003 §4.5.7 #5:
// after deleting the legacy 7200s MaxBlockTimestampStepSeconds cap, a 4-node BFT
// cluster that suffers a full 3-hour (+10,800s) outage recovers cleanly on Block #2!
func TestA5PBTSThreeHourOutageRecovery(t *testing.T) {
	const t1 int64 = 1_800_000_000
	const threeHoursSec int64 = 3 * 3600 // 10,800s > deleted 7,200s cap!
	cl := newA5Cluster(t, "a5-outage-3h", ledger.DefaultTestnetSchedule(), t1, true, false)

	// Block #1 at T1.
	p1 := mustProposerForHeight(t, cl.nodes[0].Chain.Validators(), 1, cl.nodes[0].Chain.Tip().Hash())
	blk1, err := cl.nodeByAddr[p1.Address].ProposeBFTBlockOverP2P(t1, 3*time.Second)
	if err != nil {
		t.Fatalf("block #1 failed: %v", err)
	}
	waitExamCond(t, 2*time.Second, func() bool {
		for _, n := range cl.nodes {
			if n.Height() < 1 {
				return false
			}
		}
		return true
	}, "all 4 validators finalized block #1")

	// Simulate 3-hour total network outage: wall clock advances +10,800s!
	cl.simNow.Add(threeHoursSec)
	t2 := cl.simNow.Load()

	// Block #2 at T1 + 10,800s MUST pass PBTS AND ledger.ValidateBlockTimestamp!
	p2 := mustProposerForHeight(t, cl.nodes[0].Chain.Validators(), 2, blk1.Hash())
	blk2, err := cl.nodeByAddr[p2.Address].ProposeBFTBlockOverP2P(t2, 3*time.Second)
	if err != nil {
		t.Fatalf("3-hour outage recovery block #2 failed: %v", err)
	}
	if blk2.Header.TimestampUnix-blk1.Header.TimestampUnix != threeHoursSec {
		t.Fatalf("expected 3h timestamp delta %d, got %d", threeHoursSec, blk2.Header.TimestampUnix-blk1.Header.TimestampUnix)
	}
	waitExamCond(t, 2*time.Second, func() bool {
		for _, n := range cl.nodes {
			if n.Height() < 2 {
				return false
			}
		}
		return true
	}, "all 4 validators recovered after 3-hour outage")

	for _, n := range cl.nodes {
		n.chainMu.RLock()
		err := n.Chain.VerifyChain()
		n.chainMu.RUnlock()
		if err != nil {
			t.Fatalf("%s VerifyChain failed after 3h outage recovery: %v", n.ID, err)
		}
	}
}

// TestA5PBTSFastForwardCannotReachHExamEarly verifies SPEC-003 §4.5.7 #6:
// a schedule requires MinExamDurationSec = 43,200s (12h) across FutureDelayBlocks = 6.
// Even without a 7200s per-block cap, a Byzantine proposer attempting to push
// timestamps forward (+7200s or +PRECISION+1s) on fresh proposals is blocked by
// PBTS [now-PRECISION-MSGDELAY, now+PRECISION], and advancing with honest
// PBTS-bounded timestamps cannot enter H_exam (height 8) until real time reaches
// H_commit + 12h (rejected with ErrPhaseDurationTooShort)!
func TestA5PBTSFastForwardCannotReachHExamEarly(t *testing.T) {
	const t0 int64 = 1_800_000_000
	sched := ledger.EpochSchedule{
		CommitBlocks:            2, // H_start=1, H_commit=2
		FutureDelayBlocks:       6, // H_exam=8
		RevealBlocks:            2,
		ChallengeBlocks:         2,
		MinCommitDurationSec:    1,
		MinExamDurationSec:      43_200, // 12 hours
		MinRevealDurationSec:    2,
		MinChallengeDurationSec: 2,
	}
	cl := newA5Cluster(t, "a5-hexam-guard", sched, t0, true, false)

	// Finalize H_start=1 and H_commit=2 honestly (+1s real time).
	for h := uint64(1); h <= 2; h++ {
		cl.simNow.Store(t0 + int64(h))
		tipHash := cl.nodes[0].Chain.Tip().Hash()
		prop := mustProposerForHeight(t, cl.nodes[0].Chain.Validators(), h, tipHash)
		if _, err := cl.nodeByAddr[prop.Address].ProposeBFTBlockOverP2P(cl.simNow.Load(), 3*time.Second); err != nil {
			t.Fatalf("honest block #%d failed: %v", h, err)
		}
		waitExamCond(t, 2*time.Second, func() bool {
			for _, n := range cl.nodes {
				if n.Height() < h {
					return false
				}
			}
			return true
		}, fmt.Sprintf("all 4 finalized block #%d", h))
	}

	// Attempt 1 (height 3): Byzantine proposer tries +7200s jump -> blocked by PBTS!
	cl.simNow.Add(1)
	tip2 := cl.nodes[0].Chain.Tip().Hash()
	p3 := mustProposerForHeight(t, cl.nodes[0].Chain.Validators(), 3, tip2)
	if _, err := cl.nodeByAddr[p3.Address].ProposeBFTBlockOverP2P(cl.simNow.Load()+7200, 500*time.Millisecond); !errors.Is(err, ErrQuorumTimeout) {
		t.Fatalf("expected PBTS rejection on +7200s jump at height 3, got %v", err)
	}
	// Wait for Tendermint round rotation after nil precommits, then push timestamps
	// up to the maximum PBTS-allowed value (simNow + PRECISION) on heights 3..7.
	waitExamCond(t, 2*time.Second, func() bool {
		for _, n := range cl.nodes {
			if n.CurrentRoundForHeight(3) < 1 {
				return false
			}
		}
		return true
	}, "all 4 nodes rotated to Round >= 1 after PBTS rejection at height 3")

	r3 := cl.nodes[0].CurrentRoundForHeight(3)
	p3r1 := mustProposerForRound(t, cl.nodes[0].Chain.Validators(), 3, r3, tip2)
	if _, err := cl.nodeByAddr[p3r1.Address].ProposeBFTBlockOverP2PForRound(r3, cl.simNow.Load()+int64(DefaultPBTSPrecision/time.Second), 3*time.Second); err != nil {
		t.Fatalf("PBTS-bounded height 3 failed: %v", err)
	}
	waitExamCond(t, 2*time.Second, func() bool {
		for _, n := range cl.nodes {
			if n.Height() < 3 {
				return false
			}
		}
		return true
	}, "all 4 finalized height 3")

	for h := uint64(4); h <= 7; h++ {
		cl.simNow.Add(1) // Only +1s real time per block
		tip := cl.nodes[0].Chain.Tip().Hash()
		prop := mustProposerForHeight(t, cl.nodes[0].Chain.Validators(), h, tip)
		// Even pushing right up to simNow + PRECISION on every block:
		maxTimelyTs := cl.simNow.Load() + int64(DefaultPBTSPrecision/time.Second)
		if _, err := cl.nodeByAddr[prop.Address].ProposeBFTBlockOverP2P(maxTimelyTs, 3*time.Second); err != nil {
			t.Fatalf("PBTS-bounded height %d failed: %v", h, err)
		}
		waitExamCond(t, 2*time.Second, func() bool {
			for _, n := range cl.nodes {
				if n.Height() < h {
					return false
				}
			}
			return true
		}, fmt.Sprintf("all 4 finalized height %d", h))
	}

	// Now at height 8 == H_exam:
	//  - Trying a PBTS-timely timestamp (simNow + PRECISION) fails ledger.validatePhaseDuration
	//    with ErrPhaseDurationTooShort (elapsed << 43,200s)!
	//  - Trying a timestamp >= ts[H_commit] + 43,200 fails PBTS on all honest validators!
	cl.simNow.Add(1)
	tip7 := cl.nodes[0].Chain.Tip().Hash()
	hCommitTs := cl.nodes[0].Chain.BlocksSnapshot()[2].Header.TimestampUnix
	p8 := mustProposerForHeight(t, cl.nodes[0].Chain.Validators(), 8, tip7)
	p8Node := cl.nodeByAddr[p8.Address]

	if _, err := p8Node.ProposeBFTBlockOverP2P(cl.simNow.Load()+int64(DefaultPBTSPrecision/time.Second), 500*time.Millisecond); !errors.Is(err, ledger.ErrPhaseDurationTooShort) {
		t.Fatalf("expected ErrPhaseDurationTooShort for timely early H_exam, got %v", err)
	}
	if _, err := p8Node.ProposeBFTBlockOverP2P(hCommitTs+43_200, 600*time.Millisecond); !errors.Is(err, ErrQuorumTimeout) {
		t.Fatalf("expected ErrQuorumTimeout when attempting to jump +43200s into H_exam, got %v", err)
	}
	for _, n := range cl.nodes {
		if n.Height() != 7 {
			t.Fatalf("H_exam entered early on node %s: height=%d", n.ID, n.Height())
		}
	}
}
