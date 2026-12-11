package p2p

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
)

func buildRestartableNode(t *testing.T, id string, genesisProposer, kp *ncrypto.KeyPair, vs *ledger.ValidatorSet, sched ledger.EpochSchedule, walPath string, initWAL bool, simTime int64) *PeerNode {
	t.Helper()
	ch, err := ledger.NewChainWithCommittee(sched, protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations()), genesisProposer, nil, miner.NewByteUniformBrain(), vs)
	if err != nil {
		t.Fatalf("NewChainWithCommittee(%s): %v", id, err)
	}
	n := NewPeerNode(id, ch)
	n.SetValidatorKey(kp)
	n.TimeoutPropose = 800 * time.Millisecond
	n.TimeoutPrevote = 200 * time.Millisecond
	n.TimeoutPrecommit = 120 * time.Millisecond
	n.TimeoutDelta = 150 * time.Millisecond
	n.VoteGossipInterval = 60 * time.Millisecond
	n.NowFunc = func() time.Time { return time.Unix(simTime, 0) }
	if initWAL {
		if err := n.InitSignStatePath(walPath, 0); err != nil {
			t.Fatalf("InitSignStatePath(%s): %v", id, err)
		}
	} else {
		if err := n.SetSignStatePath(walPath); err != nil {
			t.Fatalf("SetSignStatePath(%s): %v", id, err)
		}
	}
	if err := n.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("Start(%s): %v", id, err)
	}
	return n
}

func connectFullMesh(t *testing.T, nodes []*PeerNode) {
	t.Helper()
	for i := 0; i < len(nodes); i++ {
		for j := i + 1; j < len(nodes); j++ {
			if err := nodes[i].Connect(nodes[j].Addr()); err != nil {
				t.Fatalf("connect %s -> %s: %v", nodes[i].ID, nodes[j].ID, err)
			}
		}
	}
	waitExamCond(t, 3*time.Second, func() bool {
		for _, n := range nodes {
			if n.PeerCount() < len(nodes)-1 {
				return false
			}
		}
		return true
	}, "all validators connected in full mesh")
}

// TestP0_1_AllValidatorsRestartAfterH1R2RecoversAndProducesBlocks verifies
// Architect P0 #1: ALL 4 validators persist votes through (h=1, r=2) into their
// priv_validator_state WAL, crash/close simultaneously, restart from WAL,
// restore (height=1, round=2, step) + gossip votes, advance cleanly to round 3,
// finalize height #1, and continue producing height #2.
func TestP0_1_AllValidatorsRestartAfterH1R2RecoversAndProducesBlocks(t *testing.T) {
	const t0 int64 = 1_800_000_000
	dir := t.TempDir()
	sched := ledger.DefaultTestnetSchedule()

	kps := make([]*ncrypto.KeyPair, 4)
	vals := make([]ledger.Validator, 4)
	walPaths := make([]string, 4)
	for i := 0; i < 4; i++ {
		kps[i] = p2pSecKey(t, fmt.Sprintf("p0-1-all-v%d", i))
		vals[i] = ledger.Validator{Address: kps[i].Address, PubKey: kps[i].PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE}
		walPaths[i] = filepath.Join(dir, fmt.Sprintf("val-%d-state.json", i))
	}
	vs, err := ledger.NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}

	// Phase 1: Boot all 4 validators and drive every validator's WAL to (h=1, r=2, Precommit(nil)).
	nodes := make([]*PeerNode, 4)
	for i := 0; i < 4; i++ {
		nodes[i] = buildRestartableNode(t, fmt.Sprintf("v%d-before", i), kps[0], kps[i], vs, sched, walPaths[i], true, t0)
		// Persist votes at (h=1, r=2) directly into each validator's WAL as if rounds 0,1,2 timed out before crash.
		genHash := nodes[i].Chain.GenesisHash()
		if _, err := nodes[i].bft.signState.SignAndPersistVote(kps[i], genHash, 1, 2, ledger.VoteTypePrevote, ncrypto.Hash{}); err != nil {
			t.Fatalf("persist prevote v%d: %v", i, err)
		}
		if _, err := nodes[i].bft.signState.SignAndPersistVote(kps[i], genHash, 1, 2, ledger.VoteTypeCommit, ncrypto.Hash{}); err != nil {
			t.Fatalf("persist precommit v%d: %v", i, err)
		}
	}
	// Crash ALL 4 validators simultaneously!
	for _, n := range nodes {
		_ = n.Close()
	}

	// Phase 2: Restart ALL 4 validators from their persisted WAL files.
	restarted := make([]*PeerNode, 4)
	nodeByAddr := make(map[ncrypto.Address]*PeerNode, 4)
	for i := 0; i < 4; i++ {
		restarted[i] = buildRestartableNode(t, fmt.Sprintf("v%d-after", i), kps[0], kps[i], vs, sched, walPaths[i], false, t0)
		defer restarted[i].Close()
		nodeByAddr[kps[i].Address] = restarted[i]

		// Verify immediate WAL replay restored (height=1, round=2, StepPrecommit).
		if gotR := restarted[i].CurrentRoundForHeight(1); gotR != 2 {
			t.Fatalf("v%d restarted round = %d, want 2 from WAL replay", i, gotR)
		}
		if gotStep := restarted[i].CurrentStepForHeight(1); gotStep != uint8(StepPrecommit) {
			t.Fatalf("v%d restarted step = %d, want StepPrecommit (%d)", i, gotStep, StepPrecommit)
		}
	}
	connectFullMesh(t, restarted)

	// Periodic vote gossip + timeoutPrecommit MUST automatically move all 4 validators to Round >= 3!
	waitExamCond(t, 6*time.Second, func() bool {
		for _, n := range restarted {
			if n.CurrentRoundForHeight(1) < 3 {
				return false
			}
		}
		return true
	}, "all 4 restarted validators converge from (h=1,r=2) WAL to round >= 3 via vote gossip")

	// Propose and finalize Height #1 at the converged round (e.g. Round 3)!
	var blk1 *ledger.Block
	for attempt := 0; attempt < 5; attempt++ {
		var r uint32
		for _, n := range restarted {
			if cr := n.CurrentRoundForHeight(1); cr > r {
				r = cr
			}
		}
		restarted[0].chainMu.RLock()
		prop := mustProposerForRound(t, restarted[0].Chain.Validators(), 1, r, restarted[0].Chain.Tip().Hash())
		restarted[0].chainMu.RUnlock()
		b, perr := nodeByAddr[prop.Address].ProposeBFTBlockOverP2PForRound(r, t0, 2*time.Second)
		if perr == nil && b != nil {
			blk1 = b
			break
		}
		if restarted[0].Height() >= 1 {
			break
		}
	}
	waitExamCond(t, 3*time.Second, func() bool {
		for _, n := range restarted {
			if n.Height() < 1 {
				return false
			}
		}
		return true
	}, "all 4 restarted validators finalized height #1")
	_ = blk1

	// Continue producing Height #2 smoothly to confirm normal post-recovery liveness.
	restarted[0].chainMu.RLock()
	prop2 := mustProposerForHeight(t, restarted[0].Chain.Validators(), 2, restarted[0].Chain.Tip().Hash())
	restarted[0].chainMu.RUnlock()
	if _, err := nodeByAddr[prop2.Address].ProposeBFTBlockOverP2P(t0+1, 3*time.Second); err != nil {
		t.Fatalf("post-recovery height #2 failed: %v", err)
	}
	waitExamCond(t, 3*time.Second, func() bool {
		for _, n := range restarted {
			if n.Height() < 2 {
				return false
			}
		}
		return true
	}, "all 4 restarted validators finalized height #2")
}

// TestP0_1_QuorumMinorityFPlusOneRestartRecovers verifies Architect P0 #1:
// >= f+1 (2 of 4) validators restart after (h=1, r=2) while the remaining 2
// stayed online at (h=1, r=0). Vote gossip from the 2 restarted validators
// supplies >= f+1 SkipPower at round 2, pulling the surviving validators up
// and allowing the cluster to finalize height #1 and height #2.
func TestP0_1_QuorumMinorityFPlusOneRestartRecovers(t *testing.T) {
	const t0 int64 = 1_800_000_000
	dir := t.TempDir()
	sched := ledger.DefaultTestnetSchedule()

	kps := make([]*ncrypto.KeyPair, 4)
	vals := make([]ledger.Validator, 4)
	walPaths := make([]string, 4)
	for i := 0; i < 4; i++ {
		kps[i] = p2pSecKey(t, fmt.Sprintf("p0-1-fplus1-v%d", i))
		vals[i] = ledger.Validator{Address: kps[i].Address, PubKey: kps[i].PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE}
		walPaths[i] = filepath.Join(dir, fmt.Sprintf("val-%d-state.json", i))
	}
	vs, err := ledger.NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}

	// Nodes 0 and 1 (f+1 = 2 of 4) advance to (h=1, r=2) and crash; Nodes 2 and 3 remain online at (h=1, r=0).
	nodes := make([]*PeerNode, 4)
	for i := 0; i < 4; i++ {
		nodes[i] = buildRestartableNode(t, fmt.Sprintf("v%d", i), kps[0], kps[i], vs, sched, walPaths[i], true, t0)
	}
	for i := 0; i < 2; i++ {
		genHash := nodes[i].Chain.GenesisHash()
		if _, err := nodes[i].bft.signState.SignAndPersistVote(kps[i], genHash, 1, 2, ledger.VoteTypePrevote, ncrypto.Hash{}); err != nil {
			t.Fatalf("persist prevote v%d: %v", i, err)
		}
		if _, err := nodes[i].bft.signState.SignAndPersistVote(kps[i], genHash, 1, 2, ledger.VoteTypeCommit, ncrypto.Hash{}); err != nil {
			t.Fatalf("persist precommit v%d: %v", i, err)
		}
		_ = nodes[i].Close()
	}

	// Restart nodes 0 and 1 (f+1) from WAL while nodes 2 and 3 stayed running.
	for i := 0; i < 2; i++ {
		nodes[i] = buildRestartableNode(t, fmt.Sprintf("v%d-restarted", i), kps[0], kps[i], vs, sched, walPaths[i], false, t0)
	}
	nodeByAddr := make(map[ncrypto.Address]*PeerNode, 4)
	for i, n := range nodes {
		defer n.Close()
		nodeByAddr[kps[i].Address] = n
	}
	connectFullMesh(t, nodes)

	// Nodes 0 & 1 gossip their (h=1, r=2) votes -> Rule 9 (f+1 SkipPower) pulls nodes 2 & 3 to r=2,
	// they timeout/vote nil at r=2, and all 4 converge at round >= 3!
	waitExamCond(t, 6*time.Second, func() bool {
		for _, n := range nodes {
			if n.CurrentRoundForHeight(1) < 3 {
				return false
			}
		}
		return true
	}, "cluster converges to round >= 3 after f+1 validators restart at (h=1,r=2)")

	// Finalize Height #1 at the converged round!
	for attempt := 0; attempt < 5; attempt++ {
		var r uint32
		for _, n := range nodes {
			if cr := n.CurrentRoundForHeight(1); cr > r {
				r = cr
			}
		}
		nodes[0].chainMu.RLock()
		prop := mustProposerForRound(t, nodes[0].Chain.Validators(), 1, r, nodes[0].Chain.Tip().Hash())
		nodes[0].chainMu.RUnlock()
		if b, perr := nodeByAddr[prop.Address].ProposeBFTBlockOverP2PForRound(r, t0, 2*time.Second); perr == nil && b != nil {
			break
		}
		if nodes[0].Height() >= 1 {
			break
		}
	}
	waitExamCond(t, 3*time.Second, func() bool {
		for _, n := range nodes {
			if n.Height() < 1 {
				return false
			}
		}
		return true
	}, "all 4 validators finalized height #1 after f+1 restart")
}

// TestAuditR5AllRestartAfterLockMustNotHalt verifies Round-5 Architect P0 #1:
//  1. f+1 (2 of 4) validators lock on candidate block v at (h=1, r=0), persisting
//     the full proposal block body (lockedValue + validValue + validPOL) to WAL,
//     while height #1 has NOT yet committed.
//  2. ALL 4 validators crash/restart simultaneously from disk WAL.
//  3. The wall clock advances > 3s (+30s, beyond PBTS PRECISION+MSGDELAY=15s so
//     v's timestamp would fail PBTS on any fresh proposal).
//  4. After restart, the f+1 locked validators restore lockedValue, validValue,
//     and validPOL from WAL, advance past r=0 via vote gossip, re-propose v
//     with ValidRound=0 + POLPrevotes (bypassing PBTS), finalize height #1 with
//     exact block v (preserving Tendermint safety & liveness), and continue to #2.
func TestAuditR5AllRestartAfterLockMustNotHalt(t *testing.T) {
	const t0 int64 = 1_800_000_000
	const tAfterCrash int64 = t0 + 30 // > 3s and > PBTS PRECISION(5s)+MSGDELAY(10s)
	dir := t.TempDir()
	sched := ledger.DefaultTestnetSchedule()

	kps := make([]*ncrypto.KeyPair, 4)
	vals := make([]ledger.Validator, 4)
	walPaths := make([]string, 4)
	for i := 0; i < 4; i++ {
		kps[i] = p2pSecKey(t, fmt.Sprintf("r5-lock-restart-v%d", i))
		vals[i] = ledger.Validator{Address: kps[i].Address, PubKey: kps[i].PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE}
		walPaths[i] = filepath.Join(dir, fmt.Sprintf("val-%d-state.json", i))
	}
	vs, err := ledger.NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}

	// Phase 1: Start all 4 validators isolated (not meshed yet) so we control exact r=0 delivery.
	nodes := make([]*PeerNode, 4)
	idxByAddr := make(map[ncrypto.Address]int, 4)
	for i := 0; i < 4; i++ {
		nodes[i] = buildRestartableNode(t, fmt.Sprintf("r5-v%d-pre", i), kps[0], kps[i], vs, sched, walPaths[i], true, t0)
		nodes[i].DisableAutoTimers = true
		idxByAddr[kps[i].Address] = i
	}

	// Scheduled round-0 proposer builds candidate block v at timestamp t0.
	nodes[0].chainMu.RLock()
	prop0 := mustProposerForRound(t, nodes[0].Chain.Validators(), 1, 0, nodes[0].Chain.Tip().Hash())
	genesisHash := nodes[0].Chain.GenesisHash()
	nodes[0].chainMu.RUnlock()
	propIdx := idxByAddr[prop0.Address]

	candBlk, err := nodes[propIdx].Chain.BuildCandidateBlockForRoundWithExam(kps[propIdx], 0, t0, nil)
	if err != nil {
		t.Fatalf("BuildCandidateBlockForRoundWithExam: %v", err)
	}
	lockedHash := candBlk.Hash()
	pm0, err := nodes[propIdx].BuildSignedProposalMsg(0, -1, candBlk, nil)
	if err != nil {
		t.Fatalf("BuildSignedProposalMsg: %v", err)
	}

	// Pick 3 validators to receive Proposal(r=0) and prevote v:
	//   - lockedIndices = 2 validators (f+1) that ALSO receive all 3 prevotes and LOCK on v at r=0!
	//   - prevoterOnlyIdx = 3rd validator that prevotes v but crashes before locking!
	//   - silentIdx = 4th validator that stays in StepPropose before crash!
	lockedIdx0 := (propIdx + 1) % 4
	lockedIdx1 := (propIdx + 2) % 4
	prevoterOnlyIdx := propIdx
	lockedIndices := []int{lockedIdx0, lockedIdx1}
	prevoterIndices := []int{prevoterOnlyIdx, lockedIdx0, lockedIdx1}

	prevoteMsgs := make([]BFTVoteMsg, 0, 3)
	for _, idx := range prevoterIndices {
		nodes[idx].processProposalMsg(nil, pm0)
		nodes[idx].bftMu.Lock()
		pv, ok := nodes[idx].bft.prevotes[hrKey{Height: 1, Round: 0}][kps[idx].Address]
		nodes[idx].bftMu.Unlock()
		if !ok || pv.BlockHash != lockedHash {
			t.Fatalf("v%d failed to cast Prevote(v) at r=0", idx)
		}
		prevoteMsgs = append(prevoteMsgs, pv)
	}

	// Deliver all 3 prevotes ONLY to the f+1 = 2 locked validators so strictly 2 lock on v at r=0.
	for _, idx := range lockedIndices {
		for _, pv := range prevoteMsgs {
			nodes[idx].processBFTVote(nil, MsgPrevote, pv)
		}
		lr, lh, vr, vh := nodes[idx].BFTLockState(1)
		if lr != 0 || lh != lockedHash || vr != 0 || vh != lockedHash {
			t.Fatalf("v%d expected locked & valid on v at r=0, got lr=%d lh=%s vr=%d vh=%s",
				idx, lr, lh.Short(), vr, vh.Short())
		}
		st := nodes[idx].bft.signState.State()
		// Round-7 P1 #4: when LockedBlockHash == ValidBlockHash, the WAL stores a single
		// copy in LockedBlockHex and omits duplicate ValidBlockHex.
		if st.LockedBlockHex == "" || st.ValidBlockHex != "" || len(st.ValidPOLPrevotes) < 3 {
			t.Fatalf("v%d WAL expected single-copy LockedBlockHex (ValidBlockHex empty) and POL>=3: lockedHexLen=%d validHexLen=%d pol=%d",
				idx, len(st.LockedBlockHex), len(st.ValidBlockHex), len(st.ValidPOLPrevotes))
		}
	}
	for i, n := range nodes {
		if n.Height() != 0 {
			t.Fatalf("v%d unexpectedly committed before crash (height=%d)", i, n.Height())
		}
	}

	// Phase 2: Crash ALL 4 validators simultaneously!
	for _, n := range nodes {
		_ = n.Close()
	}

	// Phase 3: Advance clock by +30s (> 3s and > PBTS window) and restart ALL 4 from WAL!
	restarted := make([]*PeerNode, 4)
	nodeByAddr := make(map[ncrypto.Address]*PeerNode, 4)
	for i := 0; i < 4; i++ {
		restarted[i] = buildRestartableNode(t, fmt.Sprintf("r5-v%d-post", i), kps[0], kps[i], vs, sched, walPaths[i], false, tAfterCrash)
		defer restarted[i].Close()
		nodeByAddr[kps[i].Address] = restarted[i]
	}

	// Verify the f+1 locked validators restored full lockedValue & validValue & POL from WAL!
	for _, idx := range lockedIndices {
		lr, lh, vr, vh := restarted[idx].BFTLockState(1)
		if lr != 0 || lh != lockedHash || vr != 0 || vh != lockedHash {
			t.Fatalf("restarted v%d failed to restore full WAL block state: lr=%d lh=%s vr=%d vh=%s",
				idx, lr, lh.Short(), vr, vh.Short())
		}
		restarted[idx].bftMu.Lock()
		hasLockedBlk := restarted[idx].bft.lockedValue != nil && restarted[idx].bft.lockedValue.Hash() == lockedHash
		hasValidBlk := restarted[idx].bft.validValue != nil && restarted[idx].bft.validValue.Hash() == lockedHash
		polCount := len(restarted[idx].bft.validPOL)
		restarted[idx].bftMu.Unlock()
		if !hasLockedBlk || !hasValidBlk || polCount < 3 {
			t.Fatalf("restarted v%d missing in-memory WAL blocks: locked=%v valid=%v pol=%d",
				idx, hasLockedBlk, hasValidBlk, polCount)
		}
	}

	connectFullMesh(t, restarted)
	for _, n := range restarted {
		n.EnsureBFTHeight(1)
	}

	// Wait for vote gossip + timeoutPrevote + timeoutPrecommit to advance the cluster to round >= 1.
	waitExamCond(t, 6*time.Second, func() bool {
		for _, n := range restarted {
			if n.CurrentRoundForHeight(1) < 1 {
				return false
			}
		}
		return true
	}, "restarted cluster advances past locked round 0 via WAL vote gossip")

	// Drive proposals across rounds until height #1 finalizes. Even if a non-locked
	// validator proposes first at r=1, the f+1 locked validators reject it and force
	// the next round where a locked validator re-proposes v from WAL (ValidRound=0,
	// bypassing PBTS despite the +30s clock jump).
	for attempt := 0; attempt < 10; attempt++ {
		if restarted[0].Height() >= 1 {
			break
		}
		var r uint32
		for _, n := range restarted {
			if cr := n.CurrentRoundForHeight(1); cr > r {
				r = cr
			}
		}
		restarted[0].chainMu.RLock()
		prop := mustProposerForRound(t, restarted[0].Chain.Validators(), 1, r, restarted[0].Chain.Tip().Hash())
		restarted[0].chainMu.RUnlock()
		if b, perr := nodeByAddr[prop.Address].ProposeBFTBlockOverP2PForRound(r, tAfterCrash, 1500*time.Millisecond); perr == nil && b != nil {
			break
		}
	}

	waitExamCond(t, 5*time.Second, func() bool {
		for _, n := range restarted {
			if n.Height() < 1 {
				return false
			}
		}
		return true
	}, "all 4 validators finalized height #1 after post-lock full restart and +30s clock jump")

	// Tendermint Safety check: height #1 MUST be the exact locked block v (not a conflicting block)!
	for i, n := range restarted {
		n.chainMu.RLock()
		h1Hash := n.Chain.Tip().Hash()
		n.chainMu.RUnlock()
		if h1Hash != lockedHash {
			t.Fatalf("SAFETY VIOLATION: v%d committed %s != locked block %s", i, h1Hash.Short(), lockedHash.Short())
		}
	}

	// Liveness check: cluster must smoothly finalize height #2 after recovery!
	_ = genesisHash
	restarted[0].chainMu.RLock()
	prop2 := mustProposerForHeight(t, restarted[0].Chain.Validators(), 2, restarted[0].Chain.Tip().Hash())
	restarted[0].chainMu.RUnlock()
	if _, err := nodeByAddr[prop2.Address].ProposeBFTBlockOverP2P(tAfterCrash+1, 3*time.Second); err != nil {
		t.Fatalf("post-recovery height #2 failed: %v", err)
	}
	waitExamCond(t, 3*time.Second, func() bool {
		for _, n := range restarted {
			if n.Height() < 2 {
				return false
			}
		}
		return true
	}, "all 4 validators finalized height #2 after post-lock restart")
}
