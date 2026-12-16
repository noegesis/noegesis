package p2p

import (
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

// TestE6AdversarialPBTSProposerFastForwardBlocked verifies CometBFT PBTS
// timeliness enforcement on fresh proposals (ValidRound == -1, SPEC-003 §3.5 & §4.5):
//   - Timely window is strictly [localNow - PRECISION - MSGDELAY, localNow + PRECISION].
//   - A Byzantine proposer trying to jump +7200s (or even +PRECISION+1s) on a fresh
//     proposal receives MsgPrevote(nil) from honest validators, fails to reach quorum,
//     and cannot advance early into H_exam.
//   - Stale fresh proposals (< localNow - PRECISION - MSGDELAY) are also rejected.
//   - After Tendermint nil-quorum timeout advances to Round 1, an honest backup
//     proposer finalizes a timely block at simNow, and offline ApplyBlock replays
//     deterministically with zero wall clock.
func TestE6AdversarialPBTSProposerFastForwardBlocked(t *testing.T) {
	// Verify exact CometBFT PBTS window direction directly:
	//   [now - PRECISION - MSGDELAY, now + PRECISION]
	const (
		nowTs int64 = 1_800_000_000
		prec  int64 = 5
		delay int64 = 10
	)
	if !IsProposalTimestampTimely(nowTs-prec-delay, nowTs, prec, delay) {
		t.Fatalf("exact lower bound now-P-D must be timely")
	}
	if IsProposalTimestampTimely(nowTs-prec-delay-1, nowTs, prec, delay) {
		t.Fatalf("now-P-D-1 must NOT be timely")
	}
	if !IsProposalTimestampTimely(nowTs+prec, nowTs, prec, delay) {
		t.Fatalf("exact upper bound now+P must be timely")
	}
	if IsProposalTimestampTimely(nowTs+prec+1, nowTs, prec, delay) {
		t.Fatalf("now+P+1 must NOT be timely (old reversed bug allowed up to now+P+D)")
	}

	kps := []*ncrypto.KeyPair{
		p2pSecKey(t, "pbts-v0"),
		p2pSecKey(t, "pbts-v1"),
		p2pSecKey(t, "pbts-v2"),
		p2pSecKey(t, "pbts-v3"),
	}
	vals := make([]ledger.Validator, len(kps))
	for i, kp := range kps {
		vals[i] = ledger.Validator{Address: kp.Address, PubKey: kp.PublicKeyBytes(), VotingPower: 100}
	}
	vs, err := ledger.NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}

	sched := ledger.EpochSchedule{
		CommitBlocks:            2,
		FutureDelayBlocks:       6,
		RevealBlocks:            2,
		ChallengeBlocks:         2,
		MinCommitDurationSec:    1,
		MinExamDurationSec:      43_200,
		MinRevealDurationSec:    2,
		MinChallengeDurationSec: 2,
	}
	if err := sched.Validate(); err != nil {
		t.Fatalf("schedule should be feasible: %v", err)
	}

	var simNow atomic.Int64
	simNow.Store(nowTs)
	clockFn := func() time.Time { return time.Unix(simNow.Load(), 0) }

	balances := map[ncrypto.Address]uint64{kps[0].Address: 100 * protocol.NoetsPerNOE}
	nodes := make([]*PeerNode, len(kps))
	nodeByAddr := make(map[ncrypto.Address]*PeerNode, len(kps))
	for i, kp := range kps {
		ch, err := ledger.NewChainWithCommittee(sched, protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations()), kps[0], balances, testfixtures.NewGenesisUniformBrain(), vs)
		if err != nil {
			t.Fatal(err)
		}
		pn := NewPeerNode("pbts-"+string(rune('0'+i)), ch)
		pn.SetValidatorKey(kp)
		if err := pn.InitSignStatePath(filepath.Join(t.TempDir(), "priv_validator_state.json"), 0); err != nil {
			t.Fatal(err)
		}
		pn.NowFunc = clockFn
		pn.PBTSPrecision = DefaultPBTSPrecision
		pn.PBTSMsgDelay = DefaultPBTSMsgDelay
		pn.TimeoutPropose = 60 * time.Second
		pn.TimeoutPrevote = 150 * time.Millisecond
		pn.TimeoutPrecommit = 120 * time.Millisecond
		pn.TimeoutDelta = 200 * time.Millisecond
		if err := pn.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		defer pn.Close()
		nodes[i] = pn
		nodeByAddr[kp.Address] = pn
	}
	for i := 0; i < len(nodes); i++ {
		for j := i + 1; j < len(nodes); j++ {
			if err := nodes[i].Connect(nodes[j].Addr()); err != nil {
				t.Fatal(err)
			}
		}
	}
	waitExamCond(t, 30*time.Second, func() bool {
		for _, n := range nodes {
			if n.PeerCount() < 3 {
				return false
			}
		}
		return true
	}, "all 4 PBTS validators connected")

	// 1. Timely Block #1 at simNow -> MUST succeed cleanly!
	sched1 := mustProposerForHeight(t, nodes[0].Chain.Validators(), 1, nodes[0].Chain.Tip().Hash())
	blk1, err := nodeByAddr[sched1.Address].ProposeBFTBlockOverP2P(simNow.Load(), 30*time.Second)
	if err != nil {
		t.Fatalf("timely block #1 failed: %v", err)
	}
	waitExamCond(t, 30*time.Second, func() bool {
		for _, n := range nodes {
			if n.Height() < 1 {
				return false
			}
		}
		return true
	}, "all 4 validators finalized timely block #1")

	// 2. Attack A: Byzantine Round-0 proposer jumps +7200s on fresh Block #2.
	//    Honest validators cast MsgPrevote(nil), reach nil precommit quorum, and advance to Round 1!
	sched2 := mustProposerForHeight(t, nodes[0].Chain.Validators(), 2, blk1.Hash())
	evilProposer := nodeByAddr[sched2.Address]
	if _, err := evilProposer.ProposeBFTBlockOverP2P(simNow.Load()+7200, 600*time.Millisecond); !errors.Is(err, ErrQuorumTimeout) {
		t.Fatalf("expected ErrQuorumTimeout when proposer jumps +7200s past PBTS bound, got %v", err)
	}
	for _, n := range nodes {
		if n.Height() != 1 {
			t.Fatalf("PBTS failed: node %s advanced to height %d on +7200s future timestamp", n.ID, n.Height())
		}
	}
	waitExamCond(t, 30*time.Second, func() bool {
		rejected := 0
		for _, n := range nodes {
			if n != evilProposer {
				rejected += n.RejectedProposals()
			}
		}
		return rejected >= 3
	}, "all 3 honest peer validators rejected +7200s PBTS proposal")
	for _, n := range nodes {
		if n.Height() != 1 {
			t.Fatalf("PBTS failed: node %s advanced to height %d after +7200s proposal rejections", n.ID, n.Height())
		}
	}

	// 3. Honest validators automatically advance to Round >= 1 via Tendermint nil-precommit timeout!
	honestNodes := make([]*PeerNode, 0, 3)
	for _, n := range nodes {
		if n != evilProposer {
			honestNodes = append(honestNodes, n)
		}
	}
	waitExamCond(t, 30*time.Second, func() bool {
		for _, n := range honestNodes {
			if n.CurrentRoundForHeight(2) < 1 {
				return false
			}
		}
		return true
	}, "3 honest validators reached Round 1 automatically after PBTS nil-precommit quorum")

	// 4. Advance real clock by 30s and let the honest Round-1 backup proposer finalize timely Block #2!
	simNow.Add(30)
	r1 := honestNodes[0].CurrentRoundForHeight(2)
	sched2R1 := mustProposerForRound(t, honestNodes[0].Chain.Validators(), 2, r1, blk1.Hash())
	backupProposer := nodeByAddr[sched2R1.Address]
	blk2, err := backupProposer.ProposeBFTBlockOverP2PForRound(r1, simNow.Load(), 30*time.Second)
	if err != nil {
		t.Fatalf("timely Round-%d block #2 failed: %v", r1, err)
	}

	// 5. Offline ApplyBlock on a fresh chain succeeds deterministically with zero wall clock!
	offlineReplay, err := ledger.NewChainWithCommittee(sched, protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations()), kps[0], balances, testfixtures.NewGenesisUniformBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	if err := offlineReplay.ApplyBlock(blk1); err != nil {
		t.Fatalf("offline replay blk1: %v", err)
	}
	if err := offlineReplay.ApplyBlock(blk2); err != nil {
		t.Fatalf("offline replay blk2: %v", err)
	}
}
