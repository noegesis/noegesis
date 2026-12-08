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
// timeliness enforcement (SPEC-003 §3.5 / E6):
//   - A Byzantine proposer trying to fast-forward timestamps by +7200s/block
//     to race past H_exam's 12-hour minimum window in 6 blocks is rejected by
//     honest validators' local PBTS check [localNow - PRECISION, localNow + PRECISION + MSGDELAY].
//   - Honest validators cast nil (withhold commit votes), preventing quorum and
//     blocking premature entry into H_exam; via Round-1 view-change, an honest
//     backup proposer finalizes a timely block at simNow.
//   - ledger.ApplyBlock remains 100% wall-clock-free for deterministic offline
//     replay of historical blocks.
func TestE6AdversarialPBTSProposerFastForwardBlocked(t *testing.T) {
	kps := []*ncrypto.KeyPair{
		p2pSecKey(t, "pbts-v0"),
		p2pSecKey(t, "pbts-v1"),
		p2pSecKey(t, "pbts-v2"),
		p2pSecKey(t, "pbts-v3"),
	}
	vals := make([]ledger.Validator, len(kps))
	kpByAddr := make(map[ncrypto.Address]*ncrypto.KeyPair, len(kps))
	for i, kp := range kps {
		kpByAddr[kp.Address] = kp
		vals[i] = ledger.Validator{Address: kp.Address, PubKey: kp.PublicKeyBytes(), VotingPower: 100}
	}
	vs, err := ledger.NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}

	// Schedule requiring 43,200s (12h) for FutureDelay (6 blocks * 7200s = 43,200s is
	// theoretically reachable under single-block MaxStep, so PBTS MUST stop fast-forwarding).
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

	// Race-free simulated local wall clock for all honest validators.
	var simNow atomic.Int64
	simNow.Store(1_800_000_000)
	clockFn := func() time.Time { return time.Unix(simNow.Load(), 0) }

	balances := map[ncrypto.Address]uint64{kps[0].Address: 100 * protocol.NoetsPerNOE}
	nodes := make([]*PeerNode, len(kps))
	nodeByAddr := make(map[ncrypto.Address]*PeerNode, len(kps))
	for i, kp := range kps {
		ch, err := ledger.NewChainWithCommittee(sched, protocol.DefaultEdgePolicy(), kps[0], balances, testfixtures.NewGenesisUniformBrain(), vs)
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
	waitExamCond(t, 2*time.Second, func() bool {
		for _, n := range nodes {
			if n.PeerCount() < 3 {
				return false
			}
		}
		return true
	}, "all 4 PBTS validators connected")

	// 1. Timely Block #1 at simNow -> MUST succeed cleanly!
	sched1 := vs.ProposerForHeight(1, nodes[0].Chain.Tip().Hash())
	blk1, err := nodeByAddr[sched1.Address].ProposeBFTBlockOverP2P(simNow.Load(), 3*time.Second)
	if err != nil {
		t.Fatalf("timely block #1 failed: %v", err)
	}
	waitExamCond(t, 2*time.Second, func() bool {
		for _, n := range nodes {
			if n.Height() < 1 {
				return false
			}
		}
		return true
	}, "all 4 validators finalized timely block #1")

	// 2. Attack A: Byzantine Round-0 proposer jumps +7200s on Block #2 to race toward H_exam!
	//    Valid under ledger.ValidateBlockTimestamp (<= +7200s), so ONLY PBTS stops it.
	sched2 := vs.ProposerForHeight(2, blk1.Hash())
	evilProposer := nodeByAddr[sched2.Address]
	if _, err := evilProposer.ProposeBFTBlockOverP2P(simNow.Load()+ledger.MaxBlockTimestampStepSeconds, 600*time.Millisecond); !errors.Is(err, ErrQuorumTimeout) {
		t.Fatalf("expected ErrQuorumTimeout when proposer jumps +7200s past PBTS bound, got %v", err)
	}
	for _, n := range nodes {
		if n.Height() != 1 {
			t.Fatalf("PBTS failed: node %s advanced to height %d on +7200s future timestamp", n.ID, n.Height())
		}
	}
	rejected := 0
	for _, n := range nodes {
		if n != evilProposer {
			rejected += n.RejectedProposals()
		}
	}
	if rejected < 3 {
		t.Fatalf("expected all 3 honest peer validators to reject +7200s PBTS proposal, got %d", rejected)
	}

	// 3. Attack B: Advance real clock by 30s, then send a stale backdated proposal
	//    (simNow - PRECISION - 1, still > parent) directly -> honest validators reject it!
	simNow.Add(30)
	staleCand, err := evilProposer.Chain.BuildCandidateBlock(kpByAddr[sched2.Address], simNow.Load()-int64(DefaultPBTSPrecision/time.Second)-1)
	if err != nil {
		t.Fatalf("build stale candidate: %v", err)
	}
	evilProposer.broadcastProposal(staleCand, nil)
	waitExamCond(t, 2*time.Second, func() bool {
		tot := 0
		for _, n := range nodes {
			if n != evilProposer {
				tot += n.RejectedProposals()
			}
		}
		return tot >= 6 // 3 from +7200s attack + 3 from stale attack
	}, "honest validators rejected stale < localNow - PRECISION proposal")

	// 4. Recovery via Round-1 view-change: the 3 honest validators move to Round 1 and
	//    the honest Round-1 backup proposer finalizes timely Block #2 at current simNow!
	honestNodes := make([]*PeerNode, 0, 3)
	for _, n := range nodes {
		if n != evilProposer {
			honestNodes = append(honestNodes, n)
		}
	}
	for _, n := range honestNodes {
		if _, err := n.TriggerViewChange(2, 1); err != nil {
			t.Fatalf("TriggerViewChange: %v", err)
		}
	}
	waitExamCond(t, 2*time.Second, func() bool {
		for _, n := range honestNodes {
			if n.CurrentRoundForHeight(2) < 1 {
				return false
			}
		}
		return true
	}, "3 honest validators reached Round 1 for height 2")

	sched2R1 := vs.ProposerForRound(2, 1, blk1.Hash())
	backupProposer := nodeByAddr[sched2R1.Address]
	blk2, err := backupProposer.ProposeBFTBlockOverP2PForRound(1, simNow.Load(), 3*time.Second)
	if err != nil {
		t.Fatalf("timely Round-1 block #2 failed: %v", err)
	}

	// 5. Offline ApplyBlock on a fresh chain succeeds deterministically with zero wall clock!
	offlineReplay, err := ledger.NewChainWithCommittee(sched, protocol.DefaultEdgePolicy(), kps[0], balances, testfixtures.NewGenesisUniformBrain(), vs)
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
