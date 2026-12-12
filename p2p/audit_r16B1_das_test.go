package p2p

import (
	"errors"
	"testing"
	"time"

	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/storage"
)

// Proposal path over a real TCP readLoop: the penalty is applied by readLoop
// from processProposalMsg's int return, which the PR's own test discards.
func TestAuditR16B1_DASProposalPathZeroPenaltyThroughReadLoop(t *testing.T) {
	h := setupDASFatalHarness(t, "r16b1-prop", false)
	for _, n := range []*PeerNode{h.honest, h.victim} {
		if err := n.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		defer n.Close()
	}
	if err := h.victim.Connect(h.honest.Addr()); err != nil {
		t.Fatal(err)
	}
	waitExamCond(t, 3*time.Second, func() bool { return h.victim.PeerCount() == 1 && h.honest.PeerCount() == 1 }, "connected")
	pc := h.victim.connectedPeers(nil)[0]
	if err := h.honest.connectedPeers(nil)[0].send(MsgProposal, h.honestProposal); err != nil {
		t.Fatal(err)
	}
	waitExamCond(t, 3*time.Second, func() bool { return h.victim.FatalError() != nil }, "fatal")
	time.Sleep(300 * time.Millisecond)
	h.victim.peersMu.RLock()
	score := pc.score
	h.victim.peersMu.RUnlock()
	if !errors.Is(h.victim.FatalError(), protocol.ErrInternalDASInvariant) || score != 0 {
		t.Fatalf("fatal=%v score=%d", h.victim.FatalError(), score)
	}
}

// Sync path with NO validator set (devnet): no QC exists, so a purely
// QC-gated stage-3 classification would charge the honest peer.
func TestAuditR16B1_DASSyncNoValidatorSetStillFatal(t *testing.T) {
	sched := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	policy.SignificanceBatchBytes, policy.SignificanceMinBatches = 2, 2
	kp, mk := p2pSecKey(t, "r16b1-dev"), p2pSecKey(t, "r16b1-miner")
	bals := map[ncrypto.Address]uint64{kp.Address: 5000 * protocol.NoetsPerNOE, mk.Address: 5000 * protocol.NoetsPerNOE}
	newCh := func() (*ledger.Chain, *storage.CASStore) {
		c, err := ledger.NewChainWithCommittee(sched, policy, kp, bals, testfixtures.NewGenesisUniformBrain(), nil)
		if err != nil {
			t.Fatal(err)
		}
		cas := storage.NewCASStore()
		if err := c.EnableDAS(cas, 4); err != nil {
			t.Fatal(err)
		}
		return c, cas
	}
	hc, _ := newCh()
	vc, vcas := newCh()
	brain := testfixtures.NewGenesisUniformBrain()
	brain.Name = "R16-B1"
	brain.Weights.Tensors[0].Values[0] += 13
	nonce := [ncrypto.NonceSize]byte{0x42}
	ch := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{MinerAddr: mk.Address, Tier: policy.Tier.TierID, Epoch: 1, ArchHash: brain.ArchHash(), WeightRoot: brain.WeightRoot(), Nonce: nonce})
	sc, err := ncrypto.SignCommitment(mk, policy.Tier.TierID, 1, policy.MinBondNoets, ch)
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := ledger.NewCommitTx(mk, sc, ledger.DefaultMinMempoolFeeNoets, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := hc.SubmitTx(ctx); err != nil {
		t.Fatal(err)
	}
	_, _, hExam, hReveal, _ := sched.Bounds(1)
	ts := int64(1796940000)
	var last *ledger.Block
	for h := uint64(1); h <= hReveal; h++ {
		ts += 2
		var ex *ledger.BlockExamPayload
		if h == hExam+1 {
			ex = &ledger.BlockExamPayload{Name: "x", CanaryTokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3}, FullTokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3}}
		}
		b, err := hc.BuildCandidateBlockForRoundWithExam(kp, 0, ts, ex)
		if err != nil {
			t.Fatalf("build %d: %v", h, err)
		}
		if err := hc.ApplyBlock(b); err != nil {
			t.Fatalf("apply %d: %v", h, err)
		}
		last = b
		if h == hReveal {
			break
		}
		if err := vc.ApplyBlock(b); err != nil {
			t.Fatal(err)
		}
		if ex != nil {
			c, err := evalvm.Evaluate(brain, &evalvm.Exam{Name: ex.Name, Tokens: ex.CanaryTokens}, policy.Tier)
			if err != nil {
				t.Fatal(err)
			}
			f, err := evalvm.Evaluate(brain, &evalvm.Exam{Name: ex.Name, Tokens: ex.FullTokens}, policy.Tier)
			if err != nil {
				t.Fatal(err)
			}
			_ = c
			r16SubmitReveal(t, hc, mk, brain, nonce, c, f)
		}
	}
	r16CorruptCAS(t, vcas, brain)
	if err := vc.VerifyCandidateBlock(last); !errors.Is(err, protocol.ErrInternalDASInvariant) {
		t.Fatalf("precondition: %v", err)
	}
	honest, victim := NewPeerNode("r16b1-h", hc), NewPeerNode("r16b1-v", vc)
	for _, n := range []*PeerNode{honest, victim} {
		n.DisableAutoTimers, n.DisablePBTSClock = true, true
		if err := n.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		defer n.Close()
	}
	// Connecting triggers real catch-up: the victim is one block behind.
	if err := victim.Connect(honest.Addr()); err != nil {
		t.Fatal(err)
	}
	dl := time.Now().Add(3 * time.Second)
	for time.Now().Before(dl) && victim.FatalError() == nil && victim.RejectedBlocks() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if !errors.Is(victim.FatalError(), protocol.ErrInternalDASInvariant) || victim.RejectedBlocks() != 0 {
		t.Fatalf("no-valset DAS invariant charged to honest peer: fatal=%v rejected=%d", victim.FatalError(), victim.RejectedBlocks())
	}
}

func r16SubmitReveal(t *testing.T, c *ledger.Chain, mk *ncrypto.KeyPair, brain *evalvm.Brain, nonce [ncrypto.NonceSize]byte, cr, fr *evalvm.EvalResult) {
	t.Helper()
	pol := protocol.DefaultEdgePolicy()
	rev, err := protocol.SignReveal(mk, pol.Tier.TierID, 1, brain, nonce, cr.LossInt64, fr.LossInt64, fr.TraceRoot, fr.StepCheckpoints)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := ledger.NewRevealTx(mk, rev, ledger.DefaultMinMempoolFeeNoets, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SubmitTx(tx); err != nil {
		t.Fatal(err)
	}
}

func r16CorruptCAS(t *testing.T, cas *storage.CASStore, brain *evalvm.Brain) {
	t.Helper()
	m, _, err := storage.NewCASStore().PutBrain(brain)
	if err != nil {
		t.Fatal(err)
	}
	cas.DeleteChunk(m.ChunkHashes[0])
}
