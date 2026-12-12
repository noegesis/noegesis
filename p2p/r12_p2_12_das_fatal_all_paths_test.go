package p2p

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
	"github.com/noegesis/noegesis/storage"
)

type dasFatalHarness struct {
	kps            []*ncrypto.KeyPair
	vs             *ledger.ValidatorSet
	genHash        ncrypto.Hash
	hReveal        uint64
	lastTS         int64
	revealedBrain  *evalvm.Brain
	revealedLeaf0  ncrypto.Hash
	victim         *PeerNode
	victimCAS      *storage.CASStore
	victimWAL      *SignStateStore
	honest         *PeerNode
	honestCAS      *storage.CASStore
	honestHReveal  *ledger.Block
	honestPropKP   *ncrypto.KeyPair
	victimValKP    *ncrypto.KeyPair
	honestFinalQC  *ledger.QuorumCertificate
	honestProposal *ProposalMsg
}

// setupDASFatalHarness advances two identical 4-validator BFT chains (honest & victim)
// to H_reveal - 1 with a valid committed and revealed brain stored in each node's
// local CASStore, builds a valid H_reveal candidate/finalized block on the intact
// honest node, and then deletes one revealed chunk from victim's local CASStore to
// simulate a deterministic local DAS self-check invariant bug (Round-12 P2 #12).
func setupDASFatalHarness(t *testing.T, tag string, victimIsProposer bool) *dasFatalHarness {
	t.Helper()
	sched := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	policy.SignificanceBatchBytes = 2
	policy.SignificanceMinBatches = 2

	kps := make([]*ncrypto.KeyPair, 4)
	vals := make([]ledger.Validator, 4)
	bals := make(map[ncrypto.Address]uint64, 4)
	for i := 0; i < 4; i++ {
		kps[i] = p2pSecKey(t, fmt.Sprintf("%s-v%d", tag, i))
		vals[i] = ledger.Validator{
			Address:     kps[i].Address,
			PubKey:      kps[i].PublicKeyBytes(),
			VotingPower: 100 * protocol.NoetsPerNOE,
		}
		bals[kps[i].Address] = 5_000 * protocol.NoetsPerNOE
	}
	minerKP := p2pSecKey(t, tag+"-miner")
	bals[minerKP.Address] = 5_000 * protocol.NoetsPerNOE

	vs, err := ledger.NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}

	mkChain := func() (*ledger.Chain, *storage.CASStore) {
		ch, err := ledger.NewChainWithCommittee(sched, policy, kps[0], bals, testfixtures.NewGenesisUniformBrain(), vs)
		if err != nil {
			t.Fatal(err)
		}
		cas := storage.NewCASStore()
		if err := ch.EnableDAS(cas, 4); err != nil {
			t.Fatal(err)
		}
		return ch, cas
	}

	honestCh, honestCAS := mkChain()
	victimCh, victimCAS := mkChain()
	genHash := honestCh.GenesisHash()

	_, hCommit, hExam, hReveal, _ := sched.Bounds(1)
	if hReveal <= hExam+1 {
		t.Fatalf("unexpected schedule bounds: commit=%d exam=%d reveal=%d", hCommit, hExam, hReveal)
	}

	// Build a valid distinct brain whose chunk does not collide with baseline.
	brain := testfixtures.NewGenesisUniformBrain()
	brain.Name = "R12-DAS-Fatal-Brain"
	brain.Weights.Tensors[0].Values[0] += 13
	nonce := [ncrypto.NonceSize]byte{0x42}
	commitHash := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  minerKP.Address,
		Tier:       policy.Tier.TierID,
		Epoch:      1,
		ArchHash:   brain.ArchHash(),
		WeightRoot: brain.WeightRoot(),
		Nonce:      nonce,
	})
	sc, err := ncrypto.SignCommitment(minerKP, policy.Tier.TierID, 1, policy.MinBondNoets, commitHash)
	if err != nil {
		t.Fatal(err)
	}
	commitTx, err := ledger.NewCommitTx(minerKP, sc, ledger.DefaultMinMempoolFeeNoets, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := honestCh.SubmitTx(commitTx); err != nil {
		t.Fatalf("submit commit: %v", err)
	}

	proposerFor := func(ch *ledger.Chain, h uint64) *ncrypto.KeyPair {
		curVS := ch.Validators()
		p, err := curVS.ProposerForRound(h, 0, ch.TipHash())
		if err != nil {
			t.Fatal(err)
		}
		for _, kp := range kps {
			if kp.Address == p.Address {
				return kp
			}
		}
		t.Fatalf("proposer %s not in kps", p.Address)
		return nil
	}

	signQC := func(blk *ledger.Block) *ledger.QuorumCertificate {
		votes := make([]ledger.CommitVote, 0, 3)
		for i := 0; i < 3; i++ {
			cv, err := ledger.SignBFTVote(kps[i], genHash, blk.Header.Height, 0, ledger.VoteTypeCommit, blk.Hash())
			if err != nil {
				t.Fatal(err)
			}
			votes = append(votes, cv)
		}
		return &ledger.QuorumCertificate{
			Height:    blk.Header.Height,
			Round:     0,
			BlockHash: blk.Hash(),
			Votes:     votes,
		}
	}

	ts := int64(1796940000)
	// Advance both chains through H_reveal - 1 (with commit at h=1, exam at hExam+1, reveal at hExam+1).
	for h := uint64(1); h < hReveal; h++ {
		ts += 2
		propKP := proposerFor(honestCh, h)
		var examPayload *ledger.BlockExamPayload
		if h == hExam+1 {
			examPayload = &ledger.BlockExamPayload{
				Name:         "r12-das-exam",
				CanaryTokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3},
				FullTokens:   []uint32{0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3},
			}
		}
		if h == hExam+2 || (h == hExam+1 && hReveal == hExam+2) {
			// Submit reveal on the last block strictly before H_reveal (or right after exam locks).
		}
		cand, err := honestCh.BuildCandidateBlockForRoundWithExam(propKP, 0, ts, examPayload)
		if err != nil {
			t.Fatalf("build h=%d: %v", h, err)
		}
		cand.QC = signQC(cand)
		if err := honestCh.ApplyBlock(cand); err != nil {
			t.Fatalf("honest apply h=%d: %v", h, err)
		}
		if err := victimCh.ApplyBlock(cand); err != nil {
			t.Fatalf("victim apply h=%d: %v", h, err)
		}
		if h == hExam+1 {
			// Exam is now locked; submit reveal tx so it lands in the next block (H_reveal - 1).
			canaryEx := &evalvm.Exam{Name: examPayload.Name, Tokens: examPayload.CanaryTokens}
			fullEx := &evalvm.Exam{Name: examPayload.Name, Tokens: examPayload.FullTokens}
			cRes, err := evalvm.Evaluate(brain, canaryEx, policy.Tier)
			if err != nil {
				t.Fatalf("eval canary: %v", err)
			}
			fRes, err := evalvm.Evaluate(brain, fullEx, policy.Tier)
			if err != nil {
				t.Fatalf("eval full: %v", err)
			}
			rev, err := protocol.SignReveal(minerKP, policy.Tier.TierID, 1, brain, nonce, cRes.LossInt64, fRes.LossInt64, fRes.TraceRoot, fRes.StepCheckpoints)
			if err != nil {
				t.Fatalf("sign reveal: %v", err)
			}
			revTx, err := ledger.NewRevealTx(minerKP, rev, ledger.DefaultMinMempoolFeeNoets, 1)
			if err != nil {
				t.Fatalf("new reveal tx: %v", err)
			}
			if err := honestCh.SubmitTx(revTx); err != nil {
				t.Fatalf("submit reveal: %v", err)
			}
		}
	}

	// Build intact H_reveal candidate and finalized block on honestCh (without applying to victimCh).
	ts += 2
	hRevealProp := proposerFor(honestCh, hReveal)
	candHReveal, err := honestCh.BuildCandidateBlockForRoundWithExam(hRevealProp, 0, ts, nil)
	if err != nil {
		t.Fatalf("honest build H_reveal=%d: %v", hReveal, err)
	}
	qcHReveal := signQC(candHReveal)
	finalHReveal := candHReveal.Clone()
	finalHReveal.QC = qcHReveal.Clone()
	// Sanity-check that finalHReveal is valid on an intact chain without advancing
	// honestCh past H_reveal-1 (otherwise handshake auto-syncs H_reveal immediately).
	if err := honestCh.VerifyCandidateBlock(candHReveal); err != nil {
		t.Fatalf("honest verify H_reveal=%d: %v", hReveal, err)
	}

	// Pick victim validator key (either the H_reveal proposer or a non-proposer validator).
	var victimValKP *ncrypto.KeyPair
	if victimIsProposer {
		victimValKP = hRevealProp
	} else {
		for _, kp := range kps {
			if kp.Address != hRevealProp.Address {
				victimValKP = kp
				break
			}
		}
	}

	// Corrupt victim's local CASStore by deleting the revealed brain's first tensor leaf.
	tmpCAS := storage.NewCASStore()
	tmpManifest, _, err := tmpCAS.PutBrain(brain)
	if err != nil {
		t.Fatal(err)
	}
	leaf0 := tmpManifest.ChunkHashes[0]
	if _, _, ok := victimCAS.GetChunkWithIndex(leaf0); !ok {
		t.Fatalf("precondition: revealed brain chunk %s missing from victim CASStore before fault injection", leaf0.Short())
	}
	victimCAS.DeleteChunk(leaf0)

	honestNode := NewPeerNode(tag+"-honest", honestCh)
	honestNode.DisableAutoTimers = true
	honestNode.DisablePBTSClock = true

	victimNode := NewPeerNode(tag+"-victim", victimCh)
	victimNode.DisableAutoTimers = true
	victimNode.DisablePBTSClock = true
	victimNode.SetValidatorKey(victimValKP)
	walPath := filepath.Join(t.TempDir(), "victim_wal.json")
	if err := victimNode.InitSignStatePath(walPath, hReveal-1); err != nil {
		t.Fatalf("init victim WAL: %v", err)
	}
	victimNode.bftMu.Lock()
	victimWAL := victimNode.bft.signState
	victimNode.bftMu.Unlock()

	sig, err := ledger.SignProposal(hRevealProp, genHash, hReveal, 0, -1, candHReveal.Hash())
	if err != nil {
		t.Fatal(err)
	}
	wb, err := toWireBlock(candHReveal)
	if err != nil {
		t.Fatal(err)
	}
	pm := &ProposalMsg{
		Height:         hReveal,
		Round:          0,
		ValidRound:     -1,
		Block:          wb,
		Proposer:       hRevealProp.Address,
		ProposerPubKey: hRevealProp.PublicKeyBytes(),
		ProposerSig:    sig,
	}

	return &dasFatalHarness{
		kps:            kps,
		vs:             vs,
		genHash:        genHash,
		hReveal:        hReveal,
		lastTS:         ts,
		revealedBrain:  brain,
		revealedLeaf0:  leaf0,
		victim:         victimNode,
		victimCAS:      victimCAS,
		victimWAL:      victimWAL,
		honest:         honestNode,
		honestCAS:      honestCAS,
		honestHReveal:  candHReveal,
		honestPropKP:   hRevealProp,
		victimValKP:    victimValKP,
		honestFinalQC:  qcHReveal,
		honestProposal: pm,
	}
}

// TestR12_P2_12_LocalDASFailureFatalsOnProposalValidationPath verifies Path 1:
// when VerifyCandidateBlock returns ErrInternalDASInvariant inside processProposalMsg,
// the node triggers process-level fatal (LockOutFatal + OnFatalConsensusError),
// casts NO nil prevote, and applies ZERO peer penalty.
func TestR12_P2_12_LocalDASFailureFatalsOnProposalValidationPath(t *testing.T) {
	h := setupDASFatalHarness(t, "r12-das-prop", false)
	if err := h.honest.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer h.honest.Close()
	if err := h.victim.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer h.victim.Close()

	var fatalCallbacks atomic.Int32
	h.victim.OnFatalConsensusError = func(err error) {
		fatalCallbacks.Add(1)
	}

	if err := h.victim.Connect(h.honest.Addr()); err != nil {
		t.Fatal(err)
	}
	waitExamCond(t, 3*time.Second, func() bool { return h.victim.PeerCount() == 1 }, "connected")
	pc := h.victim.connectedPeers(nil)[0]

	h.victim.processProposalMsg(pc, h.honestProposal)

	ferr := h.victim.FatalError()
	if !errors.Is(ferr, protocol.ErrInternalDASInvariant) {
		t.Fatalf("expected process-level fatal ErrInternalDASInvariant on proposal validation path, got %v", ferr)
	}
	if !errors.Is(h.victimWAL.FatalError(), protocol.ErrInternalDASInvariant) {
		t.Fatalf("expected SignStateStore LockOutFatal to latch ErrInternalDASInvariant, got %v", h.victimWAL.FatalError())
	}
	if fatalCallbacks.Load() != 1 {
		t.Fatalf("expected OnFatalConsensusError invoked once, got %d", fatalCallbacks.Load())
	}
	h.victim.peersMu.RLock()
	score := pc.score
	h.victim.peersMu.RUnlock()
	if score != 0 {
		t.Fatalf("local DAS self-check failure must never penalize honest peer: score=%d", score)
	}
	h.victim.bftMu.Lock()
	_, voted := h.victim.bft.prevotes[hrKey{Height: h.hReveal, Round: 0}][h.victimValKP.Address]
	h.victim.bftMu.Unlock()
	if voted {
		t.Fatalf("node must NOT cast a nil (or any) prevote after ErrInternalDASInvariant")
	}
}

// TestR12_P2_12_LocalDASFailureFatalsOnProposerPath verifies Path 2:
// when ProposeBFTBlockOverP2PForRound hits ErrInternalDASInvariant during
// BuildCandidateBlockForRoundWithExamReport, the proposer immediately locks out
// its SignStateStore and triggers process-level fatal without swallowing the error.
func TestR12_P2_12_LocalDASFailureFatalsOnProposerPath(t *testing.T) {
	h := setupDASFatalHarness(t, "r12-das-proposer", true)
	var fatalCallbacks atomic.Int32
	h.victim.OnFatalConsensusError = func(err error) {
		fatalCallbacks.Add(1)
	}

	blk, err := h.victim.ProposeBFTBlockOverP2PForRound(0, h.lastTS, time.Second)
	if blk != nil {
		t.Fatalf("expected nil block on local DAS invariant failure, got height=%d", blk.Header.Height)
	}
	if !errors.Is(err, protocol.ErrInternalDASInvariant) {
		t.Fatalf("expected ErrInternalDASInvariant from ProposeBFTBlockOverP2PForRound, got %v", err)
	}
	if !errors.Is(h.victim.FatalError(), protocol.ErrInternalDASInvariant) {
		t.Fatalf("expected PeerNode FatalError ErrInternalDASInvariant, got %v", h.victim.FatalError())
	}
	if !errors.Is(h.victimWAL.FatalError(), protocol.ErrInternalDASInvariant) {
		t.Fatalf("expected SignStateStore LockOutFatal, got %v", h.victimWAL.FatalError())
	}
	if fatalCallbacks.Load() != 1 {
		t.Fatalf("expected OnFatalConsensusError invoked once, got %d", fatalCallbacks.Load())
	}
}

// TestR12_P2_12_LocalDASFailureFatalsOnBlockSyncPathWithoutPeerPenalty verifies
// Path 3: when MsgBlock sync applies an honest finalized H_reveal block and hits
// local ErrInternalDASInvariant, the syncing node triggers process-level fatal
// (LockOutFatal) and applies ZERO penalty to the honest peer.
func TestR12_P2_12_LocalDASFailureFatalsOnBlockSyncPathWithoutPeerPenalty(t *testing.T) {
	h := setupDASFatalHarness(t, "r12-das-sync", false)
	if err := h.honest.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer h.honest.Close()
	if err := h.victim.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer h.victim.Close()

	var fatalCallbacks atomic.Int32
	h.victim.OnFatalConsensusError = func(err error) {
		fatalCallbacks.Add(1)
	}

	if err := h.victim.Connect(h.honest.Addr()); err != nil {
		t.Fatal(err)
	}
	waitExamCond(t, 3*time.Second, func() bool { return h.victim.PeerCount() == 1 && h.honest.PeerCount() == 1 }, "connected")
	victimSidePC := h.victim.connectedPeers(nil)[0]
	honestSidePC := h.honest.connectedPeers(nil)[0]

	finalBlk := h.honestHReveal.Clone()
	finalBlk.QC = h.honestFinalQC.Clone()
	wb, err := toWireBlock(finalBlk)
	if err != nil {
		t.Fatal(err)
	}
	if err := honestSidePC.send(MsgBlock, wb); err != nil {
		t.Fatal(err)
	}

	waitExamCond(t, 3*time.Second, func() bool { return h.victim.FatalError() != nil }, "victim fatal on sync")
	if !errors.Is(h.victim.FatalError(), protocol.ErrInternalDASInvariant) {
		t.Fatalf("expected ErrInternalDASInvariant on MsgBlock sync path, got %v", h.victim.FatalError())
	}
	if !errors.Is(h.victimWAL.FatalError(), protocol.ErrInternalDASInvariant) {
		t.Fatalf("expected SignStateStore LockOutFatal on sync path, got %v", h.victimWAL.FatalError())
	}
	waitExamCond(t, 3*time.Second, func() bool { return fatalCallbacks.Load() > 0 }, "fatal callback on sync")
	if fatalCallbacks.Load() != 1 {
		t.Fatalf("expected OnFatalConsensusError invoked once, got %d", fatalCallbacks.Load())
	}
	h.victim.peersMu.RLock()
	score := victimSidePC.score
	h.victim.peersMu.RUnlock()
	if score != 0 {
		t.Fatalf("MsgBlock sync ErrInternalDASInvariant must NOT penalize honest peer: score=%d", score)
	}
	if h.victim.rejected != 0 {
		t.Fatalf("MsgBlock sync ErrInternalDASInvariant must NOT increment peer rejection counter: rejected=%d", h.victim.rejected)
	}
}

// TestR12_P2_12_LocalDASFailureFatalsOnCommitPath verifies Path 4 (commitWithQC):
// committing a +2/3 precommitted block that hits ErrInternalDASInvariant triggers
// fatal stop preserving both ErrFatalConsensusCommit and ErrInternalDASInvariant.
func TestR12_P2_12_LocalDASFailureFatalsOnCommitPath(t *testing.T) {
	h := setupDASFatalHarness(t, "r12-das-commit", false)
	var fatalCallbacks atomic.Int32
	h.victim.OnFatalConsensusError = func(err error) {
		fatalCallbacks.Add(1)
	}

	blk, err := h.victim.commitWithQC(h.honestHReveal, h.honestFinalQC)
	if blk != nil {
		t.Fatalf("expected nil block on commit DAS fatal, got height=%d", blk.Header.Height)
	}
	if !errors.Is(err, ErrFatalConsensusCommit) || !errors.Is(err, protocol.ErrInternalDASInvariant) {
		t.Fatalf("expected ErrFatalConsensusCommit wrapping ErrInternalDASInvariant, got %v", err)
	}
	if !errors.Is(h.victimWAL.FatalError(), protocol.ErrInternalDASInvariant) {
		t.Fatalf("expected SignStateStore LockOutFatal to wrap ErrInternalDASInvariant, got %v", h.victimWAL.FatalError())
	}
	if fatalCallbacks.Load() != 1 {
		t.Fatalf("expected OnFatalConsensusError invoked once, got %d", fatalCallbacks.Load())
	}
}
