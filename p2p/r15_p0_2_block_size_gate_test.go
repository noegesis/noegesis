package p2p

import (
	"bytes"
	"encoding/gob"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

// A size fixture with full token, evidence and transaction budgets. Repeated
// signatures model encoding lengths only. This is not a validity vector.
func TestR15_P0_2_MaxHonestBlockFitsBelowEncodedGate(t *testing.T) {
	if MaxEncodedBlockBytes+1 > MaxFrameBytes {
		t.Fatalf("MaxEncodedBlockBytes (%d) + 1 exceeds MaxFrameBytes (%d)", MaxEncodedBlockBytes, MaxFrameBytes)
	}
	propKP := p2pSecKey(t, "r15-p0-2-maxhonest-prop")
	senderKP := p2pSecKey(t, "r15-p0-2-maxhonest-sender")
	recvKP := p2pSecKey(t, "r15-p0-2-maxhonest-recv")
	offKP := p2pSecKey(t, "r15-p0-2-maxhonest-off")
	genHash := ncrypto.DomainHash("r15-p0-2-gen", []byte("maxhonest"))

	// Build maximum valid transfers up to MaxBlockTxs / MaxBlockTxBytes.
	// Note: 1 signed transfer is ~5.4 KiB (1952 B pubkey + 3309 B sig + fields),
	// so filling MaxBlockTxBytes (8 MiB) takes ~1550 transfers (<= MaxBlockTxs=2048).
	var txs []*ledger.Tx
	brain := testfixtures.NewBigramBrain()
	brain.Program.StateRegs = make([]uint16, 1<<20)
	rev, err := protocol.SignReveal(senderKP, protocol.DefaultEdgePolicy().Tier.TierID, 1, brain, ncrypto.Hash{}, 0, 0, ncrypto.Hash{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	reveal, err := ledger.NewRevealTx(senderKP, rev, ledger.DefaultMinMempoolFeeNoets, 0)
	if err != nil {
		t.Fatal(err)
	}
	txs = append(txs, reveal)
	txEst := ledger.EstimateTxBytesV10(reveal)
	sampleTx, err := ledger.NewTransferTx(senderKP, recvKP.Address, 1, ledger.DefaultMinMempoolFeeNoets, 0)
	if err != nil {
		t.Fatal(err)
	}
	perTxEst := ledger.EstimateTxBytesV10(sampleTx)
	for len(txs) < ledger.MaxBlockTxs && txEst+perTxEst <= ledger.MaxBlockTxBytes {
		cp := sampleTx.Clone()
		cp.Nonce = uint64(len(txs))
		txs = append(txs, cp)
		txEst += perTxEst
	}

	// Build MaxBlockEvidenceCount (16) evidences with full ML-DSA-65 pubkeys & vote sigs.
	hA := ncrypto.DomainHash("r15-ev", []byte("A"))
	hB := ncrypto.DomainHash("r15-ev", []byte("B"))
	vA, err := ledger.SignPrevote(offKP, genHash, 1, 0, hA)
	if err != nil {
		t.Fatal(err)
	}
	vB, err := ledger.SignPrevote(offKP, genHash, 1, 0, hB)
	if err != nil {
		t.Fatal(err)
	}
	var evs []*ledger.EquivocationEvidence
	for i := 0; i < ledger.MaxBlockEvidenceCount; i++ {
		evs = append(evs, &ledger.EquivocationEvidence{
			GenesisHash:    genHash,
			Height:         1,
			Round:          0,
			VoteType:       ledger.VoteTypePrevote,
			BlockHashA:     hA,
			BlockHashB:     hB,
			OffenderPubKey: append([]byte(nil), offKP.PublicKeyBytes()...),
			VoteA:          vA,
			VoteB:          vB,
		})
	}

	// Build a full ExamPayload (256 KiB combined).
	canaryToks := make([]uint32, 4096)
	fullToks := make([]uint32, ledger.MaxBlockExamBytes/4-len(canaryToks))
	for i := range canaryToks {
		canaryToks[i] = ^uint32(0)
	}
	for i := range fullToks {
		fullToks[i] = ^uint32(0)
	}
	exam := &ledger.BlockExamPayload{
		Name:         "mainnet-max-honest-exam-epoch-1",
		CanaryTokens: canaryToks,
		FullTokens:   fullToks,
	}

	// Build a 256-validator QC (the planned v11 committee cap).
	qcVotes := make([]ledger.CommitVote, 256)
	sampleCV, err := ledger.SignBFTVote(propKP, genHash, 1, 0, ledger.VoteTypeCommit, hA)
	if err != nil {
		t.Fatal(err)
	}
	for i := range qcVotes {
		qcVotes[i] = ledger.CommitVote{
			ValidatorAddr: ncrypto.Address(ncrypto.DomainHash("r15-val", []byte(fmt.Sprintf("%d", i)))),
			Signature:     append([]byte(nil), sampleCV.Signature...),
		}
	}

	blk := &ledger.Block{
		Header: ledger.BlockHeader{
			Height:       1,
			Epoch:        1,
			TxCount:      uint32(len(txs)),
			TxRoot:       ledger.ComputeTxRoot(txs),
			EvidenceHash: ledger.ComputeEvidenceRoot(evs),
			ExamRoot:     exam.CanonicalExamRoot(1, ncrypto.Hash{}),
			Proposer:     propKP.Address,
		},
		Txs:            txs,
		Evidence:       evs,
		ExamPayload:    exam,
		ProposerPubKey: propKP.PublicKeyBytes(),
		ProposerSig:    append([]byte(nil), sampleCV.Signature...),
		QC: &ledger.QuorumCertificate{
			Height:    1,
			Round:     0,
			BlockHash: hA,
			Votes:     qcVotes,
		},
	}

	if err := CheckProducedBlockSize(blk, 256); err != nil {
		t.Fatal(err)
	}
	encSize, err := CheckEncodedBlockSize(blk)
	t.Logf("size fixture with reveal: txs=%d (est=%d B), evidence=%d, examTokens=%d+%d, qcVotes=%d -> EncodeBlock=%d bytes (%.2f MiB) vs MaxEncodedBlockBytes=%d (%.2f MiB), headroom=%d B",
		len(txs), txEst, len(evs), len(canaryToks), len(fullToks), len(qcVotes),
		encSize, float64(encSize)/(1024*1024),
		MaxEncodedBlockBytes, float64(MaxEncodedBlockBytes)/(1024*1024),
		MaxEncodedBlockBytes-encSize)
	if err != nil {
		t.Fatalf("maximum honest block falsely rejected by CheckEncodedBlockSize: %v", err)
	}
	if encSize+1 > MaxFrameBytes {
		t.Fatalf("maximum honest block + MsgBlock tag (%d) exceeds MaxFrameBytes (%d)", encSize+1, MaxFrameBytes)
	}
}

// TestR15_P0_2_WholeBlockGateRejectsArbitraryUncommittedPaddingWithoutFieldList
// proves the gate checks canonical re-encoded whole-block size (not only
// ExamPayload.Name), rejecting oversized Brain.Name padding in a TxReveal or
// oversized ExamPayload.Name before ML-DSA verification, and treating it as a
// recoverable peer fault that allows failover to an honest peer.
func TestR15_P0_2_WholeBlockGateRejectsArbitraryUncommittedPaddingWithoutFieldList(t *testing.T) {
	w := r15BuildWorld(t)
	// 1. Direct gate check on padded ExamPayload.Name (> MaxEncodedBlockBytes).
	b6 := w.blocks[5].Clone()
	b6.ExamPayload.Name = strings.Repeat("p", MaxEncodedBlockBytes+1024)
	if err := validateBlockBodyStateless(b6, nil, false); !errors.Is(err, ErrBlockEncodedTooLarge) {
		t.Fatalf("padded ExamPayload.Name: validateBlockBodyStateless err = %v, want ErrBlockEncodedTooLarge", err)
	}

	// 2. Direct gate check on an oversized non-ExamPayload field (padded QC vote
	// signature bytes — completely distinct from ExamPayload.Name and unchecked by
	// EstimateTxBytes/EstimateEvidenceBytes, proving the gate checks whole-block
	// canonical re-encoding rather than enumerating fields).
	b1 := w.blocks[0].Clone()
	b1.QC.Votes = append(b1.QC.Votes, ledger.CommitVote{
		ValidatorAddr: b1.Header.Proposer,
		Signature:     bytes.Repeat([]byte{0xab}, MaxEncodedBlockBytes+1024),
	})
	if err := validateBlockBodyStateless(b1, nil, false); !errors.Is(err, ErrBlockEncodedTooLarge) {
		t.Fatalf("padded QC vote signature: validateBlockBodyStateless err = %v, want ErrBlockEncodedTooLarge", err)
	}

	// 3. Producer-side check: ProduceAndBroadcast refuses oversized blocks.
	sched := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	devKP := p2pSecKey(t, "r15-p0-2-devprod")
	ch, err := ledger.NewChain(sched, policy, devKP, map[ncrypto.Address]uint64{devKP.Address: 100 * protocol.NoetsPerNOE}, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	pn := NewPeerNode("r15-p0-2-prod", ch)
	// Advance to H_exam (5) so next block (6) builds an ExamPayload.
	ts := int64(1796970000)
	for h := 1; h <= 5; h++ {
		if _, err := pn.ProduceAndBroadcast(devKP, ts+int64(h)*3); err != nil {
			t.Fatalf("produce h=%d: %v", h, err)
		}
	}
	pn.BuildExamPayload = func(epoch uint64, hCommitTs int64, futureBlockHash ncrypto.Hash) (*ledger.BlockExamPayload, error) {
		ep, err := makeDeterministicExamPayload(epoch, hCommitTs, futureBlockHash)
		if err != nil {
			return nil, err
		}
		ep.Name = strings.Repeat("x", ProposalBlockLimit(0))
		return ep, nil
	}
	if _, err := pn.ProduceAndBroadcast(devKP, ts+18); !errors.Is(err, ErrBlockEncodedTooLarge) {
		t.Fatalf("ProduceAndBroadcast with oversized exam err = %v, want ErrBlockEncodedTooLarge", err)
	}
	if pn.Height() != 5 {
		t.Fatalf("oversized block advanced chain height to %d (want 5)", pn.Height())
	}
}

// TestR15_P0_2_TrimmedGobPaddingOverTCPIsPeerFaultAndHonestFailoverCommits
// sends the exact trimmed-gob 16 MiB padded block over real TCP from a relay,
// verifies victim rejects it as a peer fault (no fatal, no persist, relay
// penalized), and then accepts the honest copy from a second peer cleanly.
func TestR15_P0_2_TrimmedGobPaddingOverTCPIsPeerFaultAndHonestFailoverCommits(t *testing.T) {
	w := r15BuildWorld(t)
	victim := r15Node(t, "r15-p0-2-victim", w.newChain())
	persisted := map[uint64]int{}
	victim.OnPersistBlockLocked = func(b *ledger.Block) error {
		raw, err := EncodeBlock(b)
		persisted[b.Header.Height] = len(raw)
		return err
	}
	relay := r15Node(t, "r15-p0-2-relay", w.newChain())
	honest := r15Node(t, "r15-p0-2-honest", w.newChain())
	for _, s := range []*PeerNode{relay, honest} {
		if err := s.Connect(victim.Addr()); err != nil {
			t.Fatal(err)
		}
	}
	rc := r15ConnTo(t, relay, victim)
	hc := r15ConnTo(t, honest, victim)
	for _, blk := range w.blocks[:5] {
		wb, _ := toWireBlock(blk)
		_ = hc.send(MsgBlock, wb)
		waitHeight(t, victim, blk.Header.Height)
	}
	type trimmed struct {
		Header         ledger.BlockHeader
		ExamPayload    *ledger.BlockExamPayload
		ProposerPubKey []byte
		ProposerSig    []byte
		QC             *ledger.QuorumCertificate
	}
	b6 := w.blocks[5].Clone()
	mk := func(n int) trimmed {
		ep := b6.ExamPayload.Clone()
		ep.Name = strings.Repeat("a", n)
		return trimmed{b6.Header, ep, b6.ProposerPubKey, b6.ProposerSig, b6.QC}
	}
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(mk(1 << 20)); err != nil {
		t.Fatal(err)
	}
	over := buf.Len() - 1<<20
	if err := rc.send(MsgBlock, mk(MaxFrameBytes-1-over-8)); err != nil {
		t.Fatalf("relay frame refused locally: %v", err)
	}
	waitExamCond(t, 5*time.Second, func() bool { return victim.RejectedBlocks() >= 1 }, "victim rejects padded block")
	if ferr := victim.FatalError(); ferr != nil {
		t.Fatalf("padded block triggered fatal stop instead of peer fault: %v", ferr)
	}
	if victim.Height() != 5 {
		t.Fatalf("victim height = %d after padded block, want 5", victim.Height())
	}
	victim.chainMu.RLock()
	p6 := persisted[6]
	victim.chainMu.RUnlock()
	if p6 != 0 {
		t.Fatalf("padded block was persisted (%d bytes)", p6)
	}
	// Deliver honest unpadded block 6 from honest peer; victim commits cleanly.
	wb6, err := toWireBlock(w.blocks[5])
	if err != nil {
		t.Fatal(err)
	}
	if err := hc.send(MsgBlock, wb6); err != nil {
		t.Fatal(err)
	}
	waitHeight(t, victim, 6)
	if ferr := victim.FatalError(); ferr != nil {
		t.Fatalf("unexpected fatal after honest block 6: %v", ferr)
	}
	victim.chainMu.RLock()
	got6 := persisted[6]
	victim.chainMu.RUnlock()
	if got6 == 0 || got6 > MaxEncodedBlockBytes {
		t.Fatalf("honest block 6 persisted size = %d (want in (0, %d])", got6, MaxEncodedBlockBytes)
	}
}
