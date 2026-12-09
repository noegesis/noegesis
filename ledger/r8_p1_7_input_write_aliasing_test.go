package ledger

import (
	"bytes"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/protocol"
)

func r8Key(t *testing.T, label string) *ncrypto.KeyPair {
	t.Helper()
	seed := ncrypto.DomainHash("test/r8-p1-7-ledger", []byte(label))
	kp, err := ncrypto.KeyPairFromSeed(seed)
	if err != nil {
		t.Fatalf("NewKeyPairFromSeed(%s): %v", label, err)
	}
	return kp
}

func r8PolicyAndSchedule() (EpochSchedule, protocol.NichePolicy) {
	sched := DefaultTestnetSchedule()
	pol := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	pol.SignificanceBatchBytes = 16
	pol.SignificanceMinBatches = 4
	return sched, pol
}

func r8CyclicTokens(n int) []uint32 {
	toks := make([]uint32, n)
	for i := range toks {
		toks[i] = uint32(i % 4)
	}
	return toks
}

func assertBlocksBitIdentical(t *testing.T, label string, a, b *Block) {
	t.Helper()
	if a.Hash() != b.Hash() {
		t.Fatalf("%s height=%d Hash diverged: ctrl=%s mut=%s", label, a.Header.Height, a.Hash().Hex(), b.Hash().Hex())
	}
	if a.Header.StateRoot != b.Header.StateRoot {
		t.Fatalf("%s height=%d StateRoot diverged: ctrl=%s mut=%s", label, a.Header.Height, a.Header.StateRoot.Hex(), b.Header.StateRoot.Hex())
	}
	if !bytes.Equal(a.Header.Encode(), b.Header.Encode()) {
		t.Fatalf("%s height=%d Header.Encode bytes diverged", label, a.Header.Height)
	}
	if len(a.Txs) != len(b.Txs) {
		t.Fatalf("%s height=%d len(Txs) diverged: %d vs %d", label, a.Header.Height, len(a.Txs), len(b.Txs))
	}
	for i := range a.Txs {
		if a.Txs[i].ID() != b.Txs[i].ID() ||
			a.Txs[i].Amount != b.Txs[i].Amount ||
			a.Txs[i].To != b.Txs[i].To ||
			!bytes.Equal(a.Txs[i].Signature, b.Txs[i].Signature) ||
			!bytes.Equal(a.Txs[i].SenderPubKey, b.Txs[i].SenderPubKey) {
			t.Fatalf("%s height=%d tx[%d] body diverged after caller mutation", label, a.Header.Height, i)
		}
		if a.Txs[i].Reveal != nil && b.Txs[i].Reveal != nil {
			if a.Txs[i].Reveal.Brain.WeightRoot() != b.Txs[i].Reveal.Brain.WeightRoot() ||
				a.Txs[i].Reveal.Brain.ArchHash() != b.Txs[i].Reveal.Brain.ArchHash() ||
				a.Txs[i].Reveal.Brain.Name != b.Txs[i].Reveal.Brain.Name ||
				a.Txs[i].Reveal.ClaimedFullLoss != b.Txs[i].Reveal.ClaimedFullLoss {
				t.Fatalf("%s height=%d tx[%d] reveal brain diverged after caller mutation", label, a.Header.Height, i)
			}
		}
	}
	if (a.ExamPayload == nil) != (b.ExamPayload == nil) {
		t.Fatalf("%s height=%d ExamPayload nil mismatch", label, a.Header.Height)
	}
	if a.ExamPayload != nil {
		if a.ExamPayload.Name != b.ExamPayload.Name ||
			a.ExamPayload.CanonicalExamRoot(a.Header.Epoch, a.Header.PrevHash) != b.ExamPayload.CanonicalExamRoot(b.Header.Epoch, b.Header.PrevHash) {
			t.Fatalf("%s height=%d ExamPayload diverged after caller mutation", label, a.Header.Height)
		}
	}
}

// TestR8_P1_7_NewChainClonesInputsOnEntry verifies Round-8 P1 #7 by behavior:
// mutating caller's genesisBalances, genesisBaseline, and bootstrapValidators
// immediately after NewChainWithCommittee leaves Block #0, Block #1, StateRoot,
// BaselineArchHash/BaselineWeightRoot, and ValidatorsHash bit-identical to an
// unmutated control chain.
func TestR8_P1_7_NewChainClonesInputsOnEntry(t *testing.T) {
	sched, pol := r8PolicyAndSchedule()
	v0 := r8Key(t, "nc-v0")
	v1 := r8Key(t, "nc-v1")
	alice := r8Key(t, "nc-alice")

	buildAndAdvance := func(mutateCaller bool) (*Chain, []*Block) {
		balances := map[ncrypto.Address]uint64{
			v0.Address:    100 * protocol.NoetsPerNOE,
			alice.Address: 500 * protocol.NoetsPerNOE,
		}
		baseBrain := testfixtures.NewGenesisUniformBrain()
		vs, err := NewValidatorSet([]Validator{
			{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: 100},
			{Address: v1.Address, PubKey: v1.PublicKeyBytes(), VotingPower: 100},
		})
		if err != nil {
			t.Fatalf("NewValidatorSet: %v", err)
		}

		ch, err := NewChainWithCommittee(sched, pol, v0, balances, baseBrain, vs)
		if err != nil {
			t.Fatalf("NewChainWithCommittee: %v", err)
		}

		if mutateCaller {
			balances[alice.Address] = 0
			balances[v1.Address] = 999 * protocol.NoetsPerNOE
			baseBrain.Name = "CORRUPTED-GENESIS-BRAIN"
			baseBrain.Program.RegisterDims[0] = 4096
			baseBrain.Weights.Tensors[0].Values[0] ^= 0x7777777
			vs.Validators[0].VotingPower = 99999
			vs.Validators[0].PubKey[0] ^= 0xFF
		}

		prop, err := ch.Validators().ProposerForRound(1, 0, ch.TipHash())
		if err != nil {
			t.Fatalf("ProposerForRound: %v", err)
		}
		propKP := v0
		if prop.Address == v1.Address {
			propKP = v1
		}
		cand1, err := ch.BuildCandidateBlockForRound(propKP, 0, 1_800_000_001)
		if err != nil {
			t.Fatalf("BuildCandidateBlockForRound: %v", err)
		}
		cv0, _ := SignCommitVote(v0, ch.GenesisHash(), cand1.Header)
		cv1, _ := SignCommitVote(v1, ch.GenesisHash(), cand1.Header)
		cand1.QC = &QuorumCertificate{
			Height:    1,
			Round:     0,
			BlockHash: cand1.Hash(),
			Votes:     []CommitVote{cv0, cv1},
		}
		if err := ch.ApplyBlock(cand1); err != nil {
			t.Fatalf("ApplyBlock(1): %v", err)
		}
		b0, _ := ch.BlockAt(0)
		b1, _ := ch.BlockAt(1)
		return ch, []*Block{b0, b1}
	}

	ctrlCh, ctrlBlks := buildAndAdvance(false)
	mutCh, mutBlks := buildAndAdvance(true)

	if ctrlCh.ComputeStateRoot() != mutCh.ComputeStateRoot() {
		t.Fatalf("StateRoot diverged after mutating NewChainWithCommittee inputs: ctrl=%s mut=%s",
			ctrlCh.ComputeStateRoot().Hex(), mutCh.ComputeStateRoot().Hex())
	}
	if ctrlCh.ActiveEpochBaseline().WeightRoot() != mutCh.ActiveEpochBaseline().WeightRoot() ||
		ctrlCh.ActiveEpochBaseline().ArchHash() != mutCh.ActiveEpochBaseline().ArchHash() {
		t.Fatalf("ActiveEpochBaseline diverged after mutating caller genesisBaseline")
	}
	for i := range ctrlBlks {
		assertBlocksBitIdentical(t, "NewChain", ctrlBlks[i], mutBlks[i])
	}
}

// TestR8_P1_7_SubmitTxAndProduceBlockExamCloneOnEntry verifies Round-8 P1 #7 by
// behavior across a full 10-block epoch + post-ratchet block: mutating caller's
// TxTransfer, TxCommit, TxReveal (including Brain weights/program/ClaimedSteps),
// and BlockExamPayload immediately after SubmitTx / ProduceBlockWithExam leaves
// every block's StateRoot, Header, Txs, ExamPayload, and ratcheted baseline
// bit-identical to an unmutated control chain.
func TestR8_P1_7_SubmitTxAndProduceBlockExamCloneOnEntry(t *testing.T) {
	sched, pol := r8PolicyAndSchedule()
	proposer := r8Key(t, "tx-proposer")
	miner := r8Key(t, "tx-miner")
	bob := r8Key(t, "tx-bob")

	var commitNonce [ncrypto.NonceSize]byte
	commitNonce[0] = 0x55

	runFullEpoch := func(mutateCaller bool) (*Chain, []*Block) {
		balances := map[ncrypto.Address]uint64{
			proposer.Address: 100 * protocol.NoetsPerNOE,
			miner.Address:    1_000 * protocol.NoetsPerNOE,
		}
		ch, err := NewChain(sched, pol, proposer, balances, testfixtures.NewGenesisUniformBrain())
		if err != nil {
			t.Fatalf("NewChain: %v", err)
		}

		// Height 1 (Commit): submit TxTransfer + TxCommit, then aggressively mutate both caller txs!
		xfer, err := NewTransferTx(miner, bob.Address, 10*protocol.NoetsPerNOE, DefaultMinMempoolFeeNoets, 0)
		if err != nil {
			t.Fatalf("NewTransferTx: %v", err)
		}
		if err := ch.SubmitTx(xfer); err != nil {
			t.Fatalf("SubmitTx(xfer): %v", err)
		}
		if mutateCaller {
			xfer.Amount = 999_999_999
			xfer.To[0] ^= 0xFF
			xfer.Signature[0] ^= 0xFF
			xfer.SenderPubKey[0] ^= 0xFF
		}

		winnerBrain := testfixtures.NewBigramBrain()
		commitHash := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
			MinerAddr:  miner.Address,
			Tier:       pol.Tier.TierID,
			Epoch:      1,
			ArchHash:   winnerBrain.ArchHash(),
			WeightRoot: winnerBrain.WeightRoot(),
			Nonce:      commitNonce,
		})
		sc, err := ncrypto.SignCommitment(miner, pol.Tier.TierID, 1, pol.MinBondNoets, commitHash)
		if err != nil {
			t.Fatalf("SignCommitment: %v", err)
		}
		commitTx, err := NewCommitTx(miner, sc, DefaultMinMempoolFeeNoets, 1)
		if err != nil {
			t.Fatalf("NewCommitTx: %v", err)
		}
		if err := ch.SubmitTx(commitTx); err != nil {
			t.Fatalf("SubmitTx(commit): %v", err)
		}
		if mutateCaller {
			commitTx.Commitment.Bond = 999_999_999
			commitTx.Commitment.Commitment[0] ^= 0xFF
			commitTx.Commitment.Signature[0] ^= 0xFF
			commitTx.Signature[0] ^= 0xFF
		}

		_, _, hExam, _, hFinal := sched.Bounds(1)
		ts := int64(1_800_000_000)
		for h := uint64(1); h <= hExam; h++ {
			ts += 2
			if _, err := ch.ProduceBlock(proposer, ts); err != nil {
				t.Fatalf("ProduceBlock(%d): %v", h, err)
			}
		}

		// Height H_exam+1: ProduceBlockWithExam, then mutate caller's examPayload!
		examPayload := &BlockExamPayload{
			Name:         "r8-p1-7-exam",
			CanaryTokens: r8CyclicTokens(64),
			FullTokens:   r8CyclicTokens(256),
		}
		ts += 2
		if _, err := ch.ProduceBlockWithExam(proposer, ts, examPayload); err != nil {
			t.Fatalf("ProduceBlockWithExam(%d): %v", hExam+1, err)
		}
		if mutateCaller {
			examPayload.Name = "CORRUPTED-EXAM"
			examPayload.CanaryTokens[0] = 3
			examPayload.FullTokens[0] = 3
		}

		// Height H_exam+2 (Reveal window): SubmitTx(revealTx), then aggressively mutate revealTx + Brain!
		refCanary := &evalvm.Exam{Name: "r8-p1-7-exam-canary", Tokens: r8CyclicTokens(64)}
		refFull := &evalvm.Exam{Name: "r8-p1-7-exam", Tokens: r8CyclicTokens(256)}
		cEval, err := evalvm.Evaluate(winnerBrain, refCanary, pol.Tier)
		if err != nil {
			t.Fatalf("eval canary: %v", err)
		}
		fEval, err := evalvm.Evaluate(winnerBrain, refFull, pol.Tier)
		if err != nil {
			t.Fatalf("eval full: %v", err)
		}
		revSub, err := protocol.SignReveal(miner, pol.Tier.TierID, 1, winnerBrain, commitNonce,
			cEval.LossInt64, fEval.LossInt64, fEval.TraceRoot, fEval.StepCheckpoints)
		if err != nil {
			t.Fatalf("SignReveal: %v", err)
		}
		revealTx, err := NewRevealTx(miner, revSub, DefaultMinMempoolFeeNoets, 2)
		if err != nil {
			t.Fatalf("NewRevealTx: %v", err)
		}
		if err := ch.SubmitTx(revealTx); err != nil {
			t.Fatalf("SubmitTx(reveal): %v", err)
		}
		if mutateCaller {
			revealTx.Reveal.Brain.Name = "CORRUPTED-REVEAL-BRAIN"
			revealTx.Reveal.Brain.Weights.Tensors[0].Values[0] ^= 0x7777777
			revealTx.Reveal.Brain.Program.RegisterDims[0] = 8192
			revealTx.Reveal.ClaimedFullLoss = -999999
			if len(revealTx.Reveal.ClaimedSteps) > 0 {
				revealTx.Reveal.ClaimedSteps[0][0] ^= 0xFF
			}
			revealTx.Signature[0] ^= 0xFF
		}

		// Advance through H_reveal, H_final (ratchet & mint), and H_final+1 (Epoch 2 Block 1).
		for h := hExam + 2; h <= hFinal+1; h++ {
			ts += 2
			if _, err := ch.ProduceBlock(proposer, ts); err != nil {
				t.Fatalf("ProduceBlock(%d): %v", h, err)
			}
		}
		if err := ch.VerifyHeaders(); err != nil {
			t.Fatalf("VerifyHeaders(mutateCaller=%v): %v", mutateCaller, err)
		}
		blks := make([]*Block, ch.BlockCount())
		for i := range blks {
			b, _ := ch.BlockAt(uint64(i))
			blks[i] = b
		}
		return ch, blks
	}

	ctrlCh, ctrlBlks := runFullEpoch(false)
	mutCh, mutBlks := runFullEpoch(true)

	if len(ctrlBlks) != len(mutBlks) {
		t.Fatalf("block count mismatch: %d vs %d", len(ctrlBlks), len(mutBlks))
	}
	if ctrlCh.ComputeStateRoot() != mutCh.ComputeStateRoot() {
		t.Fatalf("final StateRoot diverged after caller input mutations: ctrl=%s mut=%s",
			ctrlCh.ComputeStateRoot().Hex(), mutCh.ComputeStateRoot().Hex())
	}
	if ctrlCh.ActiveEpochBaseline().WeightRoot() != mutCh.ActiveEpochBaseline().WeightRoot() ||
		ctrlCh.ActiveEpochBaseline().ArchHash() != mutCh.ActiveEpochBaseline().ArchHash() {
		t.Fatalf("ratcheted baseline diverged after caller input mutations")
	}
	if ctrlCh.TotalMinted() == 0 || ctrlCh.TotalMinted() != mutCh.TotalMinted() {
		t.Fatalf("expected identical non-zero minted supply: ctrl=%d mut=%d", ctrlCh.TotalMinted(), mutCh.TotalMinted())
	}
	for i := range ctrlBlks {
		assertBlocksBitIdentical(t, "FullEpoch", ctrlBlks[i], mutBlks[i])
	}
}
