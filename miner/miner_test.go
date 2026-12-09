package miner

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/protocol"
)

func TestBrainCodecRoundTripPreservesBitExactEval(t *testing.T) {
	corpus := []byte("Noegesis: A Peer-to-Peer Perpetually Evolving Superintelligence. Compression is intelligence!\n" +
		"func Evaluate(brain *Brain, exam *Exam) (*EvalResult, error) { return nil, nil }\n")
	cfg := DefaultRecurrentConfig()
	cfg.StateDim = 8
	cfg.Epochs = 1
	brain := TrainByteRecurrentResidual("codec-roundtrip-v1", corpus, cfg)

	raw, err := EncodeBrain(brain)
	if err != nil {
		t.Fatalf("EncodeBrain: %v", err)
	}
	decoded, err := DecodeBrain(raw)
	if err != nil {
		t.Fatalf("DecodeBrain: %v", err)
	}

	if brain.Name != decoded.Name {
		t.Fatalf("name mismatch: %q != %q", brain.Name, decoded.Name)
	}
	if brain.ArchHash() != decoded.ArchHash() {
		t.Fatalf("ArchHash mismatch after codec roundtrip")
	}
	if brain.WeightRoot() != decoded.WeightRoot() {
		t.Fatalf("WeightRoot mismatch after codec roundtrip")
	}

	exam, err := ExamFromBytes("codec-exam", corpus)
	if err != nil {
		t.Fatal(err)
	}
	r1, err := evalvm.Evaluate(brain, exam, evalvm.TierDesktop())
	if err != nil {
		t.Fatal(err)
	}
	r2, err := evalvm.Evaluate(decoded, exam, evalvm.TierDesktop())
	if err != nil {
		t.Fatal(err)
	}
	if r1.LossInt64 != r2.LossInt64 || r1.TraceRoot != r2.TraceRoot {
		t.Fatalf("eval mismatch after codec roundtrip: (%d,%s) != (%d,%s)",
			r1.LossInt64, r1.TraceRoot.Short(), r2.LossInt64, r2.TraceRoot.Short())
	}

	// File save/load check
	tmpPath := filepath.Join(t.TempDir(), "brain.noe")
	if err := SaveBrain(tmpPath, brain); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadBrain(tmpPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.ArchHash() != brain.ArchHash() || loaded.WeightRoot() != brain.WeightRoot() {
		t.Fatalf("SaveBrain/LoadBrain hash mismatch")
	}

	// Legacy v1 .noe binary MUST be rejected explicitly with migration guidance (no silent fallback)
	legacyV1 := append([]byte("NOEBRAIN"), 0, 0, 0, 1, 0, 0, 0, 1, 'x')
	if _, err := DecodeBrain(legacyV1); err == nil || !errors.Is(err, ErrBadBrainBin) {
		t.Fatalf("expected ErrBadBrainBin for legacy v1 .noe, got %v", err)
	} else if !strings.Contains(err.Error(), "v0 .noe 需要用 noegesis-import 重新编译") {
		t.Fatalf("expected explicit recompile message for legacy v1 .noe, got %q", err.Error())
	}
}

func TestPostCutoffExamDependsOnFutureBlockHash(t *testing.T) {
	corpus := make([]byte, 4096)
	for i := range corpus {
		corpus[i] = byte((i*31 + 7) & 0xFF)
	}
	h1 := ncrypto.DomainHash("bh", []byte("block-100"))
	h2 := ncrypto.DomainHash("bh", []byte("block-101"))

	c1, f1, err := BuildPostCutoffExam("ep1", h1, corpus, 128, 1024)
	if err != nil {
		t.Fatal(err)
	}
	c1b, f1b, err := BuildPostCutoffExam("ep1", h1, corpus, 128, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if c1.Hash() != c1b.Hash() || f1.Hash() != f1b.Hash() {
		t.Fatalf("BuildPostCutoffExam not deterministic for same blockhash")
	}

	_, f2, err := BuildPostCutoffExam("ep1", h2, corpus, 128, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if f1.Hash() == f2.Hash() {
		t.Fatalf("different future blockhashes should produce distinct post-cutoff exam slices")
	}
}

// TestRealCorpusThreeEpochEvolution trains three progressively richer off-chain
// architectures (Unigram -> Bigram -> Recurrent Residual) on real WHITEPAPER.md
// bytes and evaluates them strictly on unseen held-out SPEC-001 bytes inside the
// full ML-DSA-65 + SPEC-001 seven-stage EpochEngine.
func TestRealCorpusThreeEpochEvolution(t *testing.T) {
	trainData, err := LoadFilesBytes([]string{"../WHITEPAPER.md"})
	if err != nil {
		t.Fatalf("load train corpus: %v", err)
	}
	evalCorpus, err := LoadFilesBytes([]string{"../spec/SPEC-001-DETERMINISTIC-VM.md"})
	if err != nil {
		t.Fatalf("load held-out eval corpus: %v", err)
	}

	policy := protocol.NichePolicy{
		Tier:                      evalvm.TierDesktop(),
		WeightBps:                 3_500, // 35% Desktop niche share
		AlphaDenom:                protocol.DefaultAlphaDenom,
		RMinQ16:                   protocol.RMinQ16,
		RUnitQ16:                  protocol.RUnitQ16,
		SignificanceBatchBytes:    64,
		SignificanceMinBatches:    8,
		SignificanceZ:             protocol.SignificanceZ,
		CanarySpamMarginMicroNats: 100_000,
		MinBondNoets:              protocol.BondFloorNoets,
		ChallengeBondNoets:        50 * protocol.NoetsPerNOE,
		NonRevealPenaltyBps:       5_000,
	}

	ledger := protocol.NewLedger()
	seed := ncrypto.DomainHash("miner-test-seed", []byte("real-corpus-miner"))
	minerKP, err := ncrypto.KeyPairFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	ledger.CreditGenesis(minerKP.Address, 1_000*protocol.NoetsPerNOE)

	// Train three generations strictly on trainData (WHITEPAPER.md), NEVER touching evalCorpus!
	m1 := TrainByteUnigram("ByteM1-Unigram", trainData, 0.5)
	m2 := TrainByteBigram("ByteM2-Bigram", trainData, 1.5)
	cfg := DefaultRecurrentConfig()
	m3 := TrainByteRecurrentResidual("ByteM3-RecurrentResidual", trainData, cfg)

	generations := []*evalvm.Brain{m1, m2, m3}
	baseline := NewByteUniformBrain()

	for i, candidate := range generations {
		epochNum := uint64(i + 1)
		eng, err := protocol.NewEpochEngine(epochNum, policy, ledger, baseline)
		if err != nil {
			t.Fatalf("epoch %d NewEpochEngine: %v", epochNum, err)
		}

		// Stage 1: Pre-cutoff blind ML-DSA-65 commitment
		nonce := ncrypto.DomainHash("real-nonce", []byte(candidate.Name))
		commit := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
			MinerAddr:  minerKP.Address,
			Tier:       policy.Tier.TierID,
			Epoch:      epochNum,
			ArchHash:   candidate.ArchHash(),
			WeightRoot: candidate.WeightRoot(),
			Nonce:      nonce,
		})
		sc, err := ncrypto.SignCommitment(minerKP, policy.Tier.TierID, epochNum, policy.MinBondNoets, commit)
		if err != nil {
			t.Fatal(err)
		}
		if err := eng.SubmitCommitment(sc); err != nil {
			t.Fatalf("epoch %d SubmitCommitment: %v", epochNum, err)
		}

		// Stage 2: Post-cutoff unseen held-out SPEC-001 slice seeded by future blockhash
		futureHash := ncrypto.DomainHash("real-future-blockhash", []byte{byte(epochNum)})
		canary, full, err := BuildPostCutoffExam("spec001-unseen", futureHash, evalCorpus, 256, 2048)
		if err != nil {
			t.Fatal(err)
		}
		if err := eng.FinalizeFutureReality(futureHash, canary, full); err != nil {
			t.Fatal(err)
		}

		// Stage 3: Reveal & deterministic self-eval claims
		cRes, err := evalvm.Evaluate(candidate, canary, policy.Tier)
		if err != nil {
			t.Fatalf("epoch %d canary eval: %v", epochNum, err)
		}
		fRes, err := evalvm.Evaluate(candidate, full, policy.Tier)
		if err != nil {
			t.Fatalf("epoch %d full eval: %v", epochNum, err)
		}
		rev, err := protocol.SignReveal(minerKP, policy.Tier.TierID, epochNum, candidate, nonce, cRes.LossInt64, fRes.LossInt64, fRes.TraceRoot, fRes.StepCheckpoints)
		if err != nil {
			t.Fatal(err)
		}
		if err := eng.SubmitReveal(rev); err != nil {
			t.Fatalf("epoch %d SubmitReveal: %v", epochNum, err)
		}

		// Stages 4..7
		if err := eng.RunCanaryScreening(); err != nil {
			t.Fatalf("epoch %d canary: %v", epochNum, err)
		}
		if err := eng.RunDeterministicRanking(); err != nil {
			t.Fatalf("epoch %d rank: %v", epochNum, err)
		}
		sum, err := eng.FinalizeRatchetAndMint()
		if err != nil {
			t.Fatalf("epoch %d finalize: %v", epochNum, err)
		}

		t.Logf("[Epoch %d] %s (%.3f bpb) -> %s (%.3f bpb) | DeltaL=%d micro-nats | Gas/tok=%d | Mem=%.1f KiB | Minted=%.2f NOE",
			epochNum,
			sum.BaselineBeforeName, MicroNatsToBitsPerByte(sum.BaselineFullLoss),
			candidate.Name, MicroNatsToBitsPerByte(fRes.LossInt64),
			sum.DeltaLMicroNats,
			fRes.GasPerToken,
			float64(candidate.Program.RegisterBytes()+candidate.Weights.TotalBytes())/1024.0,
			float64(sum.MintedNoets)/float64(protocol.NoetsPerNOE),
		)

		if !sum.Breakthrough || !sum.Ratcheted {
			t.Fatalf("epoch %d expected genuine real-corpus breakthrough & ratchet for %s (baseline=%d, candidate=%d, deltaL=%d)",
				epochNum, candidate.Name, sum.BaselineFullLoss, fRes.LossInt64, sum.DeltaLMicroNats)
		}
		if err := ledger.CheckConservation(); err != nil {
			t.Fatal(err)
		}
		baseline = eng.Baseline()
	}
}
