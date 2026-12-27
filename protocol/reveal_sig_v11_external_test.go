// Use the external test package to exercise ledger verification without a
// production dependency from protocol to ledger.
package protocol_test

import (
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

type revealFixture02b struct {
	eng               *protocol.EpochEngine
	balances          *protocol.Ledger
	miner, challenger *ncrypto.KeyPair
	reveal            *protocol.RevealSubmission
}

func newRevealFixture02b(t *testing.T, fullTokens []uint32) revealFixture02b {
	t.Helper()
	policy := protocol.DefaultEdgePolicy()
	policy.SignificanceBatchBytes = 4
	policy.SignificanceMinBatches = 2
	balances := protocol.NewLedger()
	newAccount := func(tag byte) *ncrypto.KeyPair {
		kp, err := ncrypto.KeyPairFromSeed([ncrypto.SeedSize]byte{tag})
		if err != nil {
			t.Fatal(err)
		}
		balances.CreditGenesis(kp.Address, 1000*protocol.NoetsPerNOE)
		return kp
	}
	miner, challenger := newAccount(1), newAccount(2)
	eng, err := protocol.NewEpochEngine(1, policy, balances, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	brain := testfixtures.NewBigramBrain()
	nonce := [ncrypto.NonceSize]byte{7}
	tier := policy.Tier.TierID
	commit := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr: miner.Address, Tier: tier, Epoch: 1, Nonce: nonce,
		ArchHash: brain.ArchHash(), WeightRoot: brain.WeightRoot(),
	})
	signed, err := ncrypto.SignCommitment(miner, tier, 1, policy.MinBondNoets, commit)
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.SubmitCommitment(signed); err != nil {
		t.Fatal(err)
	}
	canary := &evalvm.Exam{Name: "canary", Tokens: []uint32{0, 1, 2, 3, 0}}
	full := &evalvm.Exam{Name: "full", Tokens: fullTokens}
	if err := eng.FinalizeFutureReality(ncrypto.Hash{1}, canary, full); err != nil {
		t.Fatal(err)
	}
	c, err := evalvm.Evaluate(brain, canary, policy.Tier)
	if err != nil {
		t.Fatal(err)
	}
	f, err := evalvm.Evaluate(brain, full, policy.Tier)
	if err != nil {
		t.Fatal(err)
	}
	rev, err := protocol.SignRevealV11(miner, tier, 1, brain, nonce, c.LossInt64, f.LossInt64, f.TraceRoot, f.StepCheckpoints)
	if err != nil {
		t.Fatal(err)
	}
	return revealFixture02b{eng, balances, miner, challenger, rev}
}

func TestV11_02b_ClaimedStepsAtAllThreeEntrypoints(t *testing.T) {
	f := newRevealFixture02b(t, []uint32{0, 1, 2, 3})
	r := f.reveal
	if len(r.ClaimedSteps) != 3 || r.ClaimedSteps[0] == r.ClaimedSteps[1] {
		t.Fatal("need three checkpoints with distinct first two entries")
	}
	v10, err := protocol.SignRevealV10(f.miner, r.Tier, r.Epoch, r.Brain, r.Nonce, r.ClaimedCanaryLoss, r.ClaimedFullLoss, r.ClaimedTraceRoot, r.ClaimedSteps)
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []struct {
		name       string
		reveal     *protocol.RevealSubmission
		verify     func(*protocol.RevealSubmission) error
		submit     func(*protocol.EpochEngine, *protocol.RevealSubmission) error
		verifyTx   func(*ledger.Tx) error
		wantOnEdit error
	}{
		{"v11", r, protocol.VerifyRevealSignatureV11, (*protocol.EpochEngine).SubmitRevealV11, ledger.VerifyTxV11, ncrypto.ErrInvalidSignature},
		{"default", r, protocol.VerifyRevealSignature, (*protocol.EpochEngine).SubmitReveal, ledger.VerifyTx, ncrypto.ErrInvalidSignature},
		{"v10", v10, protocol.VerifyRevealSignatureV10, (*protocol.EpochEngine).SubmitRevealV10, ledger.VerifyTxV10, nil},
	} {
		base, err := ledger.NewRevealTx(f.miner, version.reveal, 1, 1)
		if err != nil {
			t.Fatal(err)
		}
		id := base.ID()
		for _, tc := range []struct {
			name string
			edit func([]ncrypto.Hash) []ncrypto.Hash
		}{
			{"control", nil},
			{"stripped", func([]ncrypto.Hash) []ncrypto.Hash { return nil }},
			{"flipped", func(s []ncrypto.Hash) []ncrypto.Hash { s[1][0] ^= 1; return s }},
			{"appended", func(s []ncrypto.Hash) []ncrypto.Hash { return append(s, ncrypto.Hash{4}) }},
			{"reordered", func(s []ncrypto.Hash) []ncrypto.Hash { s[0], s[1] = s[1], s[0]; return s }},
		} {
			t.Run(version.name+"/"+tc.name, func(t *testing.T) {
				tx := base.Clone()
				var want error
				if tc.edit != nil {
					tx.Reveal.ClaimedSteps = tc.edit(tx.Reveal.ClaimedSteps)
					want = version.wantOnEdit
				}
				if tx.ID() != id {
					t.Fatal("editing steps changed Tx.ID()")
				}
				if err := version.verify(tx.Reveal); !errors.Is(err, want) {
					t.Errorf("signature: got %v, want %v", err, want)
				}
				eng := f.eng.CloneForDryRun(f.balances.Clone())
				if err := version.submit(eng, tx.Reveal); !errors.Is(err, want) {
					t.Errorf("epoch: got %v, want %v", err, want)
				}
				if err := version.verifyTx(tx); !errors.Is(err, want) {
					t.Errorf("transaction: got %v, want %v", err, want)
				}
			})
		}
	}
}

func TestV11_02b_UnusedFieldPrecedesSignatures(t *testing.T) {
	f := newRevealFixture02b(t, []uint32{0, 1, 2, 3})
	tx, err := ledger.NewRevealTx(f.miner, f.reveal, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	tx.Reveal.ClaimedSteps = nil
	tx.Signature[0] ^= 1
	if err := ledger.VerifyTxV11(tx); !errors.Is(err, ncrypto.ErrInvalidSignature) {
		t.Fatalf("invalid signature control: %v", err)
	}
	tx.ChallengeEpoch = 1
	if err := ledger.VerifyTxV11(tx); !errors.Is(err, ledger.ErrInvalidTxPayload) {
		t.Fatalf("unused field must fail before signatures: %v", err)
	}
}

func TestV11_02b_HonestRevealChallengeAndBond(t *testing.T) {
	f := newRevealFixture02b(t, []uint32{0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0})
	eng, r := f.eng, f.reveal
	policy := eng.Policy()
	miner, challenger := f.miner.Address, f.challenger.Address
	bond := f.balances.LockedBondOf(miner)
	if bond != policy.MinBondNoets {
		t.Fatalf("miner bond = %d, want %d", bond, policy.MinBondNoets)
	}

	// A valid signature alone cannot replace the matching blind commitment.
	otherNonce := r.Nonce
	otherNonce[0] ^= 1
	wrong, err := protocol.SignRevealV11(f.miner, r.Tier, r.Epoch, r.Brain, otherNonce, r.ClaimedCanaryLoss, r.ClaimedFullLoss, r.ClaimedTraceRoot, r.ClaimedSteps)
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.SubmitRevealV11(wrong); !errors.Is(err, protocol.ErrPlagiarismDetected) {
		t.Fatalf("signed reveal for a different commitment: %v", err)
	}
	stripped := r.Clone()
	stripped.ClaimedSteps = nil
	if err := eng.SubmitRevealV11(stripped); !errors.Is(err, ncrypto.ErrInvalidSignature) {
		t.Fatalf("stripped checkpoints: %v", err)
	}
	if status, ok := eng.CandidateStatus(miner); !ok || status != protocol.StatusCommitted {
		t.Fatalf("rejected reveal changed candidate status: %s", status)
	}
	if err := eng.SubmitRevealV11(r); err != nil {
		t.Fatal(err)
	}
	if err := eng.RunCanaryScreening(); err != nil {
		t.Fatal(err)
	}
	if err := eng.RunDeterministicRanking(); err != nil {
		t.Fatal(err)
	}
	if winner := eng.ProvisionalWinner(); winner == nil || winner.Commitment.MinerAddr != miner {
		t.Fatal("honest reveal was not selected")
	}
	before := f.balances.BalanceOf(challenger)
	res, err := eng.ChallengeProvisionalWinner(f.challenger)
	if err != nil {
		t.Fatal(err)
	}
	if res.ClaimantDishonest || res.SlashedAmount != policy.ChallengeBondNoets {
		t.Fatalf("unexpected challenge result: %+v", res)
	}
	if got := f.balances.LockedBondOf(miner); got != bond {
		t.Fatalf("honest miner bond changed from %d to %d", bond, got)
	}
	if f.balances.BalanceOf(challenger) != before-policy.ChallengeBondNoets || f.balances.LockedBondOf(challenger) != 0 {
		t.Fatal("false challenger did not forfeit the challenge bond")
	}
	summary, err := eng.FinalizeRatchetAndMint()
	if err != nil {
		t.Fatal(err)
	}
	if !summary.Ratcheted || summary.WinnerAddr == nil || *summary.WinnerAddr != miner {
		t.Fatalf("unexpected final winner: %+v", summary)
	}
	if err := f.balances.CheckConservation(); err != nil {
		t.Fatal(err)
	}
}
