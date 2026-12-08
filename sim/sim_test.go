package sim

import (
	"testing"

	"github.com/noegesis/noegesis/protocol"
)

func TestFullClosedLoopSimulation(t *testing.T) {
	report, err := RunFullScenario()
	if err != nil {
		t.Fatalf("RunFullScenario failed: %v", err)
	}
	t.Log("\n" + report.FormatSummary())

	if len(report.Epochs) != 3 {
		t.Fatalf("expected 3 epochs, got %d", len(report.Epochs))
	}

	ep1, ep2, ep3 := report.Epochs[0], report.Epochs[1], report.Epochs[2]

	// 1. Epoch 1: Breakthrough & Mint -> Baseline Ratchet (M0 -> M1)
	if !ep1.Breakthrough || !ep1.Ratcheted {
		t.Fatalf("Epoch 1 must achieve breakthrough and ratchet baseline")
	}
	if ep1.WinnerAddr == nil || *ep1.WinnerAddr != report.Miners["Alice"].Address {
		t.Fatalf("Epoch 1 winner must be honest innovator Alice")
	}
	if ep1.MintedNoets == 0 {
		t.Fatalf("Epoch 1 must mint positive NOE for breakthrough")
	}
	if ep1.BaselineBeforeName != "M0-Genesis-Uniform" || ep1.BaselineAfterName != "M1-Bigram-Linear" {
		t.Fatalf("Epoch 1 ratchet mismatch: %s -> %s", ep1.BaselineBeforeName, ep1.BaselineAfterName)
	}

	// 2. Plagiarism zero reward + Spam Canary slash + Fraud Bisection slash
	if len(report.PlagiarismErrors) == 0 {
		t.Fatalf("expected plagiarism attempt to be cryptographically rejected")
	}
	if !report.SpamSlashed {
		t.Fatalf("expected Spammer garbage model to be slashed at Canary Screening")
	}
	if !report.FraudSlashed {
		t.Fatalf("expected Mallory forged claim to be slashed via O(log T) bisection challenge")
	}
	// Eve started with 1000 NOE; her non-reveal in Epoch 1 lost 50 NOE and her copy of M1 in Epoch 2 earned 0 NOE
	eveBal := report.Ledger.BalanceOf(report.Miners["Eve"].Address)
	if eveBal >= 1_000*protocol.NoetsPerNOE {
		t.Fatalf("plagiarist Eve must earn zero and lose non-reveal griefing penalty, got bal=%d", eveBal)
	}
	// Spammer lost 100 NOE in Epoch 1 and 100 NOE in Epoch 3
	spamBal := report.Ledger.BalanceOf(report.Miners["Spammer"].Address)
	if spamBal != 800*protocol.NoetsPerNOE {
		t.Fatalf("expected Spammer balance 800 NOE after 2 Canary slashes, got %d noets", spamBal)
	}
	// VerifierBob earned 50% of Mallory's slashed 100 NOE bond = +50 NOE
	bobBal := report.Ledger.BalanceOf(report.Miners["VerifierBob"].Address)
	if bobBal != 1_050*protocol.NoetsPerNOE {
		t.Fatalf("expected VerifierBob balance 1050 NOE (+50 NOE fraud bounty), got %d noets", bobBal)
	}

	// 3. Epoch 2: Architectural Evolution (Stateless M1 -> Recurrent Gated M2 without hard fork)
	if !ep2.Breakthrough || !ep2.Ratcheted {
		t.Fatalf("Epoch 2 must achieve architectural breakthrough and ratchet baseline")
	}
	if ep2.WinnerAddr == nil || *ep2.WinnerAddr != report.Miners["Carol"].Address {
		t.Fatalf("Epoch 2 winner must be architecture pioneer Carol")
	}
	if ep2.BaselineBeforeName != "M1-Bigram-Linear" || ep2.BaselineAfterName != "M2-Recurrent-Gated-StateSpace" {
		t.Fatalf("Epoch 2 ratchet mismatch: %s -> %s", ep2.BaselineBeforeName, ep2.BaselineAfterName)
	}
	if ep2.MintedNoets == 0 {
		t.Fatalf("Epoch 2 must mint positive NOE")
	}

	// 4. Epoch 3: Stagnation => STRICTLY ZERO ISSUANCE + Net Deflation from spam slash
	if ep3.Breakthrough || ep3.Ratcheted {
		t.Fatalf("Epoch 3 must NOT falsely declare breakthrough or ratchet")
	}
	if ep3.MintedNoets != 0 {
		t.Fatalf("Epoch 3 stagnation must mint STRICTLY 0 NOE, got %d", ep3.MintedNoets)
	}
	if ep3.TotalBurnedInEpoch == 0 {
		t.Fatalf("Epoch 3 spam slash must burn NOE (deflation)")
	}
	if ep3.BaselineBeforeName != ep3.BaselineAfterName {
		t.Fatalf("Epoch 3 baseline must stay unchanged")
	}

	// 5. Strict accounting conservation invariant
	if err := report.Ledger.CheckConservation(); err != nil {
		t.Fatalf("ledger conservation failed: %v", err)
	}
}
