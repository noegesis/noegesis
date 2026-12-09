package protocol

import (
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

func TestLayer3BountyExactMatchAndCommitReveal(t *testing.T) {
	ledger := NewLedger()
	sponsor := testKey(t, 0xD1)
	alice := testKey(t, 0xD2)
	bob := testKey(t, 0xD3)

	ledger.CreditGenesis(sponsor.Address, 1_000*NoetsPerNOE)
	ledger.CreditGenesis(alice.Address, 100*NoetsPerNOE)
	ledger.CreditGenesis(bob.Address, 100*NoetsPerNOE)

	market := NewBountyMarket(ledger)

	// Hidden Layer 3 functional exact-match suite (pure-integer algorithmic verification, NOT generic cross-entropy)
	suite := &BountySuite{
		ExactMatchCases: []ExactMatchCase{
			{Prompt: []uint32{0, 1}, Expected: []uint32{2, 3, 0}},
			{Prompt: []uint32{2, 3}, Expected: []uint32{0, 1, 2}},
		},
	}
	nonce := ncrypto.DomainHash("bounty-nonce", []byte("secret-suite-1"))
	suiteCommit := ComputeBountySuiteCommitment(sponsor.Address, 1, suite.Hash(), nonce)

	reward := 250 * NoetsPerNOE
	bounty, err := SignMarketBounty(
		sponsor, 1, "Exact Cyclic Automaton Synthesis",
		evalvm.TierEdge(), BountyModeExactMatch, reward, 0, 5, suiteCommit,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := market.PostBounty(bounty); err != nil {
		t.Fatal(err)
	}
	if ledger.BalanceOf(sponsor.Address) != 750*NoetsPerNOE || ledger.LockedBondOf(sponsor.Address) != reward {
		t.Fatalf("unexpected sponsor escrow state: balance=%d locked=%d", ledger.BalanceOf(sponsor.Address), ledger.LockedBondOf(sponsor.Address))
	}

	// Tampered suite reveal MUST be rejected cryptographically!
	tampered := &BountySuite{
		ExactMatchCases: []ExactMatchCase{
			{Prompt: []uint32{0, 1}, Expected: []uint32{2, 3, 1}}, // altered last token
		},
	}
	if err := market.RevealBountySuite(1, tampered, nonce); !errors.Is(err, ErrBountySuiteMismatch) {
		t.Fatalf("expected ErrBountySuiteMismatch on altered hidden suite, got %v", err)
	}

	// Honest post-cutoff reveal succeeds
	if err := market.RevealBountySuite(1, suite, nonce); err != nil {
		t.Fatal(err)
	}

	// Bob submits a naive uniform baseline (fails functional exact match); Alice submits an exact solver!
	settled, err := market.SettleBounty(1, []BountyCandidate{
		{Miner: bob.Address, Brain: makeTestBaseline(4)},
		{Miner: alice.Address, Brain: makeTestGoodBrain()},
	})
	if err != nil {
		t.Fatalf("expected Alice's brain to win exact-match bounty: %v", err)
	}
	if settled.Status != BountyPaid || settled.Winner == nil || *settled.Winner != alice.Address {
		t.Fatalf("unexpected settled bounty: %+v", settled)
	}
	if ledger.BalanceOf(alice.Address) != 350*NoetsPerNOE || ledger.LockedBondOf(sponsor.Address) != 0 {
		t.Fatalf("unexpected post-payout balances: alice=%d sponsorLocked=%d", ledger.BalanceOf(alice.Address), ledger.LockedBondOf(sponsor.Address))
	}
	if err := ledger.CheckConservation(); err != nil {
		t.Fatal(err)
	}
}

func TestLayer3BountyCompressionAndExpiryRefund(t *testing.T) {
	ledger := NewLedger()
	sponsor := testKey(t, 0xE1)
	alice := testKey(t, 0xE2)
	ledger.CreditGenesis(sponsor.Address, 600*NoetsPerNOE)

	market := NewBountyMarket(ledger)

	// Bounty #2: Impossible compression target (< 1000 micro-nats) -> expires and refunds 100% to sponsor
	exam := &evalvm.Exam{Name: "bounty-exam", Tokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3}}
	suite := &BountySuite{Exam: exam}
	nonce := ncrypto.DomainHash("bounty-nonce", []byte("secret-suite-2"))
	commit := ComputeBountySuiteCommitment(sponsor.Address, 2, suite.Hash(), nonce)

	b2, err := SignMarketBounty(
		sponsor, 2, "Ultra-Tight Compression Target",
		evalvm.TierEdge(), BountyModeCompression, 200*NoetsPerNOE, 1_000, 3, commit,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := market.PostBounty(b2); err != nil {
		t.Fatal(err)
	}
	if err := market.RevealBountySuite(2, suite, nonce); err != nil {
		t.Fatal(err)
	}
	if _, err := market.SettleBounty(2, []BountyCandidate{{Miner: alice.Address, Brain: makeTestGoodBrain()}}); !errors.Is(err, ErrBountyNotQualified) {
		t.Fatalf("expected ErrBountyNotQualified for ultra-tight target, got %v", err)
	}

	// Early refund before expiry epoch must fail
	if err := market.RefundExpiredBounty(2, 2); !errors.Is(err, ErrBountyNotExpired) {
		t.Fatalf("expected ErrBountyNotExpired at epoch 2, got %v", err)
	}
	// Refund at expiry epoch 3 returns full 200 NOE escrow
	if err := market.RefundExpiredBounty(2, 3); err != nil {
		t.Fatal(err)
	}
	if ledger.BalanceOf(sponsor.Address) != 600*NoetsPerNOE || ledger.LockedBondOf(sponsor.Address) != 0 {
		t.Fatalf("expected full 600 NOE restored to sponsor, got bal=%d locked=%d", ledger.BalanceOf(sponsor.Address), ledger.LockedBondOf(sponsor.Address))
	}
	if err := ledger.CheckConservation(); err != nil {
		t.Fatal(err)
	}
}
