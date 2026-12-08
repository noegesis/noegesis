package protocol

import (
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

// TestZeroPremineGenesisFirstNOEMinting proves that starting from strictly
// 0 circulating NOE (zero premine, zero founder allocation), User #1 can solve
// a lightweight CPU micro-PoW anti-spam ticket, beat Genesis M0-Uniform on a
// post-cutoff exam, mint the universe's very first NOE, and automatically
// retire the bootstrap micro-PoW window for all subsequent epochs.
func TestZeroPremineGenesisFirstNOEMinting(t *testing.T) {
	policy := DefaultEdgePolicy()
	ledger := NewLedger() // Strictly ZERO premine: TotalGenesis == 0, CirculatingSupply == 0!
	if ledger.TotalGenesis != 0 || ledger.CirculatingSupply() != 0 {
		t.Fatalf("expected strict 0 premine genesis ledger")
	}

	user1 := testKey(t, 0x01)
	user2 := testKey(t, 0x02)

	eng1, err := NewEpochEngine(1, policy, ledger, makeTestBaseline(4))
	if err != nil {
		t.Fatal(err)
	}

	brain1 := makeTestGoodBrain()
	nonce1 := ncrypto.DomainHash("genesis-nonce", []byte("user1"))
	cHash1 := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  user1.Address,
		Tier:       policy.Tier.TierID,
		Epoch:      1,
		ArchHash:   brain1.ArchHash(),
		WeightRoot: brain1.WeightRoot(),
		Nonce:      nonce1,
	})
	// Bond == 0 because NOE does not exist yet in the universe!
	sc1, err := ncrypto.SignCommitment(user1, policy.Tier.TierID, 1, 0, cHash1)
	if err != nil {
		t.Fatal(err)
	}

	// Forged ticket without PoW must be rejected
	badTicket := GenesisTicket{MinerAddr: user1.Address, Epoch: 1, Tier: policy.Tier.TierID, CommitHash: cHash1, PowNonce: 0}
	if err := eng1.SubmitBootstrapCommitment(sc1, badTicket, 24); !errors.Is(err, ErrInvalidGenesisTicket) {
		t.Fatalf("expected ErrInvalidGenesisTicket for insufficient PoW, got %v", err)
	}

	// Honest User #1 solves lightweight 12-bit CPU micro-PoW anti-spam ticket
	const diffBits uint8 = 12
	ticket1 := MineGenesisTicket(user1.Address, 1, policy.Tier.TierID, cHash1, diffBits)
	if err := eng1.SubmitBootstrapCommitment(sc1, ticket1, diffBits); err != nil {
		t.Fatalf("SubmitBootstrapCommitment failed: %v", err)
	}

	canary := &evalvm.Exam{Name: "genesis-canary", Tokens: []uint32{0, 1, 2, 3}}
	full := &evalvm.Exam{Name: "genesis-full", Tokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3}}
	if err := eng1.FinalizeFutureReality(ncrypto.DomainHash("genesis-bh", []byte("ep1")), canary, full); err != nil {
		t.Fatal(err)
	}

	cRes, _ := evalvm.Evaluate(brain1, canary, policy.Tier)
	fRes, _ := evalvm.Evaluate(brain1, full, policy.Tier)
	rev1, _ := SignReveal(user1, policy.Tier.TierID, 1, brain1, nonce1, cRes.LossInt64, fRes.LossInt64, fRes.TraceRoot, fRes.StepCheckpoints)
	if err := eng1.SubmitReveal(rev1); err != nil {
		t.Fatal(err)
	}
	if err := eng1.RunCanaryScreening(); err != nil {
		t.Fatal(err)
	}
	if err := eng1.RunDeterministicRanking(); err != nil {
		t.Fatal(err)
	}
	sum1, err := eng1.FinalizeRatchetAndMint()
	if err != nil {
		t.Fatal(err)
	}
	if !sum1.Breakthrough || !sum1.Ratcheted || sum1.MintedNoets == 0 {
		t.Fatalf("expected User #1 to mint first NOE, got %+v", sum1)
	}
	if ledger.TotalGenesis != 0 || ledger.Balances[user1.Address] != sum1.MintedNoets {
		t.Fatalf("unexpected genesis supply state: totalGenesis=%d user1Bal=%d minted=%d",
			ledger.TotalGenesis, ledger.Balances[user1.Address], sum1.MintedNoets)
	}
	if err := ledger.CheckConservation(); err != nil {
		t.Fatal(err)
	}

	// Epoch 2: now that circulating supply >= 1,000 NOE, bootstrap micro-PoW MUST be permanently retired!
	eng2, err := NewEpochEngine(2, policy, ledger, eng1.Baseline)
	if err != nil {
		t.Fatal(err)
	}
	cHash2 := ncrypto.DomainHash("ep2-c", []byte("u2"))
	sc2, _ := ncrypto.SignCommitment(user2, policy.Tier.TierID, 2, 0, cHash2)
	ticket2 := MineGenesisTicket(user2.Address, 2, policy.Tier.TierID, cHash2, diffBits)
	if err := eng2.SubmitBootstrapCommitment(sc2, ticket2, diffBits); !errors.Is(err, ErrBootstrapClosed) {
		t.Fatalf("expected ErrBootstrapClosed in Epoch 2 after first NOE minted, got %v", err)
	}

	t.Logf("ZERO-PREMINE GENESIS VERIFIED: TotalGenesis=0 -> User #1 minted first %.2f NOE via %d-bit micro-PoW ticket (PowNonce=%d), bootstrap window permanently retired!",
		float64(sum1.MintedNoets)/float64(NoetsPerNOE), diffBits, ticket1.PowNonce)
}
