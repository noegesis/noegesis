package ledger

import (
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/protocol"
)

func mustProposerForRound(t *testing.T, vs *ValidatorSet, h uint64, r uint32, prev ncrypto.Hash) Validator {
	t.Helper()
	v, err := vs.ProposerForRound(h, r, prev)
	if err != nil {
		t.Fatalf("ProposerForRound(h=%d, r=%d): %v", h, r, err)
	}
	return v
}

func mustProposerForHeight(t *testing.T, vs *ValidatorSet, h uint64, prev ncrypto.Hash) Validator {
	t.Helper()
	v, err := vs.ProposerForHeight(h, prev)
	if err != nil {
		t.Fatalf("ProposerForHeight(h=%d): %v", h, err)
	}
	return v
}

// TestP1_5_BFTModeRequiresNonEmptyGenesisCommittee verifies Round-7 Architect P1 #5:
// BFT mode (static or dynamic) MUST start with a non-empty genesis committee at
// height 0; empty committees or nil sets are unconditionally rejected.
func TestP1_5_BFTModeRequiresNonEmptyGenesisCommittee(t *testing.T) {
	v0 := chainKey(t, "p1-5-gen-v0")
	c, err := NewChain(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), v0, nil, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	if err := c.EnableBFT(nil); !errors.Is(err, ErrEmptyValidatorSet) {
		t.Fatalf("EnableBFT(nil): expected ErrEmptyValidatorSet, got %v", err)
	}
	if err := c.EnableBFT(&ValidatorSet{}); !errors.Is(err, ErrEmptyValidatorSet) {
		t.Fatalf("EnableBFT(empty): expected ErrEmptyValidatorSet, got %v", err)
	}
	if err := c.EnableDynamicStakedBFT(); !errors.Is(err, ErrEmptyValidatorSet) {
		t.Fatalf("EnableDynamicStakedBFT without genesis committee: expected ErrEmptyValidatorSet, got %v", err)
	}

	// With a non-empty genesis committee, EnableDynamicStakedBFT succeeds at height 0
	// and is rejected once height > 0.
	bootVS, err := NewValidatorSet([]Validator{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
	})
	if err != nil {
		t.Fatal(err)
	}
	c2, err := NewChainWithCommittee(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), v0, nil, testfixtures.NewGenesisUniformBrain(), bootVS)
	if err != nil {
		t.Fatal(err)
	}
	if err := c2.EnableDynamicStakedBFT(); err != nil {
		t.Fatalf("EnableDynamicStakedBFT with genesis committee failed: %v", err)
	}
	if c2.Validators() == nil || c2.NextValidators() == nil {
		t.Fatalf("expected non-nil Validators and NextValidators after EnableDynamicStakedBFT")
	}
	if _, err := c2.ProduceBFTBlock(v0, []*ncrypto.KeyPair{v0}, 1770000001); err != nil {
		t.Fatalf("ProduceBFTBlock(1): %v", err)
	}
	if err := c2.EnableDynamicStakedBFT(); !errors.Is(err, ErrInvalidBlock) {
		t.Fatalf("EnableDynamicStakedBFT at height > 0: expected ErrInvalidBlock, got %v", err)
	}
}

// TestP1_5_ProposerForRoundAndHeightReturnErrorOnEmptySet verifies Round-7
// Architect P1 #5: ProposerForRound and ProposerForHeight return ErrEmptyValidatorSet
// instead of panicking on nil or empty ValidatorSets.
func TestP1_5_ProposerForRoundAndHeightReturnErrorOnEmptySet(t *testing.T) {
	var nilVS *ValidatorSet
	if _, err := nilVS.ProposerForRound(1, 0, ncrypto.Hash{}); !errors.Is(err, ErrEmptyValidatorSet) {
		t.Fatalf("nil.ProposerForRound: expected ErrEmptyValidatorSet, got %v", err)
	}
	if _, err := nilVS.ProposerForHeight(1, ncrypto.Hash{}); !errors.Is(err, ErrEmptyValidatorSet) {
		t.Fatalf("nil.ProposerForHeight: expected ErrEmptyValidatorSet, got %v", err)
	}
	emptyVS := &ValidatorSet{}
	if _, err := emptyVS.ProposerForRound(1, 0, ncrypto.Hash{}); !errors.Is(err, ErrEmptyValidatorSet) {
		t.Fatalf("empty.ProposerForRound: expected ErrEmptyValidatorSet, got %v", err)
	}
	if _, err := emptyVS.ProposerForHeight(1, ncrypto.Hash{}); !errors.Is(err, ErrEmptyValidatorSet) {
		t.Fatalf("empty.ProposerForHeight: expected ErrEmptyValidatorSet, got %v", err)
	}
}

// TestP1_5_RejectsAnyMutationEmptyingValidatorSetIncludingLastSlashAndUnstake
// verifies Round-7 Architect P1 #5: unstaking or slashing the last remaining
// validator MUST be rejected both at admission (SubmitEvidence / applyTx) and
// inside ApplyBlock so BFT mode can never degrade to an empty validator set.
func TestP1_5_RejectsAnyMutationEmptyingValidatorSetIncludingLastSlashAndUnstake(t *testing.T) {
	v0 := chainKey(t, "p1-5-last-v0")
	bootVS, err := NewValidatorSet([]Validator{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
	})
	if err != nil {
		t.Fatal(err)
	}
	balances := map[ncrypto.Address]uint64{
		v0.Address: 500 * protocol.NoetsPerNOE,
	}
	c, err := NewChainWithCommittee(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), v0, balances, testfixtures.NewGenesisUniformBrain(), bootVS)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.EnableDynamicStakedBFT(); err != nil {
		t.Fatal(err)
	}

	// Block 1: v0 stakes 100 NOE.
	stx, err := NewValidatorStakeTx(v0, 100*protocol.NoetsPerNOE, 10_000, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SubmitTx(stx); err != nil {
		t.Fatal(err)
	}
	blk1, err := c.ProduceBFTBlock(v0, []*ncrypto.KeyPair{v0}, 1770000001)
	if err != nil {
		t.Fatalf("ProduceBFTBlock(1): %v", err)
	}

	// 1. Unstaking all 100 NOE of the sole validator MUST be rejected.
	utx, err := NewValidatorUnstakeTx(v0, 100*protocol.NoetsPerNOE, 10_000, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.CheckTxMempoolEligibility(utx); err != nil {
		// Mempool eligibility may allow or reject; applyTx MUST reject ErrLastValidatorCannotLeave.
		_ = err
	}
	cDry := c.CloneForProposal()
	_, hCommit, hExam, hReveal, hFinal := cDry.Schedule().Bounds(cDry.ActiveEpochNumber())
	if err := cDry.applyTx(utx, v0.Address, 2, hCommit, hExam, hReveal, hFinal); !errors.Is(err, ErrLastValidatorCannotLeave) {
		t.Fatalf("unstaking last validator: expected ErrLastValidatorCannotLeave, got %v", err)
	}

	// 2. Construct valid double-sign EquivocationEvidence for sole validator v0 at height 1.
	genHash := c.GenesisHash()
	hdrA := blk1.Header
	hdrB := blk1.Header
	hdrB.TimestampUnix++
	voteA, err := SignCommitVote(v0, genHash, hdrA)
	if err != nil {
		t.Fatal(err)
	}
	voteB, err := SignCommitVote(v0, genHash, hdrB)
	if err != nil {
		t.Fatal(err)
	}
	ev := &EquivocationEvidence{
		GenesisHash:    genHash,
		Height:         1,
		Round:          hdrA.Round,
		VoteType:       VoteTypeCommit,
		BlockHashA:     hdrA.Hash(),
		BlockHashB:     hdrB.Hash(),
		OffenderPubKey: v0.PublicKeyBytes(),
		VoteA:          voteA,
		VoteB:          voteB,
	}
	// EvidencePool admission MUST reject slashing the last validator.
	if err := c.SubmitEvidence(ev); !errors.Is(err, ErrEmptyValidatorSet) {
		t.Fatalf("SubmitEvidence for last validator: expected ErrEmptyValidatorSet, got %v", err)
	}
	// Even if directly applied in a block via applyEvidence, MUST reject!
	cDry2 := c.CloneForProposal()
	if err := cDry2.applyEvidence(ev, v0.Address, 2); !errors.Is(err, ErrEmptyValidatorSet) {
		t.Fatalf("applyEvidence for last validator: expected ErrEmptyValidatorSet, got %v", err)
	}
}

// TestP1_5_NewValidatorInitialPriorityUsesCometBFTPreRemovalTotalPower verifies
// Round-7 Architect P1 #5: when validator B exits and validator C joins in the
// same block, C's initial priority uses CometBFT's post-addition, pre-removal
// total voting power (out.TotalPower + departed.VotingPower), NOT out.TotalPower.
func TestP1_5_NewValidatorInitialPriorityUsesCometBFTPreRemovalTotalPower(t *testing.T) {
	kpA := chainKey(t, "p1-5-prio-A")
	kpB := chainKey(t, "p1-5-prio-B")
	kpC := chainKey(t, "p1-5-prio-C")

	prev, err := NewValidatorSet([]Validator{
		{Address: kpA.Address, PubKey: kpA.PublicKeyBytes(), VotingPower: 100, ProposerPriority: 10},
		{Address: kpB.Address, PubKey: kpB.PublicKeyBytes(), VotingPower: 100, ProposerPriority: -10},
	})
	if err != nil {
		t.Fatal(err)
	}
	// B (power 100) exits while C (power 100) joins in the same change set.
	// Post-removal TotalPower = 200, but CometBFT pre-removal TotalPower = 200 + 100 = 300!
	nextRaw, err := NewValidatorSet([]Validator{
		{Address: kpA.Address, PubKey: kpA.PublicKeyBytes(), VotingPower: 100},
		{Address: kpC.Address, PubKey: kpC.PublicKeyBytes(), VotingPower: 100},
	})
	if err != nil {
		t.Fatal(err)
	}
	updated := nextRaw.WithPrioritiesFrom(prev)

	// Hand-verified CometBFT math:
	//   totalPowerBeforeRemovals = 100 (A) + 100 (C) + 100 (removed B) = 300
	//   C_init = -floor(9 * 300 / 8) = -337
	//   A_init = 10 (carried from prev)
	//   diff = 10 - (-337) = 347 <= 2 * out.TotalPower (400) -> no rescale
	//   Euclidean average: floor((10 + (-337)) / 2) = floor(-327 / 2) = -164
	//   A_final = 10 - (-164) = 174
	//   C_final = -337 - (-164) = -173
	gotA := updated.byAddr[kpA.Address].ProposerPriority
	gotC := updated.byAddr[kpC.Address].ProposerPriority
	if gotA != 174 || gotC != -173 {
		t.Fatalf("CometBFT simultaneous add+remove priority mismatch: got A=%d C=%d, want A=174 C=-173 (buggy post-removal math would yield A=118 C=-117)",
			gotA, gotC)
	}
}

// TestP1_5_AdvanceValidatorsRejectsNilVNextWithNoFallback verifies that
// advanceValidatorsForNextHeight no longer has a vNext==nil fallback branch.
func TestP1_5_AdvanceValidatorsRejectsNilVNextWithNoFallback(t *testing.T) {
	v0 := chainKey(t, "p1-5-vnext-v0")
	bootVS, err := NewValidatorSet([]Validator{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
	})
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewChainWithCommittee(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), v0, nil, testfixtures.NewGenesisUniformBrain(), bootVS)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate corrupted nil nextValidators in BFT mode -> MUST fail with ErrEmptyValidatorSet!
	c.nextValidators = nil
	if err := c.advanceValidatorsForNextHeight(1); !errors.Is(err, ErrEmptyValidatorSet) {
		t.Fatalf("advanceValidatorsForNextHeight with nil vNext: expected ErrEmptyValidatorSet, got %v", err)
	}
}
