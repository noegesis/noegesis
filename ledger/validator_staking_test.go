package ledger

import (
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/protocol"
	"github.com/noegesis/noegesis/internal/testfixtures"
)

func TestPermissionlessValidatorStakingFeeSplitAndDynamicBFTRotation(t *testing.T) {
	// 3 independent accounts start with liquid NOE (e.g. earned from early AI breakthroughs)
	v0 := chainKey(t, "dyn-val-0")
	v1 := chainKey(t, "dyn-val-1")
	v2 := chainKey(t, "dyn-val-2")
	user := chainKey(t, "fee-payer")

	kps := []*ncrypto.KeyPair{v0, v1, v2}
	kpByAddr := map[ncrypto.Address]*ncrypto.KeyPair{
		v0.Address: v0,
		v1.Address: v1,
		v2.Address: v2,
	}

	genBalances := map[ncrypto.Address]uint64{
		v0.Address:   1_000 * protocol.NoetsPerNOE,
		v1.Address:   1_000 * protocol.NoetsPerNOE,
		v2.Address:   1_000 * protocol.NoetsPerNOE,
		user.Address: 500 * protocol.NoetsPerNOE,
	}
	chainA, err := NewChain(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy(), v0, genBalances, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	chainB, err := NewChain(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy(), v0, genBalances, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	chainA.EnableDynamicStakedBFT()
	chainB.EnableDynamicStakedBFT()

	const fee = 20_000 // 0.0002 NOE -> 10,000 burned + 10,000 paid to block proposer!

	// 1. Block 1 (bootstrap single-proposer v0): v0 stakes 300 NOE, v1 stakes 200 NOE, v2 stakes 100 NOE
	tx0, err := NewValidatorStakeTx(v0, 300*protocol.NoetsPerNOE, fee, 0)
	if err != nil {
		t.Fatal(err)
	}
	tx1, err := NewValidatorStakeTx(v1, 200*protocol.NoetsPerNOE, fee, 0)
	if err != nil {
		t.Fatal(err)
	}
	tx2, err := NewValidatorStakeTx(v2, 100*protocol.NoetsPerNOE, fee, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Sub-minimum dust stake (50 NOE < 100 NOE) MUST be rejected cleanly!
	dustTx, err := NewValidatorStakeTx(user, 50*protocol.NoetsPerNOE, fee, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, tx := range []*Tx{tx0, tx1, tx2, dustTx} {
		if err := chainA.SubmitTx(tx); err != nil {
			t.Fatal(err)
		}
	}

	blk1, err := chainA.ProduceBlock(v0, 1770000001)
	if err != nil {
		t.Fatalf("ProduceBlock 1: %v", err)
	}
	if len(blk1.Txs) != 3 {
		t.Fatalf("expected 3 valid stake txs (dust stake dropped), got %d", len(blk1.Txs))
	}
	if err := chainB.ApplyBlock(blk1); err != nil {
		t.Fatalf("chainB ApplyBlock 1: %v", err)
	}

	// Verify 50/50 fee split on Block 1: 3 txs * 20,000 fee = 60,000 -> 30,000 burned, 30,000 paid to proposer v0!
	if chainA.Ledger.TotalBurned != 30_000 || chainA.TotalProposerFees != 30_000 {
		t.Fatalf("expected 50/50 fee split (burn=30000, proposer=30000), got burn=%d proposer=%d",
			chainA.Ledger.TotalBurned, chainA.TotalProposerFees)
	}

	// Verify dynamic BFT committee is now active on BOTH chains with total power = 600 NOE, quorum = 400 NOE + 1
	if chainA.Validators == nil || chainB.Validators == nil {
		t.Fatalf("expected dynamic BFT Validators activated after Block 1")
	}
	if chainA.Validators.Hash() != chainB.Validators.Hash() || len(chainA.Validators.Validators) != 3 {
		t.Fatalf("committee mismatch between chainA and chainB")
	}

	// 2. Blocks 2..7: Run live rotating stake-weighted BFT blocks with 2/3+ ML-DSA-65 QCs
	//    and user micropayments verifying each rotating proposer earns 50% of block fees!
	seenProposers := make(map[ncrypto.Address]int)
	for h := uint64(2); h <= 7; h++ {
		txPay, err := NewTransferTx(user, v2.Address, 1*protocol.NoetsPerNOE, fee, h-2)
		if err != nil {
			t.Fatal(err)
		}
		if err := chainA.SubmitTx(txPay); err != nil {
			t.Fatal(err)
		}
		sched := chainA.Validators.ProposerForHeight(h, chainA.Tip().Hash())
		propKP := kpByAddr[sched.Address]
		balBefore := chainA.Ledger.Balances[propKP.Address]
		seenProposers[propKP.Address]++

		var blk *Block
		if _, _, hExam, _, _ := chainA.Schedule.Bounds(chainA.ActiveEpoch.Epoch); h == hExam+1 {
			ep := &BlockExamPayload{
				Name:         "staking-test-exam",
				CanaryTokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3},
				FullTokens:   []uint32{0, 1, 2, 3, 1, 2, 3, 0, 2, 3, 0, 1},
			}
			blk, err = chainA.ProduceBFTBlockWithExam(propKP, kps, int64(1770000000+h), ep)
		} else {
			blk, err = chainA.ProduceBFTBlock(propKP, kps, int64(1770000000+h))
		}
		if err != nil {
			t.Fatalf("height %d ProduceBFTBlock: %v", h, err)
		}
		if err := chainB.ApplyBlock(blk); err != nil {
			t.Fatalf("height %d chainB ApplyBlock: %v", h, err)
		}
		wantGain := fee - (fee*FeeBurnBps)/protocol.BasisPoints
		actualGain := chainA.Ledger.Balances[propKP.Address] - balBefore
		if propKP.Address == v2.Address {
			// v2 also received the 1 NOE transfer
			actualGain -= 1 * protocol.NoetsPerNOE
		}
		if actualGain != wantGain {
			t.Fatalf("height %d proposer %s fee gain = %d, want %d", h, propKP.Address.Short(), actualGain, wantGain)
		}
	}
	if len(seenProposers) < 2 {
		t.Fatalf("expected stake-weighted proposer rotation across validators, saw %d", len(seenProposers))
	}

	// 3. Block 8: v2 cleanly unstakes all 100 NOE and exits the committee; remaining 2 validators continue BFT!
	unstakeTx, err := NewValidatorUnstakeTx(v2, 100*protocol.NoetsPerNOE, fee, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := chainA.SubmitTx(unstakeTx); err != nil {
		t.Fatal(err)
	}
	sched8 := chainA.Validators.ProposerForHeight(8, chainA.Tip().Hash())
	blk8, err := chainA.ProduceBFTBlock(kpByAddr[sched8.Address], kps, 1770000008)
	if err != nil {
		t.Fatalf("height 8 ProduceBFTBlock: %v", err)
	}
	if err := chainB.ApplyBlock(blk8); err != nil {
		t.Fatalf("height 8 chainB ApplyBlock: %v", err)
	}
	if len(chainA.Validators.Validators) != 2 || len(chainB.Validators.Validators) != 2 {
		t.Fatalf("expected 2 remaining validators after v2 exited, got A=%d B=%d",
			len(chainA.Validators.Validators), len(chainB.Validators.Validators))
	}
	if chainA.Ledger.LockedBonds[v2.Address] != 100*protocol.NoetsPerNOE {
		t.Fatalf("expected v2 unstaking 100 NOE to remain locked in unbonding queue, got %d", chainA.Ledger.LockedBonds[v2.Address])
	}
	if len(chainA.UnbondingQueue) != 1 || chainA.UnbondingQueue[0].UnlockHeight != 8+chainA.Schedule.EpochDuration() {
		t.Fatalf("expected 1 unbonding entry unlocking at %d, got %+v", 8+chainA.Schedule.EpochDuration(), chainA.UnbondingQueue)
	}

	// 4. Block 9: Verify new 2-validator committee (v0 + v1) signs & verifies a BFT block,
	//    and VerifyChain() validates ALL historical heights 0..9 across committee transitions!
	sched9 := chainA.Validators.ProposerForHeight(9, chainA.Tip().Hash())
	blk9, err := chainA.ProduceBFTBlock(kpByAddr[sched9.Address], []*ncrypto.KeyPair{v0, v1}, 1770000009)
	if err != nil {
		t.Fatalf("height 9 ProduceBFTBlock (2-val committee): %v", err)
	}
	if err := chainB.ApplyBlock(blk9); err != nil {
		t.Fatalf("height 9 chainB ApplyBlock: %v", err)
	}
	if err := chainA.VerifyChain(); err != nil {
		t.Fatalf("chainA VerifyChain across dynamic committee transitions failed: %v", err)
	}
	if err := chainB.VerifyChain(); err != nil {
		t.Fatalf("chainB VerifyChain across dynamic committee transitions failed: %v", err)
	}
	t.Logf("DYNAMIC POS VALIDATOR STAKING + 50/50 FEE SPLIT + BFT ROTATION VERIFIED: ProposerFees=%d Burned=%d ActiveVals=%d",
		chainA.TotalProposerFees, chainA.Ledger.TotalBurned, len(chainA.Validators.Validators))
}

// TestP1bEffectiveValidatorsRejectsBrokenCommittee verifies that effectiveValidators
// never silently falls back to a stale ValidatorSet when merging bootstrap and
// staked validators fails (e.g. a staker missing its ML-DSA-65 pubkey), and that
// both produceBlockForRound and applyBlock reject the block without mutating Blocks.
func TestP1bEffectiveValidatorsRejectsBrokenCommittee(t *testing.T) {
	v0 := chainKey(t, "p1b-boot-0")
	v1 := chainKey(t, "p1b-boot-1")
	staker := chainKey(t, "p1b-staker")

	bootVS, err := NewValidatorSet([]Validator{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
		{Address: v1.Address, PubKey: v1.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Build two chains sharing the same genesis + bootstrap committee + dynamic BFT.
	chainA, err := NewChain(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy(), v0, nil, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	chainB, err := NewChain(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy(), v0, nil, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	chainA.EnableBFT(bootVS)
	chainA.EnableDynamicStakedBFT()
	chainB.EnableBFT(bootVS)
	chainB.EnableDynamicStakedBFT()

	// 1. Produce a valid block #1 on chainA first (before injecting corruption on chainB).
	sched1 := chainA.Validators.ProposerForHeight(1, chainA.Tip().Hash())
	prop1 := v0
	if sched1.Address == v1.Address {
		prop1 = v1
	}
	validBlk1, err := chainA.ProduceBFTBlock(prop1, []*ncrypto.KeyPair{v0, v1}, 1770000001)
	if err != nil {
		t.Fatalf("produce valid block 1: %v", err)
	}

	// 2. Corrupt chainA's ValidatorStakes with a staker that is missing its pubkey in ValidatorPubKeys.
	chainA.ValidatorStakes[staker.Address] = 100 * protocol.NoetsPerNOE
	delete(chainA.ValidatorPubKeys, staker.Address)

	// Direct effectiveValidators check MUST fail with ErrAddressMismatch (never silently return c.Validators).
	if vs, err := chainA.effectiveValidators(); !errors.Is(err, ncrypto.ErrAddressMismatch) || vs != nil {
		t.Fatalf("expected effectiveValidators error ErrAddressMismatch, got vs=%v err=%v", vs, err)
	}

	// produceBlockForRound MUST reject height #2 and leave chainA.Height() unchanged at 1.
	sched2 := chainA.Validators.ProposerForHeight(2, chainA.Tip().Hash())
	prop2 := v0
	if sched2.Address == v1.Address {
		prop2 = v1
	}
	if blk2, err := chainA.ProduceBFTBlock(prop2, []*ncrypto.KeyPair{v0, v1}, 1770000002); !errors.Is(err, ncrypto.ErrAddressMismatch) || blk2 != nil {
		t.Fatalf("expected ProduceBFTBlock to reject broken committee merge, got blk=%v err=%v", blk2, err)
	}
	if chainA.Height() != 1 {
		t.Fatalf("rejected ProduceBFTBlock mutated chain height to %d", chainA.Height())
	}

	// 3. Inject the same missing-pubkey staker on follower chainB and verify ApplyBlock rejects validBlk1
	//    instead of silently falling back to bootVS, leaving chainB.Height() unchanged at 0!
	chainB.ValidatorStakes[staker.Address] = 100 * protocol.NoetsPerNOE
	delete(chainB.ValidatorPubKeys, staker.Address)
	if err := chainB.ApplyBlock(validBlk1); !errors.Is(err, ncrypto.ErrAddressMismatch) {
		t.Fatalf("expected ApplyBlock to reject broken committee merge with ErrAddressMismatch, got %v", err)
	}
	if chainB.Height() != 0 {
		t.Fatalf("rejected ApplyBlock mutated follower height to %d", chainB.Height())
	}
}
