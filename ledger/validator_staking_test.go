package ledger

import (
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/protocol"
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
	bootVS, err := NewValidatorSet([]Validator{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
	})
	if err != nil {
		t.Fatal(err)
	}
	chainA, err := NewChainWithCommittee(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), v0, genBalances, testfixtures.NewGenesisUniformBrain(), bootVS)
	if err != nil {
		t.Fatal(err)
	}
	chainB, err := NewChainWithCommittee(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), v0, genBalances, testfixtures.NewGenesisUniformBrain(), bootVS)
	if err != nil {
		t.Fatal(err)
	}
	if err := chainA.EnableDynamicStakedBFT(); err != nil {
		t.Fatal(err)
	}
	if err := chainB.EnableDynamicStakedBFT(); err != nil {
		t.Fatal(err)
	}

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

	blk1, err := chainA.ProduceBFTBlock(v0, []*ncrypto.KeyPair{v0}, 1770000001)
	if err != nil {
		t.Fatalf("ProduceBFTBlock 1: %v", err)
	}
	if len(blk1.Txs) != 3 {
		t.Fatalf("expected 3 valid stake txs (dust stake dropped), got %d", len(blk1.Txs))
	}
	if err := chainB.ApplyBlock(blk1); err != nil {
		t.Fatalf("chainB ApplyBlock 1: %v", err)
	}

	// Verify 50/50 fee split on Block 1: 3 txs * 20,000 fee = 60,000 -> 30,000 burned, 30,000 paid to proposer v0!
	if chainA.TotalBurned() != 30_000 || chainA.totalProposerFees != 30_000 {
		t.Fatalf("expected 50/50 fee split (burn=30000, proposer=30000), got burn=%d proposer=%d",
			chainA.TotalBurned(), chainA.totalProposerFees)
	}

	// Verify dynamic BFT committee is queued in NextValidators (H+2 delay: activates at height 1+2 = 3).
	if chainA.nextValidators == nil || chainB.nextValidators == nil || len(chainA.nextValidators.Validators) != 3 {
		t.Fatalf("expected 3-validator dynamic BFT NextValidators queued after Block 1")
	}
	if len(chainA.validators.Validators) != 1 || len(chainB.validators.Validators) != 1 {
		t.Fatalf("H+2 delay violated: staking in Block 1 must NOT activate at height 2 (got %d/%d validators)",
			len(chainA.validators.Validators), len(chainB.validators.Validators))
	}
	// Block 2 (transition block under genesis committee {v0} before H+2 3-validator committee activates at height 3):
	blk2Boot, err := chainA.ProduceBFTBlock(v0, []*ncrypto.KeyPair{v0}, 1770000002)
	if err != nil {
		t.Fatalf("ProduceBFTBlock 2: %v", err)
	}
	if err := chainB.ApplyBlock(blk2Boot); err != nil {
		t.Fatalf("chainB ApplyBlock 2: %v", err)
	}
	if chainA.validators == nil || chainB.validators == nil {
		t.Fatalf("expected dynamic BFT Validators activated at height 3 (H+2)")
	}
	if chainA.validators.Hash() != chainB.validators.Hash() || len(chainA.validators.Validators) != 3 {
		t.Fatalf("committee mismatch between chainA and chainB")
	}

	// 2. Blocks 3..8: Run live rotating stake-weighted BFT blocks with 2/3+ ML-DSA-65 QCs
	//    and user micropayments verifying each rotating proposer earns 50% of block fees!
	seenProposers := make(map[ncrypto.Address]int)
	for h := uint64(3); h <= 8; h++ {
		txPay, err := NewTransferTx(user, v2.Address, 1*protocol.NoetsPerNOE, fee, h-3)
		if err != nil {
			t.Fatal(err)
		}
		if err := chainA.SubmitTx(txPay); err != nil {
			t.Fatal(err)
		}
		sched := mustProposerForHeight(t, chainA.validators, h, chainA.Tip().Hash())
		propKP := kpByAddr[sched.Address]
		balBefore := chainA.BalanceOf(propKP.Address)
		seenProposers[propKP.Address]++

		var blk *Block
		if _, _, hExam, _, _ := chainA.schedule.Bounds(chainA.ActiveEpochNumber()); h == hExam+1 {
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
		actualGain := chainA.BalanceOf(propKP.Address) - balBefore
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

	// 3. Block 9: v2 cleanly unstakes all 100 NOE (exits active committee at height 9+2=11 under H+2 delay).
	unstakeTx, err := NewValidatorUnstakeTx(v2, 100*protocol.NoetsPerNOE, fee, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := chainA.SubmitTx(unstakeTx); err != nil {
		t.Fatal(err)
	}
	sched9 := mustProposerForHeight(t, chainA.validators, 9, chainA.Tip().Hash())
	blk9, err := chainA.ProduceBFTBlock(kpByAddr[sched9.Address], kps, 1770000009)
	if err != nil {
		t.Fatalf("height 9 ProduceBFTBlock: %v", err)
	}
	if err := chainB.ApplyBlock(blk9); err != nil {
		t.Fatalf("height 9 chainB ApplyBlock: %v", err)
	}
	if len(chainA.validators.Validators) != 3 || len(chainA.nextValidators.Validators) != 2 {
		t.Fatalf("H+2 delay: height 10 must keep 3 vals and height 11 (NextValidators) drop to 2, got cur=%d next=%d",
			len(chainA.validators.Validators), len(chainA.nextValidators.Validators))
	}
	if chainA.LockedBondOf(v2.Address) != 100*protocol.NoetsPerNOE {
		t.Fatalf("expected v2 unstaking 100 NOE to remain locked in unbonding queue, got %d", chainA.LockedBondOf(v2.Address))
	}
	if len(chainA.unbondingQueue) != 1 || chainA.unbondingQueue[0].UnlockHeight != 9+chainA.schedule.EpochDuration() {
		t.Fatalf("expected 1 unbonding entry unlocking at %d, got %+v", 9+chainA.schedule.EpochDuration(), chainA.unbondingQueue)
	}

	// Block 10: H+2 transition block (still 3-val committee), after which 2-val committee activates for height 11.
	sched10 := mustProposerForHeight(t, chainA.validators, 10, chainA.Tip().Hash())
	blk10, err := chainA.ProduceBFTBlock(kpByAddr[sched10.Address], kps, 1770000010)
	if err != nil {
		t.Fatalf("height 10 ProduceBFTBlock: %v", err)
	}
	if err := chainB.ApplyBlock(blk10); err != nil {
		t.Fatalf("height 10 chainB ApplyBlock: %v", err)
	}
	if len(chainA.validators.Validators) != 2 || len(chainB.validators.Validators) != 2 {
		t.Fatalf("expected 2 remaining validators at height 11 (9+2), got A=%d B=%d",
			len(chainA.validators.Validators), len(chainB.validators.Validators))
	}

	// 4. Block 11: Verify new 2-validator committee (v0 + v1) signs & verifies a BFT block,
	//    and VerifyChain() validates ALL historical heights 0..11 across committee transitions!
	sched11 := mustProposerForHeight(t, chainA.validators, 11, chainA.Tip().Hash())
	blk11, err := chainA.ProduceBFTBlock(kpByAddr[sched11.Address], []*ncrypto.KeyPair{v0, v1}, 1770000011)
	if err != nil {
		t.Fatalf("height 11 ProduceBFTBlock (2-val committee): %v", err)
	}
	if err := chainB.ApplyBlock(blk11); err != nil {
		t.Fatalf("height 11 chainB ApplyBlock: %v", err)
	}
	if err := chainA.VerifyChain(); err != nil {
		t.Fatalf("chainA VerifyChain across dynamic committee transitions failed: %v", err)
	}
	if err := chainB.VerifyChain(); err != nil {
		t.Fatalf("chainB VerifyChain across dynamic committee transitions failed: %v", err)
	}
	t.Logf("DYNAMIC POS VALIDATOR STAKING + 50/50 FEE SPLIT + BFT ROTATION VERIFIED: ProposerFees=%d Burned=%d ActiveVals=%d",
		chainA.totalProposerFees, chainA.TotalBurned(), len(chainA.validators.Validators))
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
	chainA, err := NewChain(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), v0, nil, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	chainB, err := NewChain(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), v0, nil, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	chainA.EnableBFT(bootVS)
	chainA.EnableDynamicStakedBFT()
	chainB.EnableBFT(bootVS)
	chainB.EnableDynamicStakedBFT()

	// 1. Produce a valid block #1 on chainA first (before injecting corruption on chainB).
	sched1 := mustProposerForHeight(t, chainA.validators, 1, chainA.Tip().Hash())
	prop1 := v0
	if sched1.Address == v1.Address {
		prop1 = v1
	}
	validBlk1, err := chainA.ProduceBFTBlock(prop1, []*ncrypto.KeyPair{v0, v1}, 1770000001)
	if err != nil {
		t.Fatalf("produce valid block 1: %v", err)
	}

	// 2. Corrupt chainA's ValidatorStakes with a staker that is missing its pubkey in ValidatorPubKeys.
	chainA.validatorStakes[staker.Address] = 100 * protocol.NoetsPerNOE
	delete(chainA.validatorPubKeys, staker.Address)

	// Direct effectiveValidators check MUST fail with ErrAddressMismatch (never silently return c.validators).
	if vs, err := chainA.effectiveValidators(); !errors.Is(err, ncrypto.ErrAddressMismatch) || vs != nil {
		t.Fatalf("expected effectiveValidators error ErrAddressMismatch, got vs=%v err=%v", vs, err)
	}

	// produceBlockForRound MUST reject height #2 and leave chainA.Height() unchanged at 1.
	sched2 := mustProposerForHeight(t, chainA.validators, 2, chainA.Tip().Hash())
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
	chainB.validatorStakes[staker.Address] = 100 * protocol.NoetsPerNOE
	delete(chainB.validatorPubKeys, staker.Address)
	if err := chainB.ApplyBlock(validBlk1); !errors.Is(err, ncrypto.ErrAddressMismatch) {
		t.Fatalf("expected ApplyBlock to reject broken committee merge with ErrAddressMismatch, got %v", err)
	}
	if chainB.Height() != 0 {
		t.Fatalf("rejected ApplyBlock mutated follower height to %d", chainB.Height())
	}
}

// TestP0_4_SelfStakeCannotHijackNextHeightProposerAndEuclideanCenter verifies
// Round-5 P0 #4:
//  1. A proposer who includes a massive self-stake TxValidatorStake in block H
//     CANNOT alter the committee or proposer schedule for height H+1 (takes
//     effect only at H+2 per CometBFT pipeline delay).
//  2. rescaleAndCenter uses Euclidean floor division (big.Int.Div) matching
//     CometBFT's ValidatorSet.center when sum(ProposerPriority) < 0.
func TestP0_4_SelfStakeCannotHijackNextHeightProposerAndEuclideanCenter(t *testing.T) {
	v0 := chainKey(t, "p04-selfstake-v0")
	v1 := chainKey(t, "p04-selfstake-v1")
	v2 := chainKey(t, "p04-selfstake-v2")
	kps := []*ncrypto.KeyPair{v0, v1, v2}
	kpByAddr := map[ncrypto.Address]*ncrypto.KeyPair{
		v0.Address: v0, v1.Address: v1, v2.Address: v2,
	}

	vs, err := NewValidatorSet([]Validator{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
		{Address: v1.Address, PubKey: v1.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
		{Address: v2.Address, PubKey: v2.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
	})
	if err != nil {
		t.Fatal(err)
	}

	balances := map[ncrypto.Address]uint64{
		v0.Address: 10_000 * protocol.NoetsPerNOE,
		v1.Address: 10_000 * protocol.NoetsPerNOE,
		v2.Address: 10_000 * protocol.NoetsPerNOE,
	}
	chain, err := NewChainWithCommittee(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), v0, balances, testfixtures.NewGenesisUniformBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	chain.EnableDynamicStakedBFT()

	// Record height 1 proposer and pre-committed height 2 proposer BEFORE block 1.
	prop1 := mustProposerForHeight(t, chain.Validators(), 1, chain.Tip().Hash())
	wantProp2 := mustProposerForHeight(t, chain.NextValidators(), 2, chain.Tip().Hash())
	if prop1.Address == wantProp2.Address {
		t.Fatalf("expected distinct proposers for equal-stake heights 1 and 2, both got %s", prop1.Address.Short())
	}

	// Adversarial attack: Height 1 proposer includes a 5,000 NOE self-stake (50x peers!)
	// in Block 1 attempting to hijack height 2's proposer slot!
	selfStakeTx, err := NewValidatorStakeTx(kpByAddr[prop1.Address], 5_000*protocol.NoetsPerNOE, 10_000, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := chain.SubmitTx(selfStakeTx); err != nil {
		t.Fatal(err)
	}
	if _, err := chain.ProduceBFTBlock(kpByAddr[prop1.Address], kps, 1770000001); err != nil {
		t.Fatalf("produce block 1 with self-stake: %v", err)
	}

	// Assert H+1 (height 2) is COMPLETELY UNAFFECTED: proposer is still wantProp2 != prop1!
	gotProp2 := mustProposerForHeight(t, chain.Validators(), 2, chain.Tip().Hash())
	if gotProp2.Address != wantProp2.Address {
		t.Fatalf("P0 #4 VIOLATED: proposer self-stake in block 1 hijacked height 2 proposer (got %s, want %s)",
			gotProp2.Address.Short(), wantProp2.Address.Short())
	}
	if gotProp2.Address == prop1.Address {
		t.Fatalf("P0 #4 VIOLATED: block 1 proposer %s re-elected at height 2 via self-stake", prop1.Address.Short())
	}
	for _, v := range chain.Validators().Validators {
		if v.VotingPower != 100*protocol.NoetsPerNOE {
			t.Fatalf("H+1 committee must retain genesis voting power 100 NOE, got %d for %s", v.VotingPower, v.Address.Short())
		}
	}

	// Assert H+2 (height 3 = NextValidators) DOES incorporate prop1's 5,000 NOE stake!
	foundUpdated := false
	for _, v := range chain.NextValidators().Validators {
		if v.Address == prop1.Address && v.VotingPower == 5_000*protocol.NoetsPerNOE {
			foundUpdated = true
		}
	}
	if !foundUpdated {
		t.Fatalf("expected prop1's 5,000 NOE stake to take effect in NextValidators (H+2)")
	}

	// 2. Verify Euclidean division centering (big.Int.Div vs Quo) when sum < 0:
	//    For priorities [-1, 0, 0] (sum = -1, n = 3):
	//      Quo(-1, 3) == 0  -> [-1, 0, 0] (WRONG: truncation toward zero)
	//      Div(-1, 3) == -1 -> [0, +1, +1] (CometBFT Euclidean floor division)
	vsEuc := vs.Clone()
	vsEuc.Validators[0].ProposerPriority = -1
	vsEuc.Validators[1].ProposerPriority = 0
	vsEuc.Validators[2].ProposerPriority = 0
	vsEuc.rescaleAndCenter()
	if vsEuc.Validators[0].ProposerPriority != 0 ||
		vsEuc.Validators[1].ProposerPriority != 1 ||
		vsEuc.Validators[2].ProposerPriority != 1 {
		t.Fatalf("rescaleAndCenter must use Euclidean floor division (avg=-1 -> [0,1,1]), got [%d,%d,%d]",
			vsEuc.Validators[0].ProposerPriority, vsEuc.Validators[1].ProposerPriority, vsEuc.Validators[2].ProposerPriority)
	}
}
