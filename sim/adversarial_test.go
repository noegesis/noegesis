package sim

import (
	"encoding/binary"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/node"
	"github.com/noegesis/noegesis/protocol"
	"github.com/noegesis/noegesis/storage"
)

func redKey(t *testing.T, label string) *ncrypto.KeyPair {
	t.Helper()
	kp, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("redteam-key", []byte(label)))
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

// TestRedTeamHostileNOEAllocationBombs verifies that crafted tiny .noe v2
// binaries claiming 0xFFFFFFFF progLen / numTensors / valLen / regCount /
// instCount, zero tensors, or trailing bytes fail safely with ErrBadBrainBin
// at the exact targeted bounds check (not short-circuiting on legacy v1) and
// NEVER panic or trigger OOM allocations.
func TestRedTeamHostileNOEAllocationBombs(t *testing.T) {
	makeBombV2 := func(nameLen, progLen uint32, extra []byte) []byte {
		b := make([]byte, 0, 64)
		b = append(b, []byte("NOEBRAIN")...)
		b = binary.BigEndian.AppendUint32(b, 2) // canonical .noe v2 header
		b = binary.BigEndian.AppendUint32(b, nameLen)
		b = append(b, extra...)
		b = binary.BigEndian.AppendUint32(b, progLen)
		return b
	}

	valid := NewGenesisUniformBrain()
	validRaw, err := miner.EncodeBrain(valid)
	if err != nil {
		t.Fatal(err)
	}
	progBytes := valid.Program.Encode()

	bombs := []struct {
		name    string
		payload []byte
		wantSub string
	}{
		{
			name:    "huge-progLen-4GiB",
			payload: makeBombV2(4, 0xFFFFFFFF, []byte("evil")),
			wantSub: "invalid program len",
		},
		{
			name:    "huge-nameLen-truncated",
			payload: makeBombV2(1000, 10, []byte("hi")),
			wantSub: "invalid name len",
		},
		{
			name: "huge-regCount-0xFFFFFFFF",
			payload: func() []byte {
				prog := make([]byte, 0, 12)
				prog = binary.BigEndian.AppendUint32(prog, 4)          // vocab
				prog = binary.BigEndian.AppendUint32(prog, 0xFFFFFFFF) // regCount OOM bomb
				b := append([]byte("NOEBRAIN"), 0, 0, 0, 2, 0, 0, 0, 1, 'x')
				b = binary.BigEndian.AppendUint32(b, uint32(len(prog)))
				b = append(b, prog...)
				return b
			}(),
			wantSub: "reg count",
		},
		{
			name: "huge-numTensors-0xFFFFFFFF",
			payload: func() []byte {
				b := append([]byte("NOEBRAIN"), 0, 0, 0, 2, 0, 0, 0, 1, 'x')
				b = binary.BigEndian.AppendUint32(b, uint32(len(progBytes)))
				b = append(b, progBytes...)
				b = binary.BigEndian.AppendUint32(b, 0xFFFFFFFF) // numTensors bomb
				return b
			}(),
			wantSub: "invalid tensor count",
		},
		{
			name: "zero-numTensors-rejected",
			payload: func() []byte {
				b := append([]byte("NOEBRAIN"), 0, 0, 0, 2, 0, 0, 0, 1, 'x')
				b = binary.BigEndian.AppendUint32(b, uint32(len(progBytes)))
				b = append(b, progBytes...)
				b = binary.BigEndian.AppendUint32(b, 0) // illegal 0 tensors
				return b
			}(),
			wantSub: "invalid tensor count",
		},
		{
			name: "huge-valLen-uint32-overflow-v2",
			payload: func() []byte {
				b := append([]byte("NOEBRAIN"), 0, 0, 0, 2, 0, 0, 0, 1, 'x')
				b = binary.BigEndian.AppendUint32(b, uint32(len(progBytes)))
				b = append(b, progBytes...)
				b = binary.BigEndian.AppendUint32(b, 1)                                // 1 tensor
				b = binary.BigEndian.AppendUint32(b, 65537)                            // rows
				b = binary.BigEndian.AppendUint32(b, 65537)                            // cols (65537*65537 = 2^32+131073 overflows uint32!)
				b = append(b, byte(evalvm.TensorFormatDenseQ16))                       // explicit v2 format byte
				b = binary.BigEndian.AppendUint32(b, uint32((65537*65537)&0xFFFFFFFF)) // wrapped valLen = 131073 != rows*cols
				return b
			}(),
			wantSub: "shape mismatch",
		},
		{
			name: "huge-valLen-truncated-v2",
			payload: func() []byte {
				b := append([]byte("NOEBRAIN"), 0, 0, 0, 2, 0, 0, 0, 1, 'x')
				b = binary.BigEndian.AppendUint32(b, uint32(len(progBytes)))
				b = append(b, progBytes...)
				b = binary.BigEndian.AppendUint32(b, 1)           // 1 tensor
				b = binary.BigEndian.AppendUint32(b, 10000)       // rows
				b = binary.BigEndian.AppendUint32(b, 10000)       // cols = 100M words = 400 MB
				b = append(b, byte(evalvm.TensorFormatDenseQ16))  // explicit v2 format byte
				b = binary.BigEndian.AppendUint32(b, 100_000_000) // valLen matches rows*cols but truncated
				return b
			}(),
			wantSub: "payload truncated",
		},
		{
			name:    "trailing-bytes-rejected",
			payload: append(append([]byte(nil), validRaw...), 0x00),
			wantSub: "trailing bytes",
		},
		{
			name:    "empty-input",
			payload: []byte{},
			wantSub: "bad magic",
		},
		{
			name:    "garbage-magic",
			payload: []byte("NOT_A_BRAIN"),
			wantSub: "bad magic",
		},
	}

	for _, tc := range bombs {
		t.Run(tc.name, func(t *testing.T) {
			_, err := miner.DecodeBrain(tc.payload)
			if !errors.Is(err, miner.ErrBadBrainBin) {
				t.Fatalf("bomb %s must fail with ErrBadBrainBin, got %v", tc.name, err)
			}
			if tc.wantSub != "" && !containsSubstr(err.Error(), tc.wantSub) {
				t.Fatalf("bomb %s error %q missing expected reason %q", tc.name, err.Error(), tc.wantSub)
			}
		})
	}
}

func containsSubstr(s, sub string) bool {
	if len(sub) == 0 {
		return true
	}
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// TestRedTeamVMOverflowBoundsAndHostileBytecode verifies pure-integer saturation,
// invalid opcodes, out-of-range registers, memory bombs, gas bombs, and invalid exams.
func TestRedTeamVMOverflowBoundsAndHostileBytecode(t *testing.T) {
	exam := &evalvm.Exam{Name: "edge", Tokens: []uint32{0, 1, 2, 3, 0, 1}}

	// 1. Extreme MaxInt32 / MinInt32 weights must saturate deterministically with ZERO panics or NaN
	extremeBrain := &evalvm.Brain{
		Name: "Extreme-Int32-Saturation",
		Program: &evalvm.Program{
			VocabSize:    4,
			RegisterDims: []uint32{4},
			OutputReg:    0,
			Instructions: []evalvm.Instruction{
				{Op: evalvm.OpEmbedLookup, Dst: 0, WeightID: 0},
				{Op: evalvm.OpVecMul, Dst: 0, SrcA: 0, SrcB: 0},
				{Op: evalvm.OpVecAdd, Dst: 0, SrcA: 0, SrcB: 0},
			},
		},
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{{
				Rows: 4, Cols: 4, Format: evalvm.TensorFormatDenseQ16,
				Values: []int32{
					math.MaxInt32, math.MinInt32, math.MaxInt32, math.MinInt32,
					math.MinInt32, math.MaxInt32, math.MinInt32, math.MaxInt32,
					math.MaxInt32, math.MaxInt32, math.MinInt32, math.MinInt32,
					0, math.MinInt32, math.MaxInt32, -1,
				},
			}},
		},
	}
	res1, err := evalvm.Evaluate(extremeBrain, exam, evalvm.TierEdge())
	if err != nil {
		t.Fatalf("extreme saturating brain should execute deterministically, got err: %v", err)
	}
	res2, err := evalvm.Evaluate(extremeBrain, exam, evalvm.TierEdge())
	if err != nil || res1.LossInt64 != res2.LossInt64 || res1.TraceRoot != res2.TraceRoot {
		t.Fatalf("extreme saturating brain non-deterministic!")
	}

	// 2. Hostile opcode 0xFE
	badOp := &evalvm.Brain{
		Name: "BadOp",
		Program: &evalvm.Program{
			VocabSize: 4, RegisterDims: []uint32{4}, OutputReg: 0,
			Instructions: []evalvm.Instruction{{Op: evalvm.Opcode(0xFE), Dst: 0}},
		},
		Weights: &evalvm.Weights{},
	}
	if _, err := evalvm.Evaluate(badOp, exam, evalvm.TierEdge()); !errors.Is(err, evalvm.ErrInvalidProgram) {
		t.Fatalf("expected ErrInvalidProgram for opcode 0xFE, got %v", err)
	}

	// 3. Memory bomb exceeding TierEdge (64 KiB)
	hugeVals := make([]int32, 20_000) // 80 KiB > 64 KiB
	memBomb := &evalvm.Brain{
		Name: "MemBomb",
		Program: &evalvm.Program{
			VocabSize: 4, RegisterDims: []uint32{4}, OutputReg: 0,
			Instructions: []evalvm.Instruction{{Op: evalvm.OpCopy, Dst: 0, SrcA: 0}},
		},
		Weights: &evalvm.Weights{Tensors: []evalvm.WeightTensor{{Rows: 1, Cols: 20_000, Format: evalvm.TensorFormatDenseQ16, Values: hugeVals}}},
	}
	if _, err := evalvm.Evaluate(memBomb, exam, evalvm.TierEdge()); !errors.Is(err, evalvm.ErrMemoryLimitExceed) {
		t.Fatalf("expected ErrMemoryLimitExceed, got %v", err)
	}

	// 4. Out-of-vocab token in exam must fail cleanly without slice panic
	badExam := &evalvm.Exam{Name: "oob", Tokens: []uint32{0, 999}}
	if _, err := evalvm.Evaluate(NewGenesisUniformBrain(), badExam, evalvm.TierEdge()); !errors.Is(err, evalvm.ErrInvalidExam) {
		t.Fatalf("expected ErrInvalidExam for out-of-vocab token, got %v", err)
	}
}

// TestRedTeamProtocolGriefingReplayAndReserveEdgeCases drills:
//   - Slot-squatting commit-without-reveal griefers (slashed 50% burn),
//   - Cross-epoch / cross-tier commitment replay,
//   - Empty/truncated checkpoint trace fraud caught by ChallengeProvisionalWinner,
//   - Reserve exhaustion boundary (minting never exceeds MaxSupplyNoets or underflows).
func TestRedTeamProtocolGriefingReplayAndReserveEdgeCases(t *testing.T) {
	policy := protocol.DefaultEdgePolicy()
	policy.SignificanceBatchBytes = 4
	policy.SignificanceMinBatches = 2
	led := protocol.NewLedger()
	griefer := redKey(t, "griefer")
	cheater := redKey(t, "cheater-empty-trace")
	honest := redKey(t, "honest")
	challenger := redKey(t, "challenger")

	for _, kp := range []*ncrypto.KeyPair{griefer, cheater, honest, challenger} {
		led.CreditGenesis(kp.Address, 1_000*protocol.NoetsPerNOE)
	}

	eng, err := protocol.NewEpochEngine(1, policy, led, NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}

	// Cross-epoch replay (epoch 2 commitment submitted in epoch 1) -> rejected
	badEpC, _ := ncrypto.SignCommitment(griefer, policy.Tier.TierID, 2, policy.MinBondNoets, ncrypto.DomainHash("x", []byte("1")))
	if err := eng.SubmitCommitment(badEpC); !errors.Is(err, protocol.ErrEpochMismatch) {
		t.Fatalf("expected ErrEpochMismatch, got %v", err)
	}
	// Cross-tier replay (Desktop commitment submitted in Edge epoch) -> rejected
	badTierC, _ := ncrypto.SignCommitment(griefer, evalvm.TierDesktop().TierID, 1, policy.MinBondNoets, ncrypto.DomainHash("x", []byte("2")))
	if err := eng.SubmitCommitment(badTierC); !errors.Is(err, protocol.ErrTierMismatch) {
		t.Fatalf("expected ErrTierMismatch, got %v", err)
	}

	// Griefer commits and will NEVER reveal
	gCommit, _ := ncrypto.SignCommitment(griefer, policy.Tier.TierID, 1, policy.MinBondNoets, ncrypto.DomainHash("g", []byte("ghost")))
	if err := eng.SubmitCommitment(gCommit); err != nil {
		t.Fatal(err)
	}

	// Cheater commits a weak brain and will submit empty ClaimedSteps + fake Loss=1
	cheatBrain := NewGenesisUniformBrain()
	cheatBrain.Name = "EmptyTraceCheater"
	nCheat := ncrypto.DomainHash("n", []byte("cheat"))
	cCheat := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr: cheater.Address, Tier: policy.Tier.TierID, Epoch: 1,
		ArchHash: cheatBrain.ArchHash(), WeightRoot: cheatBrain.WeightRoot(), Nonce: nCheat,
	})
	scCheat, _ := ncrypto.SignCommitment(cheater, policy.Tier.TierID, 1, policy.MinBondNoets, cCheat)
	if err := eng.SubmitCommitment(scCheat); err != nil {
		t.Fatal(err)
	}

	// Honest commits M1-Bigram
	goodBrain := NewBigramBrain()
	nHonest := ncrypto.DomainHash("n", []byte("honest"))
	cHonest := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr: honest.Address, Tier: policy.Tier.TierID, Epoch: 1,
		ArchHash: goodBrain.ArchHash(), WeightRoot: goodBrain.WeightRoot(), Nonce: nHonest,
	})
	scHonest, _ := ncrypto.SignCommitment(honest, policy.Tier.TierID, 1, policy.MinBondNoets, cHonest)
	if err := eng.SubmitCommitment(scHonest); err != nil {
		t.Fatal(err)
	}

	canary := &evalvm.Exam{Name: "c", Tokens: []uint32{0, 1, 2, 3, 0, 1}}
	full := &evalvm.Exam{Name: "f", Tokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3}}
	if err := eng.FinalizeFutureReality(ncrypto.DomainHash("bh", []byte("rt")), canary, full); err != nil {
		t.Fatal(err)
	}

	cCheatEval, _ := evalvm.Evaluate(cheatBrain, canary, policy.Tier)
	// Cheater sends EMPTY ClaimedSteps and forged ClaimedFullLoss = 1
	revCheat, _ := protocol.SignReveal(cheater, policy.Tier.TierID, 1, cheatBrain, nCheat, cCheatEval.LossInt64, 1, ncrypto.Hash{}, nil)
	if err := eng.SubmitReveal(revCheat); err != nil {
		t.Fatal(err)
	}

	cHonEval, _ := evalvm.Evaluate(goodBrain, canary, policy.Tier)
	fHonEval, _ := evalvm.Evaluate(goodBrain, full, policy.Tier)
	revHon, _ := protocol.SignReveal(honest, policy.Tier.TierID, 1, goodBrain, nHonest, cHonEval.LossInt64, fHonEval.LossInt64, fHonEval.TraceRoot, fHonEval.StepCheckpoints)
	if err := eng.SubmitReveal(revHon); err != nil {
		t.Fatal(err)
	}

	if err := eng.RunCanaryScreening(); err != nil {
		t.Fatal(err)
	}
	if st, _ := eng.CandidateStatus(griefer.Address); st != protocol.StatusNonRevealSlash {
		t.Fatalf("expected griefer slashed for non-reveal, got %s", st)
	}
	if err := eng.RunDeterministicRanking(); err != nil {
		t.Fatal(err)
	}
	chRes, err := eng.ChallengeProvisionalWinner(challenger)
	if err != nil || !chRes.ClaimantDishonest {
		t.Fatalf("expected empty-trace cheater caught by challenge, got res=%+v err=%v", chRes, err)
	}
	sum, err := eng.FinalizeRatchetAndMint()
	if err != nil || !sum.Ratcheted || *sum.WinnerAddr != honest.Address {
		t.Fatalf("expected honest miner promoted & ratcheted, got %+v err=%v", sum, err)
	}
	if err := led.CheckConservation(); err != nil {
		t.Fatal(err)
	}

	// Reserve exhaustion boundary: minting more than RemainingReserve must clamp cleanly to MaxSupplyNoets
	led2 := protocol.NewLedger()
	led2.Mint(honest.Address, protocol.MaxSupplyNoets-5)
	led2.Mint(honest.Address, 1_000_000)
	if led2.TotalMinted() != protocol.MaxSupplyNoets || led2.RemainingReserve() != 0 {
		t.Fatalf("supply cap invariant violated: minted=%d rem=%d", led2.TotalMinted(), led2.RemainingReserve())
	}
	led2.Mint(honest.Address, 1_000_000) // extra mint at 0 reserve is a strict no-op
	if led2.TotalMinted() != protocol.MaxSupplyNoets {
		t.Fatalf("supply cap exceeded on zero reserve!")
	}
}

// TestRedTeamFastLayerWindowDoubleSpendAnd1BitPoisoning drills:
//   - Fast-layer double-spend / nonce replay & out-of-window commit/reveal rejection,
//   - 1-bit weight poisoning rejected by CASStore.PutChunk,
//   - Corrupted / torn-write DiskStore blocks.log rejected cleanly without panic.
func TestRedTeamFastLayerWindowDoubleSpendAnd1BitPoisoning(t *testing.T) {
	proposer := redKey(t, "fl-prop")
	alice := redKey(t, "fl-alice")
	bob := redKey(t, "fl-bob")

	chain, err := ledger.NewChain(
		ledger.DefaultTestnetSchedule(),
		protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()),
		proposer,
		map[ncrypto.Address]uint64{alice.Address: 500 * protocol.NoetsPerNOE},
		NewGenesisUniformBrain(),
	)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Double-spend / nonce replay: submit same nonce 0 twice -> second must fail at block seal or mempool
	tx1, _ := ledger.NewTransferTx(alice, bob.Address, 100*protocol.NoetsPerNOE, 1_000, 0)
	tx2, _ := ledger.NewTransferTx(alice, bob.Address, 450*protocol.NoetsPerNOE, 1_000, 0) // replays nonce 0!
	if err := chain.SubmitTx(tx1); err != nil {
		t.Fatal(err)
	}
	if err := chain.SubmitTx(tx2); !errors.Is(err, ledger.ErrReplacementUnderpriced) {
		t.Fatalf("expected ErrReplacementUnderpriced for same-nonce same-fee replay, got %v", err)
	}
	blk1, err := chain.ProduceBlock(proposer, 1001)
	if err != nil {
		t.Fatal(err)
	}
	if len(blk1.Txs) != 1 || chain.BalanceOf(bob.Address) != 100*protocol.NoetsPerNOE {
		t.Fatalf("double-spend nonce replay was not blocked: txs=%d bobBal=%d", len(blk1.Txs), chain.BalanceOf(bob.Address))
	}

	// 2. Out-of-window Commit after H_commit (Height 3): advance to H_exam (Height 5) and try committing
	for h := int64(2); h <= 5; h++ {
		if _, err := chain.ProduceBlock(proposer, 1000+h); err != nil {
			t.Fatal(err)
		}
	}
	lateC, _ := ncrypto.SignCommitment(alice, evalvm.TierEdge().TierID, 1, protocol.DefaultEdgePolicy().MinBondNoets, ncrypto.DomainHash("late", []byte("1")))
	lateTx, _ := ledger.NewCommitTx(alice, lateC, 1_000, 1)
	_ = chain.SubmitTx(lateTx)
	ep6 := &ledger.BlockExamPayload{
		Name:         "adversarial-test-exam",
		CanaryTokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3},
		FullTokens:   []uint32{0, 1, 2, 3, 1, 2, 3, 0, 2, 3, 0, 1},
	}
	blk6, err := chain.ProduceBlockWithExam(proposer, 1006, ep6)
	if err != nil {
		t.Fatal(err)
	}
	if len(blk6.Txs) != 0 {
		t.Fatalf("out-of-window commit after H_commit must be rejected, got %d txs included", len(blk6.Txs))
	}

	// 3. 1-Bit Weight Poisoning Attack against CASStore.PutChunk
	cas := storage.NewCASStore()
	orig := NewBigramBrain().Weights.Tensors[0]
	trueHash := storage.HashTensorLeaf(0, orig)
	poisoned := evalvm.WeightTensor{Rows: orig.Rows, Cols: orig.Cols, Format: orig.Format, Values: append([]int32(nil), orig.Values...)}
	poisoned.Values[len(poisoned.Values)/2] ^= 1 // flip 1 single bit!
	if err := cas.PutChunk(0, trueHash, poisoned); !errors.Is(err, storage.ErrCorruptedChunk) {
		t.Fatalf("1-bit poisoned tensor MUST fail with ErrCorruptedChunk, got %v", err)
	}

	// 4. Corrupted / torn-write DiskStore blocks.log (huge length prefix 0xFFFFFFFF + truncated frame)
	dir := t.TempDir()
	ds, err := node.OpenDiskStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Write a malicious 0xFFFFFFFF frame length header -> must return error cleanly, ZERO OOM panic!
	if err := os.WriteFile(filepath.Join(dir, "blocks.log"), []byte{0xFF, 0xFF, 0xFF, 0xFF, 0x01, 0x02}, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.LoadBlocks(); err == nil {
		t.Fatalf("expected LoadBlocks to reject corrupted 0xFFFFFFFF frame size")
	}
	// Write a half-written torn frame (length=100, only 5 bytes present)
	if err := os.WriteFile(filepath.Join(dir, "blocks.log"), []byte{0x00, 0x00, 0x00, 0x64, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE}, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.LoadBlocks(); err == nil {
		t.Fatalf("expected LoadBlocks to reject truncated torn-write frame")
	}
}
