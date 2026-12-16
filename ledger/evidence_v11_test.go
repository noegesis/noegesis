package ledger

import (
	"errors"
	"reflect"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/protocol"
)

func v11EvTestKey(t *testing.T, label string) *ncrypto.KeyPair {
	t.Helper()
	seed := ncrypto.DomainHash("noegesis/test/v11-evidence", []byte(label))
	kp, err := ncrypto.KeyPairFromSeed(seed)
	if err != nil {
		t.Fatalf("KeyPairFromSeed(%s): %v", label, err)
	}
	return kp
}

func v11EvFillAddr(b byte) ncrypto.Address {
	var a ncrypto.Address
	for i := range a {
		a[i] = b
	}
	return a
}

func v11EvFillHash(b byte) ncrypto.Hash {
	var h ncrypto.Hash
	for i := range h {
		h[i] = b
	}
	return h
}

func v11MakeGoldenEvidence() *EquivocationEvidence {
	return &EquivocationEvidence{
		GenesisHash:    v11EvFillHash(0x01),
		Height:         10,
		Round:          2,
		RoundB:         2,
		VoteType:       VoteTypeCommit,
		BlockHashA:     v11EvFillHash(0xaa),
		BlockHashB:     v11EvFillHash(0xbb),
		OffenderPubKey: []byte{0xcc, 0xcc, 0xcc, 0xcc},
		VoteA: CommitVote{
			ValidatorAddr: v11EvFillAddr(0xdd),
			Signature:     []byte{0xee, 0xee, 0xee, 0xee},
		},
		VoteB: CommitVote{
			ValidatorAddr: v11EvFillAddr(0xdd),
			Signature:     []byte{0xff, 0xff, 0xff, 0xff},
		},
	}
}

func v11SignEquivocation(t *testing.T, kp *ncrypto.KeyPair, genHash ncrypto.Hash, h uint64, round uint32, vt VoteType, tag string) *EquivocationEvidence {
	t.Helper()
	bhA := ncrypto.DomainHash("v11-ev-blkA", []byte(tag))
	bhB := ncrypto.DomainHash("v11-ev-blkB", []byte(tag))
	va, err := SignBFTVote(kp, genHash, h, round, vt, bhA)
	if err != nil {
		t.Fatalf("SignBFTVote A: %v", err)
	}
	vb, err := SignBFTVote(kp, genHash, h, round, vt, bhB)
	if err != nil {
		t.Fatalf("SignBFTVote B: %v", err)
	}
	return &EquivocationEvidence{
		GenesisHash:    genHash,
		Height:         h,
		Round:          round,
		RoundB:         round,
		VoteType:       vt,
		BlockHashA:     bhA,
		BlockHashB:     bhB,
		OffenderPubKey: kp.PublicKeyBytes(),
		VoteA:          va,
		VoteB:          vb,
	}
}

func v11ProduceBFTBlock(t *testing.T, ch *Chain, keyMap map[ncrypto.Address]*ncrypto.KeyPair, ts int64) *Block {
	t.Helper()
	nextH := ch.Height() + 1
	vs := ch.Validators()
	prop, err := vs.ProposerForRound(nextH, 0, ch.TipHash())
	if err != nil {
		t.Fatalf("ProposerForRound(%d): %v", nextH, err)
	}
	propKP, ok := keyMap[prop.Address]
	if !ok {
		t.Fatalf("missing proposer keypair for %s at height %d", prop.Address.Short(), nextH)
	}
	signers := make([]*ncrypto.KeyPair, 0, len(vs.Validators))
	for _, v := range vs.Validators {
		if kp, ok := keyMap[v.Address]; ok {
			signers = append(signers, kp)
		}
	}
	blk, err := ch.ProduceBFTBlock(propKP, signers, ts)
	if err != nil {
		t.Fatalf("ProduceBFTBlock(%d): %v", nextH, err)
	}
	return blk
}

// TestV11_05_EvidenceHashGoldenAndMerkleRoots verifies (a): exact SPEC-003 §3.6
// golden leaf/root digests plus 0, 2, and 3 entry Merkle roots and order sensitivity.
func TestV11_05_EvidenceHashGoldenAndMerkleRoots(t *testing.T) {
	const (
		wantLeafHex = "3423723361f636b4135296cfc4d4ae15461287d30763b332328c9b88cf9fd43e"
		wantRootHex = "98f0cf0b81d10faf831d3ef0b647697f83ca1b9b1d3ee2256e75ecfd8aca91de"
	)
	ev0 := v11MakeGoldenEvidence()
	if got := ev0.HashV11().Hex(); got != wantLeafHex {
		t.Fatalf("ev0.HashV11() = %s, want %s", got, wantLeafHex)
	}
	if got := ComputeEvidenceRootV11([]*EquivocationEvidence{ev0}).Hex(); got != wantRootHex {
		t.Fatalf("ComputeEvidenceRootV11([ev0]) = %s, want %s", got, wantRootHex)
	}
	if got, want := ComputeEvidenceRootV11(nil), ncrypto.DomainHash(ncrypto.DomainMerkleEmpty); got != want {
		t.Fatalf("ComputeEvidenceRootV11(nil) = %s, want DomainMerkleEmpty %s", got.Hex(), want.Hex())
	}
	if got, want := ComputeEvidenceRootV11([]*EquivocationEvidence{}), ncrypto.DomainHash(ncrypto.DomainMerkleEmpty); got != want {
		t.Fatalf("ComputeEvidenceRootV11([]) = %s, want DomainMerkleEmpty %s", got.Hex(), want.Hex())
	}
	var nilEv *EquivocationEvidence
	if got := nilEv.HashV11(); !got.IsZero() {
		t.Fatalf("nil.HashV11() = %s, want zero hash", got.Hex())
	}

	ev1 := ev0.Clone()
	ev1.Height = 11
	ev2 := ev0.Clone()
	ev2.Height = 12

	r2AB := ComputeEvidenceRootV11([]*EquivocationEvidence{ev0, ev1})
	r2BA := ComputeEvidenceRootV11([]*EquivocationEvidence{ev1, ev0})
	if r2AB == r2BA {
		t.Fatalf("swapping 2 evidence entries produced identical root %s", r2AB.Hex())
	}

	r3ABC := ComputeEvidenceRootV11([]*EquivocationEvidence{ev0, ev1, ev2})
	r3ACB := ComputeEvidenceRootV11([]*EquivocationEvidence{ev0, ev2, ev1})
	if r3ABC == r3ACB {
		t.Fatalf("swapping 3 evidence entries produced identical root %s", r3ABC.Hex())
	}
}

// TestV11_05_EvidenceHashAll12FieldsSensitiveAndStructGuard verifies (b):
// mutating each of the 12 serialized fields individually changes HashV11(),
// mutating VoteB.ValidatorAddr leaves v10 Hash() unchanged while changing v11,
// swapping BlockHashA/BlockHashB changes HashV11(), and struct field counts are locked.
func TestV11_05_EvidenceHashAll12FieldsSensitiveAndStructGuard(t *testing.T) {
	if got := reflect.TypeOf(EquivocationEvidence{}).NumField(); got != 10 {
		t.Fatalf("EquivocationEvidence field count=%d, want 10 (any new field must update HashV11, SPEC-003 §3.6, and this test)", got)
	}
	if got := reflect.TypeOf(CommitVote{}).NumField(); got != 2 {
		t.Fatalf("CommitVote field count=%d, want 2 (any new field must update HashV11, SPEC-003 §3.6, and this test)", got)
	}

	base := v11MakeGoldenEvidence()
	baseV11 := base.HashV11()
	baseV10 := base.Hash()

	mutations := []struct {
		name   string
		mutate func(ev *EquivocationEvidence)
	}{
		{"GenesisHash", func(ev *EquivocationEvidence) { ev.GenesisHash[0] ^= 0x01 }},
		{"Height", func(ev *EquivocationEvidence) { ev.Height++ }},
		{"Round", func(ev *EquivocationEvidence) { ev.Round++ }},
		{"RoundB", func(ev *EquivocationEvidence) { ev.RoundB++ }},
		{"VoteType", func(ev *EquivocationEvidence) { ev.VoteType = VoteTypePrevote }},
		{"BlockHashA", func(ev *EquivocationEvidence) { ev.BlockHashA[0] ^= 0x01 }},
		{"BlockHashB", func(ev *EquivocationEvidence) { ev.BlockHashB[0] ^= 0x01 }},
		{"OffenderPubKey", func(ev *EquivocationEvidence) { ev.OffenderPubKey[0] ^= 0x01 }},
		{"VoteA.ValidatorAddr", func(ev *EquivocationEvidence) { ev.VoteA.ValidatorAddr[0] ^= 0x01 }},
		{"VoteA.Signature", func(ev *EquivocationEvidence) { ev.VoteA.Signature[0] ^= 0x01 }},
		{"VoteB.ValidatorAddr", func(ev *EquivocationEvidence) { ev.VoteB.ValidatorAddr[0] ^= 0x01 }},
		{"VoteB.Signature", func(ev *EquivocationEvidence) { ev.VoteB.Signature[0] ^= 0x01 }},
	}

	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			mut := base.Clone()
			tc.mutate(mut)
			gotV11 := mut.HashV11()
			if gotV11 == baseV11 {
				t.Fatalf("mutating %s did not change HashV11() (%s)", tc.name, gotV11.Hex())
			}
		})
	}

	// Specifically verify the historical v10 bug: mutating VoteB.ValidatorAddr
	// leaves v10 Hash() unchanged while changing v11 HashV11().
	mutVoteBAddr := base.Clone()
	mutVoteBAddr.VoteB.ValidatorAddr[0] ^= 0x01
	if mutVoteBAddr.Hash() != baseV10 {
		t.Fatalf("v10 Hash() unexpectedly changed on VoteB.ValidatorAddr mutation (v10 behavior must remain untouched)")
	}
	if mutVoteBAddr.HashV11() == baseV11 {
		t.Fatalf("v11 HashV11() failed to change on VoteB.ValidatorAddr mutation")
	}

	// Swapping BlockHashA and BlockHashB MUST change HashV11().
	swapped := base.Clone()
	swapped.BlockHashA, swapped.BlockHashB = swapped.BlockHashB, swapped.BlockHashA
	if swapped.HashV11() == baseV11 {
		t.Fatalf("swapping BlockHashA and BlockHashB produced identical HashV11() %s", baseV11.Hex())
	}
}

// TestV11_05_VoteAddressSignaturePubKeyTampering verifies (c): mutating
// VoteA.ValidatorAddr, VoteB.ValidatorAddr, VoteA.Signature, VoteB.Signature,
// or OffenderPubKey is rejected with the exact sentinel error and expected verify count.
func TestV11_05_VoteAddressSignaturePubKeyTampering(t *testing.T) {
	kps := []*ncrypto.KeyPair{
		v11EvTestKey(t, "tamper-v0"),
		v11EvTestKey(t, "tamper-v1"),
		v11EvTestKey(t, "tamper-v2"),
		v11EvTestKey(t, "tamper-v3"),
	}
	vals := make([]Validator, len(kps))
	alloc := make(map[ncrypto.Address]uint64, len(kps))
	keyMap := make(map[ncrypto.Address]*ncrypto.KeyPair, len(kps))
	for i, kp := range kps {
		vals[i] = Validator{Address: kp.Address, PubKey: kp.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE}
		alloc[kp.Address] = 1_000 * protocol.NoetsPerNOE
		keyMap[kp.Address] = kp
	}
	vs, err := NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := NewChainWithCommittee(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), kps[0], alloc, testfixtures.NewBigramBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	v11ProduceBFTBlock(t, ch, keyMap, ch.Tip().Header.TimestampUnix+10)

	validEv := v11SignEquivocation(t, kps[3], ch.GenesisHash(), 1, 2, VoteTypeCommit, "tamper-base")

	var validCalls int
	if err := ch.validateEvidenceV11Counted(validEv, EvidenceValidatePool, 0, &validCalls); err != nil {
		t.Fatalf("baseline valid evidence failed: %v", err)
	}
	if validCalls != 2 {
		t.Fatalf("baseline valid evidence verifyCalls=%d, want 2", validCalls)
	}

	cases := []struct {
		name      string
		mutate    func(ev *EquivocationEvidence)
		wantErr   error
		wantCalls int
	}{
		{
			name:      "tamper_VoteA_ValidatorAddr",
			mutate:    func(ev *EquivocationEvidence) { ev.VoteA.ValidatorAddr[0] ^= 0x01 },
			wantErr:   ErrInvalidEvidence,
			wantCalls: 0,
		},
		{
			name:      "tamper_VoteB_ValidatorAddr",
			mutate:    func(ev *EquivocationEvidence) { ev.VoteB.ValidatorAddr[0] ^= 0x01 },
			wantErr:   ErrInvalidEvidence,
			wantCalls: 0,
		},
		{
			name:      "tamper_OffenderPubKey",
			mutate:    func(ev *EquivocationEvidence) { ev.OffenderPubKey = kps[1].PublicKeyBytes() },
			wantErr:   ErrInvalidEvidence,
			wantCalls: 0,
		},
		{
			name:      "tamper_VoteA_Signature",
			mutate:    func(ev *EquivocationEvidence) { ev.VoteA.Signature[0] ^= 0x01 },
			wantErr:   ErrInvalidEvidence,
			wantCalls: 1,
		},
		{
			name:      "tamper_VoteB_Signature",
			mutate:    func(ev *EquivocationEvidence) { ev.VoteB.Signature[0] ^= 0x01 },
			wantErr:   ErrInvalidEvidence,
			wantCalls: 2,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mut := validEv.Clone()
			tc.mutate(mut)
			for _, mode := range []EvidenceValidationModeV11{EvidenceValidatePool, EvidenceValidateBlock} {
				var calls int
				err := ch.validateEvidenceV11Counted(mut, mode, ch.Height()+1, &calls)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("mode=%d: got err=%v, want %v", mode, err, tc.wantErr)
				}
				if calls != tc.wantCalls {
					t.Fatalf("mode=%d: verifyCalls=%d, want %d", mode, calls, tc.wantCalls)
				}
			}
		})
	}
}

// TestV11_05_ExpirationAndHeightBounds verifies (d) across both pool and block
// execution modes: age == EpochDuration-1 accepted, age == EpochDuration rejected,
// Height == 0 rejected, pool tip+1 accepted / tip+2 rejected, block H accepted / H+1 rejected.
func TestV11_05_ExpirationAndHeightBounds(t *testing.T) {
	kps := []*ncrypto.KeyPair{
		v11EvTestKey(t, "bounds-v0"),
		v11EvTestKey(t, "bounds-v1"),
		v11EvTestKey(t, "bounds-v2"),
		v11EvTestKey(t, "bounds-v3"),
	}
	vals := make([]Validator, len(kps))
	alloc := make(map[ncrypto.Address]uint64, len(kps))
	keyMap := make(map[ncrypto.Address]*ncrypto.KeyPair, len(kps))
	for i, kp := range kps {
		vals[i] = Validator{Address: kp.Address, PubKey: kp.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE}
		alloc[kp.Address] = 1_000 * protocol.NoetsPerNOE
		keyMap[kp.Address] = kp
	}
	vs, err := NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	sched := DefaultTestnetSchedule() // EpochDuration = 10
	epDur := sched.EpochDuration()
	ch, err := NewChainWithCommittee(sched, protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), kps[0], alloc, testfixtures.NewBigramBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}

	ts := ch.Tip().Header.TimestampUnix
	// Advance to tip = epDur + 2 = 12 so currentHeight = tip + 1 = 13.
	for i := uint64(0); i < epDur+2; i++ {
		ts += 10
		v11ProduceBFTBlock(t, ch, keyMap, ts)
	}
	tip := ch.Height() // 12
	nextH := tip + 1   // 13
	gen := ch.GenesisHash()

	// Height == 0 rejected in both modes.
	evH0 := v11SignEquivocation(t, kps[3], gen, 0, 0, VoteTypeCommit, "h0")
	if err := ch.ValidateEvidenceV11(evH0, EvidenceValidatePool, 0); !errors.Is(err, ErrInvalidEvidence) {
		t.Fatalf("pool Height=0: got %v, want ErrInvalidEvidence", err)
	}
	if err := ch.ValidateEvidenceV11(evH0, EvidenceValidateBlock, nextH); !errors.Is(err, ErrInvalidEvidence) {
		t.Fatalf("block Height=0: got %v, want ErrInvalidEvidence", err)
	}

	// Exact age == EpochDuration-1 (nextH - (epDur-1) = 4) ACCEPTED in both modes.
	oldestValidH := nextH - (epDur - 1)
	evOldestValid := v11SignEquivocation(t, kps[3], gen, oldestValidH, 0, VoteTypePrevote, "oldest-valid")
	if err := ch.ValidateEvidenceV11(evOldestValid, EvidenceValidatePool, 0); err != nil {
		t.Fatalf("pool age=EpochDuration-1 (h=%d at nextH=%d): unexpected err: %v", oldestValidH, nextH, err)
	}
	if err := ch.ValidateEvidenceV11(evOldestValid, EvidenceValidateBlock, nextH); err != nil {
		t.Fatalf("block age=EpochDuration-1 (h=%d at blockH=%d): unexpected err: %v", oldestValidH, nextH, err)
	}

	// Exact age == EpochDuration (nextH - epDur = 3) REJECTED in both modes.
	exactExpiredH := nextH - epDur
	evExpired := v11SignEquivocation(t, kps[3], gen, exactExpiredH, 0, VoteTypePrevote, "exact-expired")
	if err := ch.ValidateEvidenceV11(evExpired, EvidenceValidatePool, 0); !errors.Is(err, ErrStaleEvidence) {
		t.Fatalf("pool age=EpochDuration (h=%d at nextH=%d): got %v, want ErrStaleEvidence", exactExpiredH, nextH, err)
	}
	if err := ch.ValidateEvidenceV11(evExpired, EvidenceValidateBlock, nextH); !errors.Is(err, ErrStaleEvidence) {
		t.Fatalf("block age=EpochDuration (h=%d at blockH=%d): got %v, want ErrStaleEvidence", exactExpiredH, nextH, err)
	}

	// Pool upper bound: tip+1 accepted, tip+2 rejected.
	evTipPlus1 := v11SignEquivocation(t, kps[3], gen, tip+1, 0, VoteTypeCommit, "tip+1")
	if err := ch.ValidateEvidenceV11(evTipPlus1, EvidenceValidatePool, 0); err != nil {
		t.Fatalf("pool Height=tip+1 (%d): unexpected err: %v", tip+1, err)
	}
	evTipPlus2 := v11SignEquivocation(t, kps[3], gen, tip+2, 0, VoteTypeCommit, "tip+2")
	if err := ch.ValidateEvidenceV11(evTipPlus2, EvidenceValidatePool, 0); !errors.Is(err, ErrStaleEvidence) {
		t.Fatalf("pool Height=tip+2 (%d): got %v, want ErrStaleEvidence", tip+2, err)
	}

	// Block execution upper bound: blockHeight accepted, blockHeight+1 rejected.
	if err := ch.ValidateEvidenceV11(evTipPlus1, EvidenceValidateBlock, nextH); err != nil {
		t.Fatalf("block Height=blockHeight (%d): unexpected err: %v", nextH, err)
	}
	if err := ch.ValidateEvidenceV11(evTipPlus2, EvidenceValidateBlock, nextH); !errors.Is(err, ErrStaleEvidence) {
		t.Fatalf("block Height=blockHeight+1 (%d > %d): got %v, want ErrStaleEvidence", tip+2, nextH, err)
	}
	// Also check block execution at an already-committed blockHeight == tip:
	// Height == tip accepted, Height == tip+1 rejected.
	evAtTip := v11SignEquivocation(t, kps[3], gen, tip, 0, VoteTypeCommit, "at-tip")
	if err := ch.ValidateEvidenceV11(evAtTip, EvidenceValidateBlock, tip); err != nil {
		t.Fatalf("block Height=tip (%d at blockH=%d): unexpected err: %v", tip, tip, err)
	}
	if err := ch.ValidateEvidenceV11(evTipPlus1, EvidenceValidateBlock, tip); !errors.Is(err, ErrStaleEvidence) {
		t.Fatalf("block Height=tip+1 (%d at blockH=%d): got %v, want ErrStaleEvidence", tip+1, tip, err)
	}
}

// TestV11_05_HistoricalCommitteeRotationAndRetentionBoundary verifies (e) & #3:
// real dynamic-BFT committee rotation (validator leaves + new validator joins),
// same-address/different-pubkey rejection at Step 5, and oldest-valid-height
// retention across pruning.
func TestV11_05_HistoricalCommitteeRotationAndRetentionBoundary(t *testing.T) {
	v0 := v11EvTestKey(t, "rot-v0")
	v1 := v11EvTestKey(t, "rot-v1")
	v2 := v11EvTestKey(t, "rot-v2")
	vDeparting := v11EvTestKey(t, "rot-departing")
	vLateJoiner := v11EvTestKey(t, "rot-latejoiner")

	alloc := map[ncrypto.Address]uint64{
		v0.Address:          5_000 * protocol.NoetsPerNOE,
		v1.Address:          5_000 * protocol.NoetsPerNOE,
		v2.Address:          5_000 * protocol.NoetsPerNOE,
		vDeparting.Address:  5_000 * protocol.NoetsPerNOE,
		vLateJoiner.Address: 5_000 * protocol.NoetsPerNOE,
	}
	initVals := []Validator{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
		{Address: v1.Address, PubKey: v1.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
		{Address: v2.Address, PubKey: v2.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
	}
	vs0, err := NewValidatorSet(initVals)
	if err != nil {
		t.Fatal(err)
	}
	sched := DefaultTestnetSchedule() // EpochDuration = 10
	epDur := sched.EpochDuration()
	ch, err := NewChainWithCommittee(sched, protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), v0, alloc, testfixtures.NewBigramBrain(), vs0)
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.EnableDynamicStakedBFT(); err != nil {
		t.Fatal(err)
	}
	keyMap := map[ncrypto.Address]*ncrypto.KeyPair{
		v0.Address:          v0,
		v1.Address:          v1,
		v2.Address:          v2,
		vDeparting.Address:  vDeparting,
		vLateJoiner.Address: vLateJoiner,
	}

	ts := ch.Tip().Header.TimestampUnix
	// Height 1: vDeparting stakes 100 NOE (enters committee at height 3 via H+2).
	depStakeTx, err := NewValidatorStakeTx(vDeparting, 100*protocol.NoetsPerNOE, 1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.SubmitTx(depStakeTx); err != nil {
		t.Fatalf("SubmitTx(vDeparting stake): %v", err)
	}
	ts += 10
	v11ProduceBFTBlock(t, ch, keyMap, ts) // height 1

	// Height 2: plain block (vDeparting enters at height 3).
	ts += 10
	v11ProduceBFTBlock(t, ch, keyMap, ts) // height 2

	// Height 3: vDeparting is now active in V_3 and unstakes all 100 NOE.
	// Due to CometBFT H+2 delay:
	//   - Heights 3 and 4 have vDeparting in the committee; height 5+ do NOT.
	//   - UnlockHeight = 3 + EpochDuration(10) = 13.
	if !ch.Validators().HasValidator(vDeparting.Address) {
		t.Fatalf("expected vDeparting active at height 3")
	}
	unstakeTx, err := NewValidatorUnstakeTx(vDeparting, 100*protocol.NoetsPerNOE, 1000, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.SubmitTx(unstakeTx); err != nil {
		t.Fatalf("SubmitTx(unstake): %v", err)
	}
	ts += 10
	v11ProduceBFTBlock(t, ch, keyMap, ts) // height 3

	// Height 4: vDeparting is still active in V_4; vLateJoiner stakes 100 NOE
	// (enters committee at height 6 via H+2, so absent at height 4).
	stakeTx, err := NewValidatorStakeTx(vLateJoiner, 100*protocol.NoetsPerNOE, 1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.SubmitTx(stakeTx); err != nil {
		t.Fatalf("SubmitTx(stake): %v", err)
	}
	ts += 10
	v11ProduceBFTBlock(t, ch, keyMap, ts) // height 4

	// Advance to tip = 12 (nextH = 13):
	//   - Current active committee (V_13) contains vLateJoiner and does NOT contain vDeparting!
	//   - Oldest unexpired height at currentHeight=13 is 13 - (10-1) = 4!
	//   - Height 4 had vDeparting and did NOT have vLateJoiner!
	for ch.Height() < epDur+2 {
		ts += 10
		v11ProduceBFTBlock(t, ch, keyMap, ts)
	}
	if ch.Validators().HasValidator(vDeparting.Address) {
		t.Fatalf("expected vDeparting removed from current committee at tip=%d", ch.Height())
	}
	if !ch.Validators().HasValidator(vLateJoiner.Address) {
		t.Fatalf("expected vLateJoiner active in current committee at tip=%d", ch.Height())
	}

	gen := ch.GenesisHash()
	oldestH := (ch.Height() + 1) - (epDur - 1) // 13 - 9 = 4
	if oldestH != 4 {
		t.Fatalf("expected oldestH=4, got %d", oldestH)
	}

	// Verify retention invariant: every height in [tip-epDur+1, tip] is retained in validatorSetAtHeight.
	for h := ch.Height() - epDur + 1; h <= ch.Height(); h++ {
		if ch.validatorSetAtHeightV11(h) == nil {
			t.Fatalf("historical ValidatorSet missing at retained height %d (tip=%d, epDur=%d)", h, ch.Height(), epDur)
		}
	}

	// 1) Departed validator WAS in committee at oldestH=4 -> MUST be accepted in both modes.
	evDepartingH4 := v11SignEquivocation(t, vDeparting, gen, oldestH, 1, VoteTypeCommit, "departed-h4")
	if err := ch.ValidateEvidenceV11(evDepartingH4, EvidenceValidatePool, 0); err != nil {
		t.Fatalf("departed validator at oldest valid historical height %d failed pool check: %v", oldestH, err)
	}
	if err := ch.ValidateEvidenceV11(evDepartingH4, EvidenceValidateBlock, ch.Height()+1); err != nil {
		t.Fatalf("departed validator at oldest valid historical height %d failed block check: %v", oldestH, err)
	}

	// 2) Late joiner is in CURRENT committee V_13, but was NOT in committee at oldestH=4 -> MUST be rejected.
	evLateH4 := v11SignEquivocation(t, vLateJoiner, gen, oldestH, 1, VoteTypeCommit, "late-h4")
	if err := ch.ValidateEvidenceV11(evLateH4, EvidenceValidatePool, 0); !errors.Is(err, ErrUnknownValidator) {
		t.Fatalf("late joiner at pre-join height %d: got %v, want ErrUnknownValidator", oldestH, err)
	}
	if err := ch.ValidateEvidenceV11(evLateH4, EvidenceValidateBlock, ch.Height()+1); !errors.Is(err, ErrUnknownValidator) {
		t.Fatalf("late joiner at pre-join height %d (block): got %v, want ErrUnknownValidator", oldestH, err)
	}

	// 3) Same address, DIFFERENT pubkey stored in ValidatorSetAtHeight[h]:
	//    evDepartingH4 is genuinely signed by vDeparting (so Step 3 and Step 6 would BOTH pass),
	//    making Step 5's bytes.Equal(vsAtH.PubKey, ev.OffenderPubKey) the sole guard!
	origVS := ch.validatorSetAtHeight[oldestH]
	mutVS := origVS.Clone()
	entry := mutVS.byAddr[vDeparting.Address]
	entry.PubKey = append([]byte(nil), entry.PubKey...)
	entry.PubKey[0] ^= 0xff
	mutVS.byAddr[vDeparting.Address] = entry
	for i := range mutVS.Validators {
		if mutVS.Validators[i].Address == vDeparting.Address {
			mutVS.Validators[i].PubKey = entry.PubKey
		}
	}
	ch.validatorSetAtHeight[oldestH] = mutVS
	var pkCalls int
	err = ch.validateEvidenceV11Counted(evDepartingH4, EvidenceValidatePool, 0, &pkCalls)
	ch.validatorSetAtHeight[oldestH] = origVS // restore
	if !errors.Is(err, ErrUnknownValidator) {
		t.Fatalf("same address with mismatched historical pubkey: got %v, want ErrUnknownValidator", err)
	}
	if pkCalls != 0 {
		t.Fatalf("same address with mismatched historical pubkey ran %d sig checks, want 0", pkCalls)
	}

	// 4) Advance one more block (tip=13): vDeparting's unbonding entry unlocks at
	//    UnlockHeight = 3 + EpochDuration(10) = 13! Now vDeparting has BOTH:
	//      - active stake == 0
	//      - unbonding stake == 0
	//    At blockHeight=13, evDepartingH4 (height 4) has age 9 == EpochDuration-1
	//    and MUST STILL PASS v11 validation!
	ts += 10
	v11ProduceBFTBlock(t, ch, keyMap, ts) // height 13: unbonding unlocks at height 13!
	if got := ch.validatorStakes[vDeparting.Address]; got != 0 {
		t.Fatalf("expected vDeparting active stake=0 at height 13, got %d", got)
	}
	for _, u := range ch.unbondingQueue {
		if u.Validator == vDeparting.Address {
			t.Fatalf("expected vDeparting unbonding queue empty at height 13, found %+v", u)
		}
	}
	if err := ch.ValidateEvidenceV11(evDepartingH4, EvidenceValidateBlock, ch.Height()); err != nil {
		t.Fatalf("fully unbonded (0 active, 0 unbonding) departed validator at oldest valid height %d (blockH=%d) failed v11 check: %v", oldestH, ch.Height(), err)
	}
}

// TestV11_05_CheapChecksRunBeforeSignatureVerification verifies (f):
// every failure in checks 1–5 executes ZERO ML-DSA-65 verifications even with
// garbage signatures; valid evidence executes EXACTLY 2 verifications.
func TestV11_05_CheapChecksRunBeforeSignatureVerification(t *testing.T) {
	kps := []*ncrypto.KeyPair{
		v11EvTestKey(t, "cheap-v0"),
		v11EvTestKey(t, "cheap-v1"),
		v11EvTestKey(t, "cheap-v2"),
		v11EvTestKey(t, "cheap-v3"),
	}
	outsider := v11EvTestKey(t, "cheap-outsider")
	vals := make([]Validator, len(kps))
	alloc := make(map[ncrypto.Address]uint64, len(kps))
	keyMap := make(map[ncrypto.Address]*ncrypto.KeyPair, len(kps))
	for i, kp := range kps {
		vals[i] = Validator{Address: kp.Address, PubKey: kp.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE}
		alloc[kp.Address] = 1_000 * protocol.NoetsPerNOE
		keyMap[kp.Address] = kp
	}
	vs, err := NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	sched := DefaultTestnetSchedule() // EpochDuration = 10
	ch, err := NewChainWithCommittee(sched, protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), kps[0], alloc, testfixtures.NewBigramBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	ts := ch.Tip().Header.TimestampUnix
	for i := 0; i < 12; i++ {
		ts += 10
		v11ProduceBFTBlock(t, ch, keyMap, ts)
	}
	gen := ch.GenesisHash()
	tip := ch.Height() // 12, nextH = 13

	mkGarbage := func(kp *ncrypto.KeyPair, h uint64) *EquivocationEvidence {
		return &EquivocationEvidence{
			GenesisHash:    gen,
			Height:         h,
			Round:          1,
			RoundB:         1,
			VoteType:       VoteTypeCommit,
			BlockHashA:     v11EvFillHash(0x11),
			BlockHashB:     v11EvFillHash(0x22),
			OffenderPubKey: kp.PublicKeyBytes(),
			VoteA:          CommitVote{ValidatorAddr: kp.Address, Signature: []byte("garbage-sig-A")},
			VoteB:          CommitVote{ValidatorAddr: kp.Address, Signature: []byte("garbage-sig-B")},
		}
	}

	cheapFailures := []struct {
		name    string
		build   func() *EquivocationEvidence
		wantErr error
	}{
		{
			name: "1_wrong_genesis_hash",
			build: func() *EquivocationEvidence {
				ev := mkGarbage(kps[3], tip)
				ev.GenesisHash[0] ^= 0xff
				return ev
			},
			wantErr: ErrInvalidEvidence,
		},
		{
			name: "2a_height_zero",
			build: func() *EquivocationEvidence {
				return mkGarbage(kps[3], 0)
			},
			wantErr: ErrInvalidEvidence,
		},
		{
			name: "2b_future_height",
			build: func() *EquivocationEvidence {
				return mkGarbage(kps[3], tip+2)
			},
			wantErr: ErrStaleEvidence,
		},
		{
			name: "2c_expired_height",
			build: func() *EquivocationEvidence {
				return mkGarbage(kps[3], 3) // age = 13 - 3 = 10 == EpochDuration
			},
			wantErr: ErrStaleEvidence,
		},
		{
			name: "3a_roundB_mismatch",
			build: func() *EquivocationEvidence {
				ev := mkGarbage(kps[3], tip)
				ev.RoundB = 0
				return ev
			},
			wantErr: ErrInvalidEvidence,
		},
		{
			name: "3b_round_exceeds_max",
			build: func() *EquivocationEvidence {
				ev := mkGarbage(kps[3], tip)
				ev.Round = MaxBFTRound + 1
				ev.RoundB = MaxBFTRound + 1
				return ev
			},
			wantErr: ErrInvalidEvidence,
		},
		{
			name: "3c_same_block_hash",
			build: func() *EquivocationEvidence {
				ev := mkGarbage(kps[3], tip)
				ev.BlockHashB = ev.BlockHashA
				return ev
			},
			wantErr: ErrInvalidEvidence,
		},
		{
			name: "3d_vote_addr_mismatch",
			build: func() *EquivocationEvidence {
				ev := mkGarbage(kps[3], tip)
				ev.VoteB.ValidatorAddr = kps[2].Address
				return ev
			},
			wantErr: ErrInvalidEvidence,
		},
		{
			name: "3e_pubkey_addr_mismatch",
			build: func() *EquivocationEvidence {
				ev := mkGarbage(kps[3], tip)
				ev.OffenderPubKey = kps[2].PublicKeyBytes()
				return ev
			},
			wantErr: ErrInvalidEvidence,
		},
		{
			name: "4a_vote_type_zero",
			build: func() *EquivocationEvidence {
				ev := mkGarbage(kps[3], tip)
				ev.VoteType = 0
				return ev
			},
			wantErr: ErrInvalidEvidence,
		},
		{
			name: "4b_vote_type_three",
			build: func() *EquivocationEvidence {
				ev := mkGarbage(kps[3], tip)
				ev.VoteType = 3
				return ev
			},
			wantErr: ErrInvalidEvidence,
		},
		{
			name: "5_non_committee_member",
			build: func() *EquivocationEvidence {
				return mkGarbage(outsider, tip)
			},
			wantErr: ErrUnknownValidator,
		},
	}

	for _, tc := range cheapFailures {
		t.Run(tc.name, func(t *testing.T) {
			ev := tc.build()
			var calls int
			err := ch.validateEvidenceV11Counted(ev, EvidenceValidatePool, 0, &calls)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("%s: got err=%v, want %v", tc.name, err, tc.wantErr)
			}
			if calls != 0 {
				t.Fatalf("%s: ML-DSA-65 verify called %d times before cheap check failed, want 0", tc.name, calls)
			}
		})
	}

	// Valid evidence passes all 7 checks with EXACTLY 2 ML-DSA-65 verifications.
	validEv := v11SignEquivocation(t, kps[3], gen, tip, 1, VoteTypeCommit, "cheap-valid")
	var validCalls int
	if err := ch.validateEvidenceV11Counted(validEv, EvidenceValidatePool, 0, &validCalls); err != nil {
		t.Fatalf("valid evidence failed: %v", err)
	}
	if validCalls != 2 {
		t.Fatalf("valid evidence verifyCalls=%d, want 2", validCalls)
	}
}

// TestV11_05_RoundBAliasMaxRoundAndVoteType verifies (g):
// RoundB == 0 with Round > 0 is rejected by v11 while still accepted by v10;
// Round == MaxBFTRound + 1 and VoteType in {0, 3} are rejected by v11.
func TestV11_05_RoundBAliasMaxRoundAndVoteType(t *testing.T) {
	kps := []*ncrypto.KeyPair{
		v11EvTestKey(t, "rb-v0"),
		v11EvTestKey(t, "rb-v1"),
		v11EvTestKey(t, "rb-v2"),
		v11EvTestKey(t, "rb-v3"),
	}
	vals := make([]Validator, len(kps))
	alloc := make(map[ncrypto.Address]uint64, len(kps))
	keyMap := make(map[ncrypto.Address]*ncrypto.KeyPair, len(kps))
	for i, kp := range kps {
		vals[i] = Validator{Address: kp.Address, PubKey: kp.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE}
		alloc[kp.Address] = 1_000 * protocol.NoetsPerNOE
		keyMap[kp.Address] = kp
	}
	vs, err := NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := NewChainWithCommittee(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), kps[0], alloc, testfixtures.NewBigramBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	v11ProduceBFTBlock(t, ch, keyMap, ch.Tip().Header.TimestampUnix+10)

	evAlias := v11SignEquivocation(t, kps[3], ch.GenesisHash(), 1, 3, VoteTypeCommit, "roundb-alias")
	evAlias.RoundB = 0

	// v10 MUST still accept the RoundB==0 alias (unchanged v10 behavior).
	if err := VerifyEquivocationEvidence(evAlias); err != nil {
		t.Fatalf("v10 VerifyEquivocationEvidence unexpectedly rejected RoundB==0 alias: %v", err)
	}
	// v11 MUST reject the RoundB==0 alias with 0 sig verifications.
	var aliasCalls int
	if err := ch.validateEvidenceV11Counted(evAlias, EvidenceValidatePool, 0, &aliasCalls); !errors.Is(err, ErrInvalidEvidence) {
		t.Fatalf("v11 accepted RoundB==0 alias (Round=3): got %v, want ErrInvalidEvidence", err)
	}
	if aliasCalls != 0 {
		t.Fatalf("v11 RoundB==0 alias ran %d sig checks, want 0", aliasCalls)
	}

	// Round == MaxBFTRound + 1 rejected by v11.
	evOverRound := v11SignEquivocation(t, kps[3], ch.GenesisHash(), 1, MaxBFTRound+1, VoteTypeCommit, "over-round")
	var overCalls int
	if err := ch.validateEvidenceV11Counted(evOverRound, EvidenceValidatePool, 0, &overCalls); !errors.Is(err, ErrInvalidEvidence) {
		t.Fatalf("v11 Round=MaxBFTRound+1: got %v, want ErrInvalidEvidence", err)
	}
	if overCalls != 0 {
		t.Fatalf("v11 Round=MaxBFTRound+1 ran %d sig checks, want 0", overCalls)
	}

	// VoteType 0 and 3 rejected by v11.
	for _, badVT := range []VoteType{0, 3} {
		evBadVT := v11SignEquivocation(t, kps[3], ch.GenesisHash(), 1, 0, VoteTypeCommit, "bad-vt")
		evBadVT.VoteType = badVT
		var vtCalls int
		if err := ch.validateEvidenceV11Counted(evBadVT, EvidenceValidatePool, 0, &vtCalls); !errors.Is(err, ErrInvalidEvidence) {
			t.Fatalf("v11 VoteType=%d: got %v, want ErrInvalidEvidence", badVT, err)
		}
		if vtCalls != 0 {
			t.Fatalf("v11 VoteType=%d ran %d sig checks, want 0", badVT, vtCalls)
		}
	}
}

// TestV11_05_StakeIndependentValidityAndDuplicateDetection verifies (h):
// offender with 0 active stake (static genesis committee OR fully unbonded)
// still passes v11 validation, while v10 SubmitEvidence keeps ErrNothingToSlash;
// duplicate (Offender, Height) in SlashedEquivocations returns ErrDuplicateEvidence.
func TestV11_05_StakeIndependentValidityAndDuplicateDetection(t *testing.T) {
	kps := []*ncrypto.KeyPair{
		v11EvTestKey(t, "stake-v0"),
		v11EvTestKey(t, "stake-v1"),
		v11EvTestKey(t, "stake-v2"),
		v11EvTestKey(t, "stake-v3"),
	}
	vals := make([]Validator, len(kps))
	alloc := make(map[ncrypto.Address]uint64, len(kps))
	keyMap := make(map[ncrypto.Address]*ncrypto.KeyPair, len(kps))
	for i, kp := range kps {
		vals[i] = Validator{Address: kp.Address, PubKey: kp.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE}
		alloc[kp.Address] = 5_000 * protocol.NoetsPerNOE
		keyMap[kp.Address] = kp
	}
	vs, err := NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := NewChainWithCommittee(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), kps[0], alloc, testfixtures.NewBigramBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.EnableDynamicStakedBFT(); err != nil {
		t.Fatal(err)
	}

	// Height 1: kps[3] stakes dynamically, then unstakes at height 3 so it is
	// active in V_3/V_4 and fully unbonded (0 active + 0 unbonding) by height 13.
	vsInit, err := NewValidatorSet(vals[:3])
	if err != nil {
		t.Fatal(err)
	}
	ch, err = NewChainWithCommittee(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), kps[0], alloc, testfixtures.NewBigramBrain(), vsInit)
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.EnableDynamicStakedBFT(); err != nil {
		t.Fatal(err)
	}
	ts := ch.Tip().Header.TimestampUnix
	stakeTx, err := NewValidatorStakeTx(kps[3], 100*protocol.NoetsPerNOE, 1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.SubmitTx(stakeTx); err != nil {
		t.Fatal(err)
	}
	ts += 10
	v11ProduceBFTBlock(t, ch, keyMap, ts) // height 1
	ts += 10
	v11ProduceBFTBlock(t, ch, keyMap, ts) // height 2

	// Height 3: kps[3] is active in V_3 and unstakes all 100 NOE (UnlockHeight = 13).
	unstakeTx, err := NewValidatorUnstakeTx(kps[3], 100*protocol.NoetsPerNOE, 1000, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.SubmitTx(unstakeTx); err != nil {
		t.Fatal(err)
	}
	ts += 10
	v11ProduceBFTBlock(t, ch, keyMap, ts) // height 3

	// Height 4: kps[3] is STILL in V_4 (CometBFT H+2 delay), so equivocation at
	// height 4 is valid. Advance to height 13 so UnlockHeight == 13 matures and
	// kps[3] has activeStake == 0 AND unbondingQueue == 0!
	for ch.Height() < 13 {
		ts += 10
		v11ProduceBFTBlock(t, ch, keyMap, ts)
	}
	if ch.validatorStakes[kps[3].Address] != 0 {
		t.Fatalf("expected kps[3] active stake == 0 at height 13")
	}
	for _, u := range ch.unbondingQueue {
		if u.Validator == kps[3].Address {
			t.Fatalf("expected kps[3] unbonding stake == 0 at height 13, found %+v", u)
		}
	}

	// Evidence at height 4, evaluated at blockHeight == 13 (age = 9 == EpochDuration - 1):
	// BOTH active stake and unbonding stake are 0!
	evZeroStake := v11SignEquivocation(t, kps[3], ch.GenesisHash(), 4, 0, VoteTypeCommit, "zero-stake-h4")
	if err := ch.ValidateEvidenceV11(evZeroStake, EvidenceValidateBlock, 13); err != nil {
		t.Fatalf("v11 must accept valid evidence when offender has 0 active and 0 unbonding stake: %v", err)
	}

	// Also verify in pool mode with 0 active stake (static committee mode, where
	// genesis committee members hold 0 validatorStakes and 0 unbondingQueue):
	chStatic, err := NewChainWithCommittee(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), kps[0], alloc, testfixtures.NewBigramBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	v11ProduceBFTBlock(t, chStatic, keyMap, chStatic.Tip().Header.TimestampUnix+10)
	if chStatic.validatorStakes[kps[3].Address] != 0 {
		t.Fatalf("expected static committee member to have 0 validatorStake")
	}
	evStaticZero := v11SignEquivocation(t, kps[3], chStatic.GenesisHash(), 1, 0, VoteTypeCommit, "static-zero-h1")
	if err := chStatic.ValidateEvidenceV11(evStaticZero, EvidenceValidatePool, 0); err != nil {
		t.Fatalf("v11 pool mode must accept valid evidence for 0-stake genesis validator: %v", err)
	}
	if err := chStatic.ValidateEvidenceV11(evStaticZero, EvidenceValidateBlock, 2); err != nil {
		t.Fatalf("v11 block mode must accept valid evidence for 0-stake genesis validator: %v", err)
	}

	// Confirm v10 SubmitEvidence still returns ErrNothingToSlash on a dynamic
	// chain when offender has 0 active & 0 unbonding stake (v10 behavior unchanged).
	// Construct a dynamic chain where kps[3] was removed with 0 stake at height 11
	// and check height 2 at tip=10 (Wait: at tip=10 nextH=11, height 2 has age 9,
	// and unbonding unlocks at 11; let's check at height 11 with a zeroed stake
	// dynamic chain at height 10).
	chDynZero, err := NewChainWithCommittee(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), kps[0], alloc, testfixtures.NewBigramBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	if err := chDynZero.EnableDynamicStakedBFT(); err != nil {
		t.Fatal(err)
	}
	// Height 1: kps[3] unstakes; height 2: kps[3] still in V_2; advance to height 11
	// where UnlockHeight=11 clears unbondingQueue. At tip=11, height 3 has kps[3]
	// removed, so check height 2 at tip=11 -> age=10 in pool mode. Instead, to check
	// pool mode with 0 slashable stake in-window: unstake at height 1 -> UnlockHeight=11;
	// check height 2 at tip=10 (has unbonding) vs static-zeroed stake directly:
	v11ProduceBFTBlock(t, chDynZero, keyMap, chDynZero.Tip().Header.TimestampUnix+10)
	chDynZero.validatorStakes[kps[3].Address] = 0
	evDynZero := v11SignEquivocation(t, kps[3], chDynZero.GenesisHash(), 1, 0, VoteTypeCommit, "dyn-zero-h1")
	if err := chDynZero.SubmitEvidence(evDynZero); !errors.Is(err, ErrNothingToSlash) {
		t.Fatalf("v10 SubmitEvidence with 0 stake: got %v, want ErrNothingToSlash (v10 behavior must remain unchanged)", err)
	}
	if err := chDynZero.ValidateEvidenceV11(evDynZero, EvidenceValidatePool, 0); err != nil {
		t.Fatalf("v11 ValidateEvidenceV11 with 0 stake must succeed, got %v", err)
	}

	// Step 7: once (Offender, Height) is recorded in SlashedEquivocations,
	// ValidateEvidenceV11 MUST return ErrDuplicateEvidence in both modes.
	chDynZero.slashedEquivocations[evDynZero.Key().canonicalKey()] = true
	if err := chDynZero.ValidateEvidenceV11(evDynZero, EvidenceValidatePool, 0); !errors.Is(err, ErrDuplicateEvidence) {
		t.Fatalf("v11 duplicate (pool): got %v, want ErrDuplicateEvidence", err)
	}
	if err := chDynZero.ValidateEvidenceV11(evDynZero, EvidenceValidateBlock, chDynZero.Height()+1); !errors.Is(err, ErrDuplicateEvidence) {
		t.Fatalf("v11 duplicate (block): got %v, want ErrDuplicateEvidence", err)
	}
	// Verify that an evidence entry for the SAME offender at a DIFFERENT height
	// is NOT blocked by the (Offender, height=1) entry.
	evDynZeroH2 := v11SignEquivocation(t, kps[3], chDynZero.GenesisHash(), 2, 0, VoteTypeCommit, "dyn-zero-h2")
	if err := chDynZero.ValidateEvidenceV11(evDynZeroH2, EvidenceValidatePool, 0); err != nil {
		t.Fatalf("v11 different height for same offender failed: %v", err)
	}
	if evDynZero.HashV11() == evDynZeroH2.HashV11() {
		t.Fatal("distinct height evidences produced identical HashV11")
	}
}
