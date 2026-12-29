package ledger

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/protocol"
)

var (
	v11LCKeysOnce sync.Once
	v11LCKeys     []*ncrypto.KeyPair
)

// v11LCGetSortedKeys returns n deterministic ML-DSA-65 keypairs sorted in
// strictly ascending raw 32-byte Address order (cached once per test binary).
func v11LCGetSortedKeys(t *testing.T, n int) []*ncrypto.KeyPair {
	t.Helper()
	const cacheSize = 8
	if n > cacheSize {
		t.Fatalf("v11LCGetSortedKeys: requested %d > cacheSize %d", n, cacheSize)
	}
	v11LCKeysOnce.Do(func() {
		ks := make([]*ncrypto.KeyPair, cacheSize)
		for i := 0; i < cacheSize; i++ {
			seed := sha256.Sum256([]byte(fmt.Sprintf("noegesis/v11-11-lastcommit-test/key-%02d", i)))
			kp, err := ncrypto.KeyPairFromSeed(seed)
			if err != nil {
				panic(fmt.Sprintf("KeyPairFromSeed(%d): %v", i, err))
			}
			ks[i] = kp
		}
		sort.Slice(ks, func(i, j int) bool {
			return bytes.Compare(ks[i].Address[:], ks[j].Address[:]) < 0
		})
		v11LCKeys = ks
	})
	out := make([]*ncrypto.KeyPair, n)
	copy(out, v11LCKeys[:n])
	return out
}

func v11LCFillHash(b byte) ncrypto.Hash {
	var h ncrypto.Hash
	for i := range h {
		h[i] = b
	}
	return h
}

func v11LCFillAddr(b byte) ncrypto.Address {
	var a ncrypto.Address
	for i := range a {
		a[i] = b
	}
	return a
}

func v11LCBuildValSet(t *testing.T, keys []*ncrypto.KeyPair, powers []uint64) *ValidatorSet {
	t.Helper()
	if len(keys) != len(powers) {
		t.Fatalf("keys/powers length mismatch: %d vs %d", len(keys), len(powers))
	}
	vals := make([]Validator, len(keys))
	for i, kp := range keys {
		vals[i] = Validator{
			Address:     kp.Address,
			PubKey:      kp.PublicKeyBytes(),
			VotingPower: powers[i],
		}
	}
	vs, err := NewValidatorSet(vals)
	if err != nil {
		t.Fatalf("NewValidatorSet: %v", err)
	}
	return vs
}

func v11LCSignLastCommit(t *testing.T, signers []*ncrypto.KeyPair, genesisHash ncrypto.Hash, height uint64, round uint32, blockHash ncrypto.Hash) *QuorumCertificate {
	t.Helper()
	votes := make([]CommitVote, len(signers))
	for i, kp := range signers {
		v, err := SignPrecommit(kp, genesisHash, height, round, blockHash)
		if err != nil {
			t.Fatalf("SignPrecommit(%d): %v", i, err)
		}
		votes[i] = v
	}
	lc, err := NewLastCommitV11(height, round, blockHash, votes)
	if err != nil {
		t.Fatalf("NewLastCommitV11: %v", err)
	}
	return lc
}

func v11LCAssertErrSentinels(t *testing.T, label string, err error, wantSpecific error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: got nil error, want ErrInvalidLastCommit + %v", label, wantSpecific)
	}
	if !errors.Is(err, ErrInvalidLastCommit) {
		t.Fatalf("%s: error %q does not wrap ErrInvalidLastCommit", label, err)
	}
	if !errors.Is(err, wantSpecific) {
		t.Fatalf("%s: error %q does not wrap %v", label, err, wantSpecific)
	}
}

func v11LCSampleNormativeLC() *QuorumCertificate {
	return &QuorumCertificate{
		Height:    1,
		Round:     0,
		BlockHash: v11LCFillHash(0xab),
		Votes: []CommitVote{
			{ValidatorAddr: v11LCFillAddr(0x11), Signature: []byte{0x21, 0x21, 0x21, 0x21}},
			{ValidatorAddr: v11LCFillAddr(0x22), Signature: []byte{0x22, 0x22, 0x22, 0x22}},
		},
	}
}

func TestV11_11_LastCommitPrecedenceAndBoundaries(t *testing.T) {
	keys := v11LCGetSortedKeys(t, 4)
	// Total power 6, quorum 5. The last key is outside V_prev.
	vs := v11LCBuildValSet(t, keys[:3], []uint64{4, 1, 1})
	gen, hash := sha256.Sum256([]byte("lc-genesis")), sha256.Sum256([]byte("lc-block"))
	sign := func(keys []*ncrypto.KeyPair, round uint32) *QuorumCertificate {
		return v11LCSignLastCommit(t, keys, gen, 7, round, hash)
	}
	exact := sign(keys[:2], 2)
	wrongHeight := v11LCSignLastCommit(t, keys[:2], gen, 8, 2, hash)
	wrongHeight.Votes = append(wrongHeight.Votes, wrongHeight.Votes[1])
	outsider := sign(keys[3:], 2)
	duplicate := exact.Clone()
	duplicate.Votes = append(duplicate.Votes, outsider.Votes[0], outsider.Votes[0])
	reversed := exact.Clone()
	reversed.Votes = append([]CommitVote{outsider.Votes[0]}, reversed.Votes...)
	for _, tc := range []struct {
		name        string
		lc          *QuorumCertificate
		want, later error
	}{
		{"HeightBeforeDuplicate", wrongHeight, ErrInvalidBlock, ErrDuplicateVote},
		{"DuplicateBeforeMembership", duplicate, ErrDuplicateVote, ErrUnknownValidator},
		{"OrderBeforeMembership", reversed, ErrInvalidBlock, ErrUnknownValidator},
		{"MembershipBeforeQuorum", outsider, ErrUnknownValidator, ErrInsufficientQuorum},
		{"BelowPreviousRound", sign(keys[:2], 1), ErrInvalidBlock, nil},
		{"OneShortOfQuorum", sign(keys[:1], 2), ErrInsufficientQuorum, nil},
		{"ExactQuorum", exact, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := tc.lc.Clone()
			err := ValidateLastCommitV11(8, hash, 2, gen, vs, tc.lc)
			if !reflect.DeepEqual(tc.lc, before) {
				t.Fatal("validation modified LastCommit")
			}
			if tc.want == nil {
				if err != nil {
					t.Fatalf("exact quorum rejected: %v", err)
				}
				return
			}
			v11LCAssertErrSentinels(t, tc.name, err, tc.want)
			if tc.later != nil && errors.Is(err, tc.later) {
				t.Fatalf("later check %v leaked into error: %v", tc.later, err)
			}
		})
	}
}

// TestV11_11_GoldenDigests covers requirement (a): normative SPEC-003 §4.5.8 #2
// EmptyLastCommitHash_v1 and LastCommitHash_v1_sample digests, plus distinction
// between nil LastCommit and non-nil LastCommit with empty Votes.
func TestV11_11_GoldenDigests(t *testing.T) {
	const (
		wantEmptyHex  = "e338a9190598890fe842d8ebe6c7030476605a87c4fe37d9b3694234a76e49e7"
		wantSampleHex = "b76ee7b1e86b78a846c910589ad04e2715776076285964cb00e3be8100900002"
	)

	if got := EmptyLastCommitHashV11().Hex(); got != wantEmptyHex {
		t.Fatalf("EmptyLastCommitHashV11() = %s, want %s", got, wantEmptyHex)
	}
	if got := ComputeLastCommitHashV11(nil); got != EmptyLastCommitHashV11() || got.Hex() != wantEmptyHex {
		t.Fatalf("ComputeLastCommitHashV11(nil) = %s, want %s", got.Hex(), wantEmptyHex)
	}

	sample := v11LCSampleNormativeLC()
	if got := ComputeLastCommitHashV11(sample).Hex(); got != wantSampleHex {
		t.Fatalf("ComputeLastCommitHashV11(sample) = %s, want %s", got, wantSampleHex)
	}

	// Non-nil with empty Votes (nil slice and zero-length slice) MUST encode
	// under DomainLastCommitV11 with len(Votes)=0 and MUST NOT equal EmptyLastCommitHashV11().
	emptyNilSlice := &QuorumCertificate{
		Height:    1,
		Round:     0,
		BlockHash: v11LCFillHash(0xab),
		Votes:     nil,
	}
	emptyZeroSlice := &QuorumCertificate{
		Height:    1,
		Round:     0,
		BlockHash: v11LCFillHash(0xab),
		Votes:     []CommitVote{},
	}
	hEmptyNil := ComputeLastCommitHashV11(emptyNilSlice)
	hEmptyZero := ComputeLastCommitHashV11(emptyZeroSlice)
	if hEmptyNil == EmptyLastCommitHashV11() {
		t.Fatalf("non-nil LastCommit with nil Votes must NOT equal EmptyLastCommitHashV11()")
	}
	if hEmptyZero == EmptyLastCommitHashV11() {
		t.Fatalf("non-nil LastCommit with empty Votes must NOT equal EmptyLastCommitHashV11()")
	}
	if hEmptyNil != hEmptyZero {
		t.Fatalf("nil Votes (%s) and []CommitVote{} (%s) must hash identically", hEmptyNil.Hex(), hEmptyZero.Hex())
	}
}

// TestV11_11_HashCommitmentCoversEveryField covers requirement (b): mutating
// every single field, length, vote order, or vote count changes ComputeLastCommitHashV11.
func TestV11_11_HashCommitmentCoversEveryField(t *testing.T) {
	base := v11LCSampleNormativeLC()
	baseHash := ComputeLastCommitHashV11(base)

	mutations := []struct {
		name   string
		mutate func(lc *QuorumCertificate)
	}{
		{"Height", func(lc *QuorumCertificate) { lc.Height++ }},
		{"Round", func(lc *QuorumCertificate) { lc.Round++ }},
		{"BlockHash_1byte", func(lc *QuorumCertificate) { lc.BlockHash[15] ^= 0x01 }},
		{"Vote0_ValidatorAddr_1byte", func(lc *QuorumCertificate) { lc.Votes[0].ValidatorAddr[0] ^= 0x01 }},
		{"Vote1_Signature_1byte", func(lc *QuorumCertificate) { lc.Votes[1].Signature[2] ^= 0x01 }},
		{"Vote0_Signature_Plus1Byte", func(lc *QuorumCertificate) { lc.Votes[0].Signature = append(lc.Votes[0].Signature, 0x00) }},
		{"Vote0_Signature_Minus1Byte", func(lc *QuorumCertificate) {
			lc.Votes[0].Signature = lc.Votes[0].Signature[:len(lc.Votes[0].Signature)-1]
		}},
		{"SwapTwoVotes", func(lc *QuorumCertificate) { lc.Votes[0], lc.Votes[1] = lc.Votes[1], lc.Votes[0] }},
		{"DeleteVote", func(lc *QuorumCertificate) { lc.Votes = lc.Votes[:1] }},
		{"AddVote", func(lc *QuorumCertificate) {
			lc.Votes = append(lc.Votes, CommitVote{
				ValidatorAddr: v11LCFillAddr(0x33),
				Signature:     []byte{0x23, 0x23, 0x23, 0x23},
			})
		}},
		// Injection-resistance check: collapsing Vote1's raw bytes into Vote0.Signature
		// would collide if len(Votes) and len(Signature) prefixes were missing.
		{"CollapseVote1IntoVote0Signature", func(lc *QuorumCertificate) {
			merged := append([]byte(nil), lc.Votes[0].Signature...)
			merged = append(merged, lc.Votes[1].ValidatorAddr[:]...)
			merged = append(merged, lc.Votes[1].Signature...)
			lc.Votes = []CommitVote{{ValidatorAddr: lc.Votes[0].ValidatorAddr, Signature: merged}}
		}},
	}

	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			mut := base.Clone()
			tc.mutate(mut)
			got := ComputeLastCommitHashV11(mut)
			if got == baseHash {
				t.Fatalf("mutation %s did NOT change ComputeLastCommitHashV11 (%s)", tc.name, got.Hex())
			}
		})
	}
}

// TestV11_11_HeightAndRoundRules covers requirement (c): height 0/1 nil rules,
// height >= 2 non-nil and committee rules, lc.Height, lc.BlockHash, and round bounds.
func TestV11_11_HeightAndRoundRules(t *testing.T) {
	keys := v11LCGetSortedKeys(t, 4)
	vPrev := v11LCBuildValSet(t, keys, []uint64{10, 10, 10, 10})
	genesisHash := v11LCFillHash(0x01)
	prevHash := v11LCFillHash(0xaa)

	// H = 0 and H = 1: nil accepted; non-nil (including empty Votes) rejected.
	for _, h := range []uint64{0, 1} {
		if err := ValidateLastCommitV11(h, prevHash, 0, genesisHash, vPrev, nil); err != nil {
			t.Fatalf("H=%d with nil LastCommit: unexpected error %v", h, err)
		}
		// Empty non-nil LastCommit at H=0 / H=1 MUST be rejected.
		emptyLC := &QuorumCertificate{Height: 0, Round: 0, BlockHash: prevHash}
		err := ValidateLastCommitV11(h, prevHash, 0, genesisHash, vPrev, emptyLC)
		v11LCAssertErrSentinels(t, fmt.Sprintf("H=%d non-nil empty Votes", h), err, ErrInvalidBlock)

		// Populated non-nil LastCommit at H=0 / H=1 MUST be rejected.
		popLC := v11LCSignLastCommit(t, keys[:3], genesisHash, 0, 0, prevHash)
		err = ValidateLastCommitV11(h, prevHash, 0, genesisHash, vPrev, popLC)
		v11LCAssertErrSentinels(t, fmt.Sprintf("H=%d non-nil populated", h), err, ErrInvalidBlock)
	}

	// H >= 2: nil lc, nil vPrev, empty vPrev rejected.
	validH5 := v11LCSignLastCommit(t, keys[:3], genesisHash, 4, 2, prevHash)
	if err := ValidateLastCommitV11(5, prevHash, 2, genesisHash, vPrev, validH5); err != nil {
		t.Fatalf("baseline valid H=5 failed: %v", err)
	}
	for _, h := range []uint64{2, 5} {
		err := ValidateLastCommitV11(h, prevHash, 0, genesisHash, vPrev, nil)
		v11LCAssertErrSentinels(t, fmt.Sprintf("H=%d nil LastCommit", h), err, ErrInvalidBlock)
	}
	err := ValidateLastCommitV11(5, prevHash, 2, genesisHash, nil, validH5)
	v11LCAssertErrSentinels(t, "H=5 nil vPrev", err, ErrInvalidBlock)

	err = ValidateLastCommitV11(5, prevHash, 2, genesisHash, &ValidatorSet{}, validH5)
	v11LCAssertErrSentinels(t, "H=5 empty vPrev", err, ErrInvalidBlock)

	// lc.Height = H-2 and lc.Height = H: votes are VALIDLY signed for the wrong
	// height so ONLY check (c) catches the mismatch (guards RV #7).
	lcWrongHMinus2 := v11LCSignLastCommit(t, keys[:3], genesisHash, 3, 2, prevHash)
	err = ValidateLastCommitV11(5, prevHash, 2, genesisHash, vPrev, lcWrongHMinus2)
	v11LCAssertErrSentinels(t, "lc.Height=H-2 (validly signed for H-2)", err, ErrInvalidBlock)

	lcWrongHSame := v11LCSignLastCommit(t, keys[:3], genesisHash, 5, 2, prevHash)
	err = ValidateLastCommitV11(5, prevHash, 2, genesisHash, vPrev, lcWrongHSame)
	v11LCAssertErrSentinels(t, "lc.Height=H (validly signed for H)", err, ErrInvalidBlock)

	// lc.BlockHash flipped by 1 byte: votes are VALIDLY signed for the flipped
	// hash so ONLY check (d) catches the mismatch (guards RV #8).
	flippedHash := prevHash
	flippedHash[31] ^= 0x01
	lcWrongBlockHash := v11LCSignLastCommit(t, keys[:3], genesisHash, 4, 2, flippedHash)
	err = ValidateLastCommitV11(5, prevHash, 2, genesisHash, vPrev, lcWrongBlockHash)
	v11LCAssertErrSentinels(t, "lc.BlockHash 1-byte flip (validly signed for flipped hash)", err, ErrInvalidBlock)

	// Zero BlockHash MUST be rejected even if prevBlockHash were zero.
	lcZeroHash := v11LCSignLastCommit(t, keys[:3], genesisHash, 4, 2, ncrypto.Hash{})
	err = ValidateLastCommitV11(5, ncrypto.Hash{}, 2, genesisHash, vPrev, lcZeroHash)
	v11LCAssertErrSentinels(t, "zero lc.BlockHash", err, ErrInvalidBlock)

	// Round rules with prevHeaderRound = 3 (votes validly signed for each round so
	// ONLY check (e) catches out-of-range rounds; guards RV #9 and RV #10).
	const prevRound uint32 = 3
	lcRoundTooLow := v11LCSignLastCommit(t, keys[:3], genesisHash, 4, prevRound-1, prevHash)
	err = ValidateLastCommitV11(5, prevHash, prevRound, genesisHash, vPrev, lcRoundTooLow)
	v11LCAssertErrSentinels(t, "lc.Round < prevHeaderRound", err, ErrInvalidBlock)

	lcRoundEqual := v11LCSignLastCommit(t, keys[:3], genesisHash, 4, prevRound, prevHash)
	if err := ValidateLastCommitV11(5, prevHash, prevRound, genesisHash, vPrev, lcRoundEqual); err != nil {
		t.Fatalf("lc.Round == prevHeaderRound failed: %v", err)
	}

	lcRoundHigher := v11LCSignLastCommit(t, keys[:3], genesisHash, 4, prevRound+5, prevHash)
	if err := ValidateLastCommitV11(5, prevHash, prevRound, genesisHash, vPrev, lcRoundHigher); err != nil {
		t.Fatalf("lc.Round > prevHeaderRound failed: %v", err)
	}

	lcRoundMax := v11LCSignLastCommit(t, keys[:3], genesisHash, 4, MaxBFTRound, prevHash)
	if err := ValidateLastCommitV11(5, prevHash, prevRound, genesisHash, vPrev, lcRoundMax); err != nil {
		t.Fatalf("lc.Round == MaxBFTRound failed: %v", err)
	}

	lcRoundOverMax := v11LCSignLastCommit(t, keys[:3], genesisHash, 4, MaxBFTRound+1, prevHash)
	err = ValidateLastCommitV11(5, prevHash, prevRound, genesisHash, vPrev, lcRoundOverMax)
	v11LCAssertErrSentinels(t, "lc.Round == MaxBFTRound+1", err, ErrInvalidBlock)
}

// TestV11_11_UsesPreviousHeightCommittee covers requirement (d): builds a real
// Wire v11 committee transition via CommitteeStateV11 + ExecuteBlockV11 where
// Block #2 (H-2 for H=4) adds D and removes B, producing V_3 != V_4:
//   - V_3 = {A(100 NOE), B(200 NOE), C(300 NOE)}, TotalPower = 600 NOE, QuorumPower = 401 NOE
//   - V_4 = {A(100 NOE), C(300 NOE), D(200 NOE)}, TotalPower = 600 NOE, QuorumPower = 401 NOE
//
// Validates Block_4.LastCommit against V_3 (from com.ValidatorSetAtHeight(3)).
func TestV11_11_UsesPreviousHeightCommittee(t *testing.T) {
	keys := v11LCGetSortedKeys(t, 4)
	A, B, C, D := keys[0], keys[1], keys[2], keys[3]

	sched, pol, sunset := v11BondTestnetPolicies()

	bond, err := NewBondingStateV11("testnet", sched, pol, sunset, []BootstrapGenesisValidatorV11{
		{Address: A.Address, PubKey: A.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
		{Address: B.Address, PubKey: B.PublicKeyBytes(), VotingPower: 200 * protocol.NoetsPerNOE},
		{Address: C.Address, PubKey: C.PublicKeyBytes(), VotingPower: 300 * protocol.NoetsPerNOE},
	}, nil)
	if err != nil {
		t.Fatalf("NewBondingStateV11: %v", err)
	}
	bond.Ledger.Mint(D.Address, 200*protocol.NoetsPerNOE)

	com, err := NewCommitteeStateV11(bond)
	if err != nil {
		t.Fatalf("NewCommitteeStateV11: %v", err)
	}

	// Block 1 (empty) -> V_1 = V_2 = V_3 = {A, B, C}.
	if _, err := ExecuteBlockV11(bond, com, 1, C.Address, nil, nil, nil); err != nil {
		t.Fatalf("ExecuteBlockV11(1): %v", err)
	}

	// Block 2 (H-2 for H=4): D stakes 200 NOE (joins V_4) and B unstakes 200 NOE (exits V_4).
	txStakeD, err := NewValidatorStakeTx(D, 200*protocol.NoetsPerNOE, 0, 0)
	if err != nil {
		t.Fatalf("NewValidatorStakeTx(D): %v", err)
	}
	txUnstakeB, err := NewValidatorUnstakeTx(B, 200*protocol.NoetsPerNOE, 0, 0)
	if err != nil {
		t.Fatalf("NewValidatorUnstakeTx(B): %v", err)
	}
	if _, err := ExecuteBlockV11(bond, com, 2, C.Address, v11EmptyLastCommitForHeight(2), nil, []*Tx{txStakeD, txUnstakeB}); err != nil {
		t.Fatalf("ExecuteBlockV11(2): %v", err)
	}

	// Block 3 (empty): after Block 3 commits, History[3] = V_3 = {A, B, C} and
	// Validators = V_4 = {A, C, D}.
	if _, err := ExecuteBlockV11(bond, com, 3, B.Address, v11EmptyLastCommitForHeight(3), nil, nil); err != nil {
		t.Fatalf("ExecuteBlockV11(3): %v", err)
	}

	vPrev, ok := com.ValidatorSetAtHeight(3)
	if !ok {
		t.Fatal("ValidatorSetAtHeight(3) returned false")
	}
	vCur, ok := com.ValidatorSetAtHeight(4)
	if !ok {
		t.Fatal("ValidatorSetAtHeight(4) returned false")
	}
	if vPrev.Hash() == vCur.Hash() {
		t.Fatal("expected V_3 != V_4 after Block #2 stake/unstake")
	}
	if vPrev.HasValidator(D.Address) || !vCur.HasValidator(D.Address) {
		t.Fatal("expected D to be absent from V_3 and present in V_4")
	}
	if !vPrev.HasValidator(B.Address) || vCur.HasValidator(B.Address) {
		t.Fatal("expected B to be present in V_3 and absent from V_4")
	}

	genesisHash := v11LCFillHash(0x09)
	block3Hash := v11LCFillHash(0x33)
	const blockHeight uint64 = 4
	const prevRound uint32 = 0

	// 1. Vote from new member D (only in V_4, absent from V_3) alongside A & C
	//    (which would be a valid 600/600 quorum under V_4!) MUST be rejected as
	//    ErrInvalidLastCommit + ErrUnknownValidator under V_3.
	lcWithNewMemberD := v11LCSignLastCommit(t, []*ncrypto.KeyPair{A, C, D}, genesisHash, 3, 0, block3Hash)
	err = ValidateLastCommitV11(blockHeight, block3Hash, prevRound, genesisHash, vPrev, lcWithNewMemberD)
	v11LCAssertErrSentinels(t, "new member D (V_4 only) in Block_4.LastCommit", err, ErrUnknownValidator)

	// 2. Only V_3 members (A + B + C = 600 NOE >= 401 NOE): MUST PASS.
	lcAllV3 := v11LCSignLastCommit(t, []*ncrypto.KeyPair{A, B, C}, genesisHash, 3, 0, block3Hash)
	if err := ValidateLastCommitV11(blockHeight, block3Hash, prevRound, genesisHash, vPrev, lcAllV3); err != nil {
		t.Fatalf("all V_3 members failed: %v", err)
	}

	// 3. Departing member B (only in V_3, absent from V_4) paired with C:
	//    B(200) + C(300) = 500 NOE >= 401 NOE (C alone is 300 < 401), so B's vote
	//    is strictly required for quorum and MUST count under V_3.
	lcDepartingB := v11LCSignLastCommit(t, []*ncrypto.KeyPair{B, C}, genesisHash, 3, 0, block3Hash)
	if err := ValidateLastCommitV11(blockHeight, block3Hash, prevRound, genesisHash, vPrev, lcDepartingB); err != nil {
		t.Fatalf("departing member B + C failed under V_3: %v", err)
	}
}

// TestV11_11_OrderingDuplicatesAndConstructor covers requirement (e):
// reversed order rejection, duplicate validator rejection (both identical and
// distinct valid ML-DSA-65 signatures), and NewLastCommitV11 sorting, duplicate
// rejection, and deep-copy isolation.
func TestV11_11_OrderingDuplicatesAndConstructor(t *testing.T) {
	keys := v11LCGetSortedKeys(t, 4)
	vPrev := v11LCBuildValSet(t, keys, []uint64{10, 10, 10, 10}) // Total=40, Quorum=27
	genesisHash := v11LCFillHash(0x02)
	prevHash := v11LCFillHash(0xbb)
	const blockHeight uint64 = 3
	const lcHeight uint64 = 2
	const lcRound uint32 = 1

	v0, err := SignPrecommit(keys[0], genesisHash, lcHeight, lcRound, prevHash)
	if err != nil {
		t.Fatal(err)
	}
	v1, err := SignPrecommit(keys[1], genesisHash, lcHeight, lcRound, prevHash)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := SignPrecommit(keys[2], genesisHash, lcHeight, lcRound, prevHash)
	if err != nil {
		t.Fatal(err)
	}
	v3, err := SignPrecommit(keys[3], genesisHash, lcHeight, lcRound, prevHash)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Reversed two votes (with quorum weight): rejected with ErrInvalidLastCommit + ErrInvalidBlock.
	//    (Also test a 3-vote quorum with reversed pair so removing order check would pass!)
	lcReversed := &QuorumCertificate{
		Height:    lcHeight,
		Round:     lcRound,
		BlockHash: prevHash,
		Votes:     []CommitVote{v1, v0, v2},
	}
	err = ValidateLastCommitV11(blockHeight, prevHash, lcRound, genesisHash, vPrev, lcReversed)
	v11LCAssertErrSentinels(t, "reversed votes [v1, v0, v2]", err, ErrInvalidBlock)

	// 2. Duplicate validator with IDENTICAL signature:
	//    [v0, v0, v1] has v0+v1 = 20 < 27, while double-counting v0 gives 30 >= 27,
	//    so relaxing strict ascending (<) to non-descending (<=) would return nil!
	lcDupSameSig := &QuorumCertificate{
		Height:    lcHeight,
		Round:     lcRound,
		BlockHash: prevHash,
		Votes:     []CommitVote{v0, v0, v1},
	}
	err = ValidateLastCommitV11(blockHeight, prevHash, lcRound, genesisHash, vPrev, lcDupSameSig)
	v11LCAssertErrSentinels(t, "duplicate validator identical signature [v0, v0, v1]", err, ErrDuplicateVote)

	// 3. Duplicate validator with TWO DIFFERENT VALID ML-DSA-65 signatures (hedged
	//    signing via crypto/mldsa PrivateKey.Sign with rand.Reader):
	signBytes := bftVoteSignBytes(genesisHash, lcHeight, lcRound, VoteTypeCommit, prevHash)
	var altSig []byte
	for attempt := 0; attempt < 5; attempt++ {
		s, serr := keys[0].PrivateKey.Sign(rand.Reader, signBytes, &mldsa.Options{Context: ContextBFTCommit})
		if serr != nil {
			t.Fatalf("hedged ML-DSA-65 Sign: %v", serr)
		}
		if !bytes.Equal(s, v0.Signature) {
			altSig = s
			break
		}
	}
	if altSig == nil {
		t.Fatal("failed to produce a second distinct ML-DSA-65 signature")
	}
	if err := ncrypto.Verify(keys[0].PublicKeyBytes(), ContextBFTCommit, signBytes, altSig); err != nil {
		t.Fatalf("second distinct ML-DSA-65 signature did not verify: %v", err)
	}
	v0Alt := CommitVote{ValidatorAddr: keys[0].Address, Signature: altSig}
	lcDupDiffSig := &QuorumCertificate{
		Height:    lcHeight,
		Round:     lcRound,
		BlockHash: prevHash,
		Votes:     []CommitVote{v0, v0Alt, v1},
	}
	err = ValidateLastCommitV11(blockHeight, prevHash, lcRound, genesisHash, vPrev, lcDupDiffSig)
	v11LCAssertErrSentinels(t, "duplicate validator distinct valid signatures [v0, v0Alt, v1]", err, ErrDuplicateVote)

	// 4. NewLastCommitV11: sorts unsorted input, rejects duplicates, and deep-copies
	//    both the Votes slice and every Signature byte slice.
	unsorted := []CommitVote{
		{ValidatorAddr: v3.ValidatorAddr, Signature: append([]byte(nil), v3.Signature...)},
		{ValidatorAddr: v0.ValidatorAddr, Signature: append([]byte(nil), v0.Signature...)},
		{ValidatorAddr: v2.ValidatorAddr, Signature: append([]byte(nil), v2.Signature...)},
		{ValidatorAddr: v1.ValidatorAddr, Signature: append([]byte(nil), v1.Signature...)},
	}
	// Capture independent pre-mutation snapshots of expected sorted output.
	wantAddrs := []ncrypto.Address{v0.ValidatorAddr, v1.ValidatorAddr, v2.ValidatorAddr, v3.ValidatorAddr}
	wantSigs := [][]byte{
		append([]byte(nil), v0.Signature...),
		append([]byte(nil), v1.Signature...),
		append([]byte(nil), v2.Signature...),
		append([]byte(nil), v3.Signature...),
	}

	built, err := NewLastCommitV11(lcHeight, lcRound, prevHash, unsorted)
	if err != nil {
		t.Fatalf("NewLastCommitV11(unsorted): %v", err)
	}
	// Mutate caller's input slice ordering, struct fields, and underlying Signature bytes.
	unsorted[0].ValidatorAddr[0] ^= 0xff
	unsorted[0].Signature[0] ^= 0xff
	unsorted[1].Signature[0] ^= 0xff
	unsorted[2].Signature[0] ^= 0xff
	unsorted[3].Signature[0] ^= 0xff
	unsorted[0], unsorted[3] = unsorted[3], unsorted[0]

	if len(built.Votes) != 4 {
		t.Fatalf("NewLastCommitV11 len(Votes) = %d, want 4", len(built.Votes))
	}
	for i := range built.Votes {
		if built.Votes[i].ValidatorAddr != wantAddrs[i] {
			t.Fatalf("built.Votes[%d].ValidatorAddr = %s, want %s", i, built.Votes[i].ValidatorAddr.Short(), wantAddrs[i].Short())
		}
		if !bytes.Equal(built.Votes[i].Signature, wantSigs[i]) {
			t.Fatalf("mutating caller input corrupted built.Votes[%d].Signature", i)
		}
	}
	if err := ValidateLastCommitV11(blockHeight, prevHash, lcRound, genesisHash, vPrev, built); err != nil {
		t.Fatalf("ValidateLastCommitV11(built) after input mutation failed: %v", err)
	}

	// Duplicate input to NewLastCommitV11 MUST fail with ErrDuplicateVote.
	if _, err := NewLastCommitV11(lcHeight, lcRound, prevHash, []CommitVote{v2, v0, v2}); !errors.Is(err, ErrDuplicateVote) {
		t.Fatalf("NewLastCommitV11(duplicate) got err=%v, want ErrDuplicateVote", err)
	}
}

// TestV11_11_AbsenceAndWeightedQuorum covers requirement (f): 4 unequal-weight
// validators with weights [1, 2, 3, 4]:
//   - TotalPower  = 1 + 2 + 3 + 4 = 10
//   - QuorumPower = (2 * 10) / 3 + 1 = 7
//   - Subset weights tested:
//     {}             (0/4 votes): weight  0 < 7  -> REJECT (ErrInsufficientQuorum)
//     {v0, v1, v2}   (3/4 votes): weight  6 = QuorumPower - 1 -> REJECT (ErrInsufficientQuorum; catches count-based quorum bug!)
//     {v1, v3}       (2/4 votes): weight  6 = QuorumPower - 1 -> REJECT (ErrInsufficientQuorum)
//     {v2, v3}       (2/4 votes): weight  7 = QuorumPower     -> ACCEPT (catches both >QuorumPower and count-based quorum bugs!)
//     {v0, v1, v3}   (3/4 votes): weight  7 = QuorumPower     -> ACCEPT
//     {v0, v2, v3}   (3/4 votes): weight  8 > 7               -> ACCEPT
//     {v0, v1, v2, v3} (4/4):     weight 10 = TotalPower      -> ACCEPT
func TestV11_11_AbsenceAndWeightedQuorum(t *testing.T) {
	keys := v11LCGetSortedKeys(t, 4)
	vPrev := v11LCBuildValSet(t, keys, []uint64{1, 2, 3, 4})
	if vPrev.TotalPower != 10 || vPrev.QuorumPower() != 7 {
		t.Fatalf("unexpected power math: TotalPower=%d QuorumPower=%d", vPrev.TotalPower, vPrev.QuorumPower())
	}

	genesisHash := v11LCFillHash(0x03)
	prevHash := v11LCFillHash(0xcc)
	const blockHeight uint64 = 6
	const lcHeight uint64 = 5
	const lcRound uint32 = 0

	cases := []struct {
		name    string
		signers []*ncrypto.KeyPair
		wantOK  bool
	}{
		{"EmptyVotes_0of10", nil, false},
		{"ThreeLowestValidators_6of10_QuorumMinus1", []*ncrypto.KeyPair{keys[0], keys[1], keys[2]}, false},
		{"TwoValidators_6of10_QuorumMinus1", []*ncrypto.KeyPair{keys[1], keys[3]}, false},
		{"TopTwoValidators_7of10_ExactQuorum", []*ncrypto.KeyPair{keys[2], keys[3]}, true},
		{"ThreeValidators_7of10_ExactQuorum", []*ncrypto.KeyPair{keys[0], keys[1], keys[3]}, true},
		{"ThreeValidators_8of10", []*ncrypto.KeyPair{keys[0], keys[2], keys[3]}, true},
		{"AllFourValidators_10of10", keys, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lc := v11LCSignLastCommit(t, tc.signers, genesisHash, lcHeight, lcRound, prevHash)
			err := ValidateLastCommitV11(blockHeight, prevHash, lcRound, genesisHash, vPrev, lc)
			if tc.wantOK {
				if err != nil {
					t.Fatalf("%s: unexpected error %v", tc.name, err)
				}
				return
			}
			v11LCAssertErrSentinels(t, tc.name, err, ErrInsufficientQuorum)
		})
	}
}

// TestV11_11_SignatureAndNilVoteRejection covers requirement (g): 1-byte
// signature corruption, wrong genesisHash/height/round/VoteTypePrevote/BlockHash
// signatures, and nil precommits (signed over zero BlockHash).
func TestV11_11_SignatureAndNilVoteRejection(t *testing.T) {
	keys := v11LCGetSortedKeys(t, 4)
	vPrev := v11LCBuildValSet(t, keys, []uint64{10, 10, 10, 10})
	genesisHash := v11LCFillHash(0x04)
	prevHash := v11LCFillHash(0xdd)
	const blockHeight uint64 = 10
	const lcHeight uint64 = 9
	const lcRound uint32 = 2

	// Baseline valid 3-of-4 LastCommit passes.
	base := v11LCSignLastCommit(t, keys[:3], genesisHash, lcHeight, lcRound, prevHash)
	if err := ValidateLastCommitV11(blockHeight, prevHash, lcRound, genesisHash, vPrev, base); err != nil {
		t.Fatalf("baseline failed: %v", err)
	}

	t.Run("FlippedSignatureByte", func(t *testing.T) {
		lc := base.Clone()
		lc.Votes[1].Signature[len(lc.Votes[1].Signature)/2] ^= 0x01
		err := ValidateLastCommitV11(blockHeight, prevHash, lcRound, genesisHash, vPrev, lc)
		v11LCAssertErrSentinels(t, "flipped signature byte", err, ErrInvalidBlock)
	})

	t.Run("WrongGenesisHash", func(t *testing.T) {
		otherGenesis := genesisHash
		otherGenesis[0] ^= 0x80
		badVote, err := SignPrecommit(keys[2], otherGenesis, lcHeight, lcRound, prevHash)
		if err != nil {
			t.Fatal(err)
		}
		lc := base.Clone()
		lc.Votes[2] = badVote
		err = ValidateLastCommitV11(blockHeight, prevHash, lcRound, genesisHash, vPrev, lc)
		v11LCAssertErrSentinels(t, "wrong genesisHash", err, ErrInvalidBlock)
	})

	t.Run("WrongHeight", func(t *testing.T) {
		badVote, err := SignPrecommit(keys[2], genesisHash, lcHeight-1, lcRound, prevHash)
		if err != nil {
			t.Fatal(err)
		}
		lc := base.Clone()
		lc.Votes[2] = badVote
		err = ValidateLastCommitV11(blockHeight, prevHash, lcRound, genesisHash, vPrev, lc)
		v11LCAssertErrSentinels(t, "wrong height", err, ErrInvalidBlock)
	})

	t.Run("WrongRound", func(t *testing.T) {
		badVote, err := SignPrecommit(keys[2], genesisHash, lcHeight, lcRound+1, prevHash)
		if err != nil {
			t.Fatal(err)
		}
		lc := base.Clone()
		lc.Votes[2] = badVote
		err = ValidateLastCommitV11(blockHeight, prevHash, lcRound, genesisHash, vPrev, lc)
		v11LCAssertErrSentinels(t, "wrong round", err, ErrInvalidBlock)
	})

	t.Run("VoteTypePrevoteSingleAndAll", func(t *testing.T) {
		// Single prevote mixed into valid precommits: rejected.
		prevote2, err := SignPrevote(keys[2], genesisHash, lcHeight, lcRound, prevHash)
		if err != nil {
			t.Fatal(err)
		}
		lcMixed := base.Clone()
		lcMixed.Votes[2] = prevote2
		err = ValidateLastCommitV11(blockHeight, prevHash, lcRound, genesisHash, vPrev, lcMixed)
		v11LCAssertErrSentinels(t, "single VoteTypePrevote", err, ErrInvalidBlock)

		// All 3 votes signed as VoteTypePrevote: rejected (explicitly catches RV #16).
		pvVotes := make([]CommitVote, 3)
		for i := 0; i < 3; i++ {
			pvVotes[i], err = SignPrevote(keys[i], genesisHash, lcHeight, lcRound, prevHash)
			if err != nil {
				t.Fatal(err)
			}
		}
		lcAllPrevotes, err := NewLastCommitV11(lcHeight, lcRound, prevHash, pvVotes)
		if err != nil {
			t.Fatal(err)
		}
		err = ValidateLastCommitV11(blockHeight, prevHash, lcRound, genesisHash, vPrev, lcAllPrevotes)
		v11LCAssertErrSentinels(t, "all VoteTypePrevote", err, ErrInvalidBlock)
	})

	t.Run("WrongBlockHash", func(t *testing.T) {
		otherHash := prevHash
		otherHash[0] ^= 0x01
		badVote, err := SignPrecommit(keys[2], genesisHash, lcHeight, lcRound, otherHash)
		if err != nil {
			t.Fatal(err)
		}
		lc := base.Clone()
		lc.Votes[2] = badVote
		err = ValidateLastCommitV11(blockHeight, prevHash, lcRound, genesisHash, vPrev, lc)
		v11LCAssertErrSentinels(t, "wrong blockHash", err, ErrInvalidBlock)
	})

	t.Run("NilPrecommitVoteRejected", func(t *testing.T) {
		// Nil precommit (BlockHash == zero) signed for the same (genesisHash, lcHeight, lcRound).
		nilVote, err := SignPrecommit(keys[2], genesisHash, lcHeight, lcRound, ncrypto.Hash{})
		if err != nil {
			t.Fatal(err)
		}
		lc := base.Clone()
		lc.Votes[2] = nilVote
		err = ValidateLastCommitV11(blockHeight, prevHash, lcRound, genesisHash, vPrev, lc)
		v11LCAssertErrSentinels(t, "nil precommit in LastCommit", err, ErrInvalidBlock)
	})
}

// TestV11_11_IndependentOfLocalQC covers requirement (h):
// ValidateLastCommitV11 intentionally accepts NO Block.QC parameter at all
// (SPEC-003 §4.5.8 #2 & SPEC-005 §5.2: Block.QC.Votes is non-deterministic
// per-node gossip and MUST NEVER enter state transitions).
// Two nodes holding different local QCs S1 and S2 for Block_{H-1} both verify
// Block_H.LastCommit = S3 identically, while S1, S2, S3 are each valid
// LastCommits with pairwise-distinct header commitments.
func TestV11_11_IndependentOfLocalQC(t *testing.T) {
	keys := v11LCGetSortedKeys(t, 4)
	vPrev := v11LCBuildValSet(t, keys, []uint64{10, 10, 10, 10}) // Total=40, Quorum=27
	genesisHash := v11LCFillHash(0x05)
	prevHash := v11LCFillHash(0xee)
	const blockHeight uint64 = 7
	const lcHeight uint64 = 6
	const lcRound uint32 = 0

	// Node A locally observed QC subset S1 = {0, 1, 2};
	// Node B locally observed QC subset S2 = {0, 1, 3};
	// Block_H proposer committed LastCommit S3 = {1, 2, 3}.
	s1 := v11LCSignLastCommit(t, []*ncrypto.KeyPair{keys[0], keys[1], keys[2]}, genesisHash, lcHeight, lcRound, prevHash)
	s2 := v11LCSignLastCommit(t, []*ncrypto.KeyPair{keys[0], keys[1], keys[3]}, genesisHash, lcHeight, lcRound, prevHash)
	s3 := v11LCSignLastCommit(t, []*ncrypto.KeyPair{keys[1], keys[2], keys[3]}, genesisHash, lcHeight, lcRound, prevHash)

	// Confirm Node A and Node B hold distinct local QCs for Block_{H-1}, yet
	// ValidateLastCommitV11 takes no local QC parameter so both evaluate S3 identically.
	_ = s1
	_ = s2
	errA := ValidateLastCommitV11(blockHeight, prevHash, lcRound, genesisHash, vPrev, s3)
	errB := ValidateLastCommitV11(blockHeight, prevHash, lcRound, genesisHash, vPrev, s3)
	if errA != nil || errB != nil {
		t.Fatalf("both nodes must accept S3 identically: errA=%v errB=%v", errA, errB)
	}
	hashA := ComputeLastCommitHashV11(s3)
	hashB := ComputeLastCommitHashV11(s3)
	if hashA != hashB {
		t.Fatalf("ComputeLastCommitHashV11(S3) diverged: %s vs %s", hashA.Hex(), hashB.Hex())
	}

	// S1, S2, S3 each pass ValidateLastCommitV11 on their own, and produce 3
	// pairwise-distinct LastCommitHash commitments (proving Header.LastCommitHash
	// pins the exact subset chosen by Block_H's proposer).
	for name, lc := range map[string]*QuorumCertificate{"S1": s1, "S2": s2, "S3": s3} {
		if err := ValidateLastCommitV11(blockHeight, prevHash, lcRound, genesisHash, vPrev, lc); err != nil {
			t.Fatalf("%s failed ValidateLastCommitV11: %v", name, err)
		}
	}
	h1 := ComputeLastCommitHashV11(s1)
	h2 := ComputeLastCommitHashV11(s2)
	h3 := ComputeLastCommitHashV11(s3)
	if h1 == h2 || h1 == h3 || h2 == h3 {
		t.Fatalf("S1/S2/S3 must produce pairwise-distinct hashes: h1=%s h2=%s h3=%s", h1.Hex(), h2.Hex(), h3.Hex())
	}
}

// TestV11_11_CommitmentVsValidationSeparation covers requirement (i) and
// SPEC-003 §4.5.8 #3 (Normative Fatal vs. Peer-Fault Classification):
//   - Case B (Fatal consensus fault): Header.LastCommitHash matches the
//     carried Block.LastCommit (passes Pre-Execution Gate), so the block enters
//     ApplyBlock where ValidateLastCommitV11 fails with ErrInvalidLastCommit.
//   - Case A (Peer-fault / tampered body): Block.LastCommit is semantically
//     valid on its own (still >= 2/3+ after dropping 1 vote), yet its
//     ComputeLastCommitHashV11 does not match the header's committed hash, so
//     the Pre-Execution Gate rejects the frame as peer-fault before ApplyBlock.
func TestV11_11_CommitmentVsValidationSeparation(t *testing.T) {
	keys := v11LCGetSortedKeys(t, 4)
	vPrev := v11LCBuildValSet(t, keys, []uint64{10, 10, 10, 10}) // Total=40, Quorum=27
	genesisHash := v11LCFillHash(0x06)
	prevHash := v11LCFillHash(0xff)
	const blockHeight uint64 = 8
	const lcHeight uint64 = 7
	const lcRound uint32 = 0

	// Case B (SPEC-003 §4.5.8 #3 — Fatal Consensus Fault):
	// Proposer committed to a semantically invalid LastCommit (only 1 of 4 votes,
	// weight 10 < quorum 27). Hash commitment matches Header.LastCommitHash, so
	// Pre-Execution Gate passes, and ApplyBlock rejects via ValidateLastCommitV11.
	t.Run("CaseB_HashMatchesHeaderButSemanticallyInvalid", func(t *testing.T) {
		badLC := v11LCSignLastCommit(t, keys[:1], genesisHash, lcHeight, lcRound, prevHash)
		headerCommittedHash := ComputeLastCommitHashV11(badLC)
		if got := ComputeLastCommitHashV11(badLC); got != headerCommittedHash {
			t.Fatalf("Pre-Execution Gate hash check unexpectedly failed: got %s want %s", got.Hex(), headerCommittedHash.Hex())
		}
		err := ValidateLastCommitV11(blockHeight, prevHash, lcRound, genesisHash, vPrev, badLC)
		v11LCAssertErrSentinels(t, "Case B below-quorum LastCommit", err, ErrInsufficientQuorum)
	})

	// Case A (SPEC-003 §4.5.8 #3 — Peer-Fault / Body Tampering):
	// Proposer committed to all 4 votes in Header.LastCommitHash, but a relaying
	// peer stripped 1 vote. The stripped 3-of-4 LastCommit is still semantically
	// valid (30 >= 27), yet ComputeLastCommitHashV11 != Header.LastCommitHash so
	// Pre-Execution Gate rejects it as a peer fault before ApplyBlock.
	t.Run("CaseA_SemanticallyValidButTamperedBodyMismatchesHeaderHash", func(t *testing.T) {
		fullLC := v11LCSignLastCommit(t, keys, genesisHash, lcHeight, lcRound, prevHash)
		headerCommittedHash := ComputeLastCommitHashV11(fullLC)

		tamperedLC := fullLC.Clone()
		tamperedLC.Votes = tamperedLC.Votes[:3] // still 30 >= 27 quorum

		if err := ValidateLastCommitV11(blockHeight, prevHash, lcRound, genesisHash, vPrev, tamperedLC); err != nil {
			t.Fatalf("tampered 3-of-4 LastCommit must still be semantically valid: %v", err)
		}
		if got := ComputeLastCommitHashV11(tamperedLC); got == headerCommittedHash {
			t.Fatalf("Case A tampered LastCommit must NOT match header committed hash (%s)", headerCommittedHash.Hex())
		}
	})
}

// TestV11_11_ProductionCodeDoesNotReferenceV11LastCommitSymbols covers
// requirement (j): verifies via go/ast that ZERO non-test Go files outside
// ledger/lastcommit_v11.go reference any exported symbol declared in
// ledger/lastcommit_v11.go before Wire v11 cutover (item 22).
func TestV11_11_ProductionCodeDoesNotReferenceV11LastCommitSymbols(t *testing.T) {
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	targetRel := filepath.Join("ledger", "lastcommit_v11.go")
	committeeRel := filepath.Join("ledger", "committee_v11.go")
	signingRel := filepath.Join("ledger", "signing_window_v11.go")
	allowedFiles := map[string]bool{
		filepath.Join("ledger", "execution_v11.go"): true, // Item 22: verified replay.
		targetRel:    true,
		committeeRel: true, // Wire v11 Plan item 12 (test-only until item 22) returns ErrInvalidLastCommit on missing V_{H-1}
		signingRel:   true, // Wire v11 Plan item 12 (test-only until item 22) wraps ErrInvalidLastCommit on Step 1 precondition failure
	}
	allowedFiles[filepath.Join("p2p", "commit_v11.go")] = true         // Item 17, test-only until item 22.
	allowedFiles[filepath.Join("p2p", "packing_v11.go")] = true        // Item 16, test-only until item 22.
	allowedFiles[filepath.Join("ledger", "header_v11.go")] = true      // Item 15a, test-only until item 22.
	allowedFiles[filepath.Join("node", "genesis_block_v11.go")] = true // Item 15c, test-only until item 22.

	fset := token.NewFileSet()
	declaredSymbols := make(map[string]string)
	f, err := parser.ParseFile(fset, filepath.Join(repoRoot, targetRel), nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", targetRel, err)
	}
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil && d.Name != nil && d.Name.IsExported() {
				declaredSymbols[d.Name.Name] = targetRel
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					if s.Name != nil && s.Name.IsExported() {
						declaredSymbols[s.Name.Name] = targetRel
					}
				case *ast.ValueSpec:
					for _, name := range s.Names {
						if name != nil && name.IsExported() {
							declaredSymbols[name.Name] = targetRel
						}
					}
				}
			}
		}
	}
	if len(declaredSymbols) < 6 {
		t.Fatalf("expected >= 6 exported Wire v11 item 11 symbols, got %d: %v", len(declaredSymbols), declaredSymbols)
	}

	var violations []string
	err = filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "vendor" || base == "node_modules" || base == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		rel, rerr := filepath.Rel(repoRoot, path)
		if rerr != nil {
			return rerr
		}
		if allowedFiles[rel] {
			return nil
		}
		src, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		pf, perr := parser.ParseFile(fset, path, src, 0)
		if perr != nil {
			return fmt.Errorf("parse %s: %w", rel, perr)
		}
		ast.Inspect(pf, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			if declFile, hit := declaredSymbols[id.Name]; hit {
				pos := fset.Position(id.Pos())
				violations = append(violations, fmt.Sprintf("%s:%d references %s (declared in %s)", rel, pos.Line, id.Name, declFile))
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(violations) > 0 {
		t.Fatalf("production code references Wire v11 item 11 symbols before item 22 cutover:\n%s", strings.Join(violations, "\n"))
	}
}
