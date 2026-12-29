package ledger

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/protocol"
)

// v11EmptyLastCommitForHeight returns a structurally valid empty-votes
// LastCommit for ExecuteBlockV11 callers in Wire v11 item 10/11 tests that only
// test committee/LastCommit transitions without populating vote signatures.
func v11EmptyLastCommitForHeight(blockHeight uint64) *QuorumCertificate {
	if blockHeight <= 1 {
		return nil
	}
	return &QuorumCertificate{Height: blockHeight - 1}
}

func v11SWMakeLastCommit(height uint64, signers ...*ncrypto.KeyPair) *QuorumCertificate {
	votes := make([]CommitVote, len(signers))
	for i, kp := range signers {
		votes[i] = CommitVote{ValidatorAddr: kp.Address}
	}
	lc, err := NewLastCommitV11(height, 0, v11LCFillHash(byte(height)), votes)
	if err != nil {
		panic(fmt.Sprintf("v11SWMakeLastCommit(%d): %v", height, err))
	}
	return lc
}

func v11SWNewChain(t *testing.T, keys []*ncrypto.KeyPair, powers []uint64, window uint64, minBps uint32) (*BondingStateV11, *CommitteeStateV11) {
	t.Helper()
	sched, pol, sunset := v11BondTestnetPolicies()
	// Ensure EpochDuration >= window so ValidatePolicyV3 passes for any test W.
	if window > sched.EpochDuration() {
		extra := window - sched.EpochDuration()
		sched.CommitBlocks += extra
		pol.PhaseDurations = sched.ToPhaseDurations()
	}
	sunset.SignedBlocksWindow = window
	sunset.MinSignedPerWindowBps = minBps

	gvs := make([]BootstrapGenesisValidatorV11, len(keys))
	for i, kp := range keys {
		gvs[i] = BootstrapGenesisValidatorV11{
			Address:     kp.Address,
			PubKey:      kp.PublicKeyBytes(),
			VotingPower: powers[i],
		}
	}
	bond, err := NewBondingStateV11("testnet", sched, pol, sunset, gvs, nil)
	if err != nil {
		t.Fatalf("NewBondingStateV11(W=%d, bps=%d): %v", window, minBps, err)
	}
	com, err := NewCommitteeStateV11(bond)
	if err != nil {
		t.Fatalf("NewCommitteeStateV11: %v", err)
	}
	return bond, com
}

func v11SWAssertErrSentinels(t *testing.T, label string, err error, wantSpecific error) {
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

// TestV11_12_HeightsZeroAndOneNoUpdate covers requirement (a):
//   - Block #0 initializes empty ValidatorSigningInfo (len == 0);
//   - H=0 and H=1 with nil lastCommit make zero updates (neither add nor delete);
//   - H=1 with non-nil lastCommit (both empty Votes and populated Votes) is
//     rejected with ErrInvalidLastCommit + ErrInvalidBlock and leaves state unchanged.
func TestV11_12_HeightsZeroAndOneNoUpdate(t *testing.T) {
	keys := v11LCGetSortedKeys(t, 3)
	bond, com := v11SWNewChain(t, keys, []uint64{
		200 * protocol.NoetsPerNOE,
		200 * protocol.NoetsPerNOE,
		200 * protocol.NoetsPerNOE,
	}, 10, 5000)

	if len(bond.ValidatorSigningInfo) != 0 {
		t.Fatalf("genesis ValidatorSigningInfo len = %d, want 0", len(bond.ValidatorSigningInfo))
	}

	// Direct H=0 call with nil -> no-op; non-nil -> rejected.
	if err := bond.ApplySigningWindowStepV11(0, com.Validators, nil); err != nil {
		t.Fatalf("ApplySigningWindowStepV11(H=0, nil): %v", err)
	}
	if len(bond.ValidatorSigningInfo) != 0 {
		t.Fatalf("after H=0, ValidatorSigningInfo len = %d, want 0", len(bond.ValidatorSigningInfo))
	}
	err := bond.ApplySigningWindowStepV11(0, com.Validators, &QuorumCertificate{Height: 0})
	v11SWAssertErrSentinels(t, "H=0 non-nil empty LastCommit", err, ErrInvalidBlock)

	// H=1 via ExecuteBlockV11 with non-nil empty LastCommit -> rejected, state unchanged.
	beforeBond, beforeCom := bond.Clone(), com.Clone()
	_, err = ExecuteBlockV11(bond, com, 1, keys[0].Address, &QuorumCertificate{Height: 0}, nil, nil)
	v11SWAssertErrSentinels(t, "H=1 non-nil empty LastCommit", err, ErrInvalidBlock)
	if !reflect.DeepEqual(bond.ValidatorSigningInfo, beforeBond.ValidatorSigningInfo) || com.Tip != beforeCom.Tip {
		t.Fatalf("H=1 rejection mutated state: tip=%d signingInfoLen=%d", com.Tip, len(bond.ValidatorSigningInfo))
	}

	// H=1 via ExecuteBlockV11 with non-nil populated LastCommit -> rejected, state unchanged.
	popLC := v11SWMakeLastCommit(0, keys[0], keys[1])
	_, err = ExecuteBlockV11(bond, com, 1, keys[0].Address, popLC, nil, nil)
	v11SWAssertErrSentinels(t, "H=1 non-nil populated LastCommit", err, ErrInvalidBlock)
	if !reflect.DeepEqual(bond.ValidatorSigningInfo, beforeBond.ValidatorSigningInfo) || com.Tip != beforeCom.Tip {
		t.Fatalf("H=1 populated rejection mutated state")
	}

	// H=1 via ExecuteBlockV11 with nil LastCommit -> succeeds with ZERO signing-window updates.
	if _, err := ExecuteBlockV11(bond, com, 1, keys[0].Address, nil, nil, nil); err != nil {
		t.Fatalf("ExecuteBlockV11(1, nil): %v", err)
	}
	if len(bond.ValidatorSigningInfo) != 0 {
		t.Fatalf("after H=1, ValidatorSigningInfo len = %d, want 0 (H=1 must make zero updates)", len(bond.ValidatorSigningInfo))
	}
	if err := bond.CheckSigningInfoInvariantsV11(); err != nil {
		t.Fatalf("CheckSigningInfoInvariantsV11 after H=1: %v", err)
	}
}

// TestV11_12_HandWorkedRingBufferGoldenAndModelEquivalence covers requirement (b):
//
// Hand-worked golden (W = 10, MinSignedPerWindowBps = 5000, bitmap = (10+7)/8 = 2 bytes,
// LSB-first bit packing: bit 0 = 0x01, bit 7 = 0x80; unused high bits of byte 1 = 0xFC stay 0):
//
//	Attendance for observations 0..13: [1, 1, 0, 1, 0, 0, 0, 1, 1, 1, 0, 1, 0, 0]
//	  obs 0 (H=2,  slot 0, byte 0, mask 0x01): old=0 new=1 -> [0x01, 0x00], Signed=1, Obs=1
//	  obs 1 (H=3,  slot 1, byte 0, mask 0x02): old=0 new=1 -> [0x03, 0x00], Signed=2, Obs=2
//	  obs 2 (H=4,  slot 2, byte 0, mask 0x04): old=0 new=0 -> [0x03, 0x00], Signed=2, Obs=3
//	  obs 3 (H=5,  slot 3, byte 0, mask 0x08): old=0 new=1 -> [0x0B, 0x00], Signed=3, Obs=4
//	  obs 4 (H=6,  slot 4, byte 0, mask 0x10): old=0 new=0 -> [0x0B, 0x00], Signed=3, Obs=5
//	  obs 5 (H=7,  slot 5, byte 0, mask 0x20): old=0 new=0 -> [0x0B, 0x00], Signed=3, Obs=6
//	  obs 6 (H=8,  slot 6, byte 0, mask 0x40): old=0 new=0 -> [0x0B, 0x00], Signed=3, Obs=7
//	  obs 7 (H=9,  slot 7, byte 0, mask 0x80): old=0 new=1 -> [0x8B, 0x00], Signed=4, Obs=8
//	  obs 8 (H=10, slot 8, byte 1, mask 0x01): old=0 new=1 -> [0x8B, 0x01], Signed=5, Obs=9
//	  obs 9 (H=11, slot 9, byte 1, mask 0x02): old=0 new=1 -> [0x8B, 0x03], Signed=6, Obs=10, Qualified=true (6*10000 >= 10*5000)
//	  obs 10(H=12, slot 0, byte 0, mask 0x01): Obs>=W, old=1, new=0 -> dec, clear -> [0x8A, 0x03], Signed=5, Obs=11, Qualified=true
//	  obs 11(H=13, slot 1, byte 0, mask 0x02): Obs>=W, old=1, new=1 -> dec, set+inc -> [0x8A, 0x03], Signed=5, Obs=12, Qualified=true (5*10000 == 10*5000; catches RV #12 & #13!)
//	  obs 12(H=14, slot 2, byte 0, mask 0x04): Obs>=W, old=0, new=0 -> clear -> [0x8A, 0x03], Signed=5, Obs=13, Qualified=true
//	  obs 13(H=15, slot 3, byte 0, mask 0x08): Obs>=W, old=1, new=0 -> dec, clear -> [0x82, 0x03], Signed=4, Obs=14, Qualified=false (4*10000 < 10*5000)
//
// Also tests W=1, W=8 (exact 1 byte), W=9 (2 bytes with 7 zero padding bits),
// and cross-checks >= 3W pseudo-random blocks against an independent slice model.
func TestV11_12_HandWorkedRingBufferGoldenAndModelEquivalence(t *testing.T) {
	keys := v11LCGetSortedKeys(t, 2)
	powers := []uint64{200 * protocol.NoetsPerNOE, 200 * protocol.NoetsPerNOE}

	t.Run("HandWorkedGolden_W10", func(t *testing.T) {
		bond, com := v11SWNewChain(t, keys, powers, 10, 5000)
		if _, err := ExecuteBlockV11(bond, com, 1, keys[0].Address, nil, nil, nil); err != nil {
			t.Fatalf("ExecuteBlockV11(1): %v", err)
		}

		seq := []int{1, 1, 0, 1, 0, 0, 0, 1, 1, 1, 0, 1, 0, 0}
		type checkpoint struct {
			obs       uint64
			bitmap    []byte
			signed    uint64
			qualified bool
		}
		wantCheckpoints := map[uint64]checkpoint{
			10: {obs: 10, bitmap: []byte{0x8B, 0x03}, signed: 6, qualified: true},
			11: {obs: 11, bitmap: []byte{0x8A, 0x03}, signed: 5, qualified: true},
			12: {obs: 12, bitmap: []byte{0x8A, 0x03}, signed: 5, qualified: true},
			13: {obs: 13, bitmap: []byte{0x8A, 0x03}, signed: 5, qualified: true},
			14: {obs: 14, bitmap: []byte{0x82, 0x03}, signed: 4, qualified: false},
		}

		for i, bit := range seq {
			h := uint64(i + 2)
			var lc *QuorumCertificate
			if bit == 1 {
				lc = v11SWMakeLastCommit(h-1, keys[0], keys[1])
			} else {
				lc = v11SWMakeLastCommit(h-1, keys[1])
			}
			if _, err := ExecuteBlockV11(bond, com, h, keys[0].Address, lc, nil, nil); err != nil {
				t.Fatalf("ExecuteBlockV11(h=%d): %v", h, err)
			}
			if err := bond.CheckSigningInfoInvariantsV11(); err != nil {
				t.Fatalf("invariants failed at h=%d: %v", h, err)
			}
			obs := uint64(i + 1)
			info, ok := bond.ValidatorSigningInfo[keys[0].Address]
			if !ok {
				t.Fatalf("missing entry for keys[0] at obs=%d", obs)
			}
			if obs < 10 && bond.WindowQualifiedV11(keys[0].Address) {
				t.Fatalf("obs=%d < W=10 must not be WindowQualified", obs)
			}
			if cp, has := wantCheckpoints[obs]; has {
				if info.ObservedBlocks != cp.obs {
					t.Fatalf("obs=%d: ObservedBlocks=%d want %d", obs, info.ObservedBlocks, cp.obs)
				}
				if info.SignedCount != cp.signed {
					t.Fatalf("obs=%d: SignedCount=%d want %d", obs, info.SignedCount, cp.signed)
				}
				if !bytes.Equal(info.WindowBitmap, cp.bitmap) {
					t.Fatalf("obs=%d: WindowBitmap=%x want %x", obs, info.WindowBitmap, cp.bitmap)
				}
				if gotQ := bond.WindowQualifiedV11(keys[0].Address); gotQ != cp.qualified {
					t.Fatalf("obs=%d: WindowQualified=%v want %v", obs, gotQ, cp.qualified)
				}
			}
		}
	})

	// Boundary window sizes W=1, W=8 (exact 1 byte), W=9 (2 bytes, 7 high padding bits zero)
	// plus W=10 & W=17 cross-checked for >= 3W blocks against an independent slice reference model.
	for _, tc := range []struct {
		w          uint64
		wantBytes  int
		minBps     uint32
		totalSteps int
	}{
		{w: 1, wantBytes: 1, minBps: 5000, totalSteps: 12},
		{w: 8, wantBytes: 1, minBps: 5000, totalSteps: 32},
		{w: 9, wantBytes: 2, minBps: 5000, totalSteps: 36},
		{w: 10, wantBytes: 2, minBps: 5000, totalSteps: 40},
		{w: 17, wantBytes: 3, minBps: 6000, totalSteps: 60},
	} {
		t.Run(fmt.Sprintf("ModelEquivalence_W%d", tc.w), func(t *testing.T) {
			bond, com := v11SWNewChain(t, keys, powers, tc.w, tc.minBps)
			if _, err := ExecuteBlockV11(bond, com, 1, keys[0].Address, nil, nil, nil); err != nil {
				t.Fatal(err)
			}
			rng := rand.New(rand.NewPCG(20261218, tc.w))
			// Independent simple reference model storing only the sliding tail of up to W attendance bits.
			var history0, history1 []uint8
			var padMask uint8
			if rem := tc.w % 8; rem != 0 {
				padMask = ^uint8((1 << rem) - 1)
			}

			for step := 0; step < tc.totalSteps; step++ {
				h := uint64(step + 2)
				a0 := uint8(rng.IntN(2))
				a1 := uint8(rng.IntN(2))
				var signers []*ncrypto.KeyPair
				if a0 == 1 {
					signers = append(signers, keys[0])
				}
				if a1 == 1 {
					signers = append(signers, keys[1])
				}
				lc := v11SWMakeLastCommit(h-1, signers...)
				if _, err := ExecuteBlockV11(bond, com, h, keys[0].Address, lc, nil, nil); err != nil {
					t.Fatalf("W=%d step=%d h=%d: %v", tc.w, step, h, err)
				}
				if err := bond.CheckSigningInfoInvariantsV11(); err != nil {
					t.Fatalf("W=%d step=%d invariants: %v", tc.w, step, err)
				}

				history0 = append(history0, a0)
				history1 = append(history1, a1)
				if uint64(len(history0)) > tc.w {
					history0 = history0[1:]
					history1 = history1[1:]
				}

				for idx, hist := range [][]uint8{history0, history1} {
					addr := keys[idx].Address
					info := bond.ValidatorSigningInfo[addr]
					if len(info.WindowBitmap) != tc.wantBytes {
						t.Fatalf("W=%d val=%d len(WindowBitmap)=%d want %d", tc.w, idx, len(info.WindowBitmap), tc.wantBytes)
					}
					if padMask != 0 && (info.WindowBitmap[tc.wantBytes-1]&padMask) != 0 {
						t.Fatalf("W=%d val=%d trailing padding bits non-zero: 0x%02x (mask 0x%02x)",
							tc.w, idx, info.WindowBitmap[tc.wantBytes-1], padMask)
					}
					var wantCount uint64
					for _, b := range hist {
						wantCount += uint64(b)
					}
					if info.SignedCount != wantCount {
						t.Fatalf("W=%d step=%d val=%d SignedCount=%d want %d", tc.w, step, idx, info.SignedCount, wantCount)
					}
					if info.ObservedBlocks != uint64(step+1) {
						t.Fatalf("W=%d step=%d val=%d ObservedBlocks=%d want %d", tc.w, step, idx, info.ObservedBlocks, step+1)
					}
					wantQual := uint64(step+1) >= tc.w && wantCount*10_000 >= tc.w*uint64(tc.minBps)
					if gotQual := bond.WindowQualifiedV11(addr); gotQual != wantQual {
						t.Fatalf("W=%d step=%d val=%d WindowQualified=%v want %v (obs=%d signed=%d)",
							tc.w, step, idx, gotQual, wantQual, info.ObservedBlocks, info.SignedCount)
					}
				}
			}
		})
	}
}

// TestV11_12_ExitReEntryAndTombstoneLifecycle covers requirement (c):
// Uses real CommitteeStateV11 + ExecuteBlockV11 flows (never direct map hacks):
//   - Unstake: validator absent starting at V_k keeps and updates its entry at H=k
//     (since V_{k-1} still contains it), and is deleted at H=k+1 (first height where V_{H-1} lacks it).
//   - Re-entry: non-tombstoned validator re-stakes, re-enters active set from zeroed
//     entry (ObservedBlocks=0, SignedCount=0), and requires W full observed blocks before
//     WindowQualifiedV11 becomes true even when signing every block.
//   - Tombstone: evidence tombstones validator v; entry remains and updates while v is
//     still in V_{H-1}, and is deleted at the first height where v is absent from V_{H-1}.
func TestV11_12_ExitReEntryAndTombstoneLifecycle(t *testing.T) {
	keys := v11LCGetSortedKeys(t, 3)
	A, B, C := keys[0], keys[1], keys[2]
	const W uint64 = 4

	t.Run("UnstakeDeleteAtKPlus1ThenReEntryResetsToZero", func(t *testing.T) {
		bond, com := v11SWNewChain(t, keys, []uint64{
			200 * protocol.NoetsPerNOE,
			200 * protocol.NoetsPerNOE,
			200 * protocol.NoetsPerNOE,
		}, W, 5000)
		// Fund B so it can re-stake later (bootstrap weight burns on unstake maturity,
		// so B re-enters using NOE stake).
		bond.Ledger.Mint(B.Address, 300*protocol.NoetsPerNOE)

		// H=1 (empty): V_1 = V_2 = V_3 = {A, B, C}.
		if _, err := ExecuteBlockV11(bond, com, 1, A.Address, nil, nil, nil); err != nil {
			t.Fatal(err)
		}
		// H=2..5 (4 blocks = W): all 3 sign every block -> B becomes WindowQualified!
		for h := uint64(2); h <= 5; h++ {
			lc := v11SWMakeLastCommit(h-1, A, B, C)
			if _, err := ExecuteBlockV11(bond, com, h, A.Address, lc, nil, nil); err != nil {
				t.Fatalf("H=%d: %v", h, err)
			}
			if err := bond.CheckSigningInfoInvariantsV11(); err != nil {
				t.Fatalf("invariants H=%d: %v", h, err)
			}
		}
		if !bond.WindowQualifiedV11(B.Address) || bond.ValidatorSigningInfo[B.Address].ObservedBlocks != 4 {
			t.Fatalf("expected B qualified with obs=4 at H=5, got %+v", bond.ValidatorSigningInfo[B.Address])
		}

		// H=6: B unstakes its entire 200 NOE bootstrap weight -> exits starting at V_8 (k = 8)!
		txUnstakeB, err := NewValidatorUnstakeTx(B, 200*protocol.NoetsPerNOE, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ExecuteBlockV11(bond, com, 6, A.Address, v11SWMakeLastCommit(5, A, B, C), nil, []*Tx{txUnstakeB}); err != nil {
			t.Fatalf("H=6 unstake B: %v", err)
		}
		// H=7: V_6 = {A, B, C}, V_7 = {A, B, C}, V_8 = {A, C}.
		if _, err := ExecuteBlockV11(bond, com, 7, A.Address, v11SWMakeLastCommit(6, A, B, C), nil, nil); err != nil {
			t.Fatalf("H=7: %v", err)
		}
		v7, _ := com.ValidatorSetAtHeight(7)
		v8, _ := com.ValidatorSetAtHeight(8)
		if !v7.HasValidator(B.Address) || v8.HasValidator(B.Address) {
			t.Fatalf("expected B in V_7 and absent from V_8")
		}

		// H=k=8: V_{H-1} = V_7 STILL contains B (whereas V_8 does NOT!).
		// B's entry MUST remain and be updated at H=8 (catches RV #4: deleting by V_H!).
		if _, err := ExecuteBlockV11(bond, com, 8, A.Address, v11SWMakeLastCommit(7, A, B, C), nil, nil); err != nil {
			t.Fatalf("H=8: %v", err)
		}
		if err := bond.CheckSigningInfoInvariantsV11(); err != nil {
			t.Fatalf("invariants H=8: %v", err)
		}
		infoB8, ok := bond.ValidatorSigningInfo[B.Address]
		if !ok || infoB8.ObservedBlocks != 7 {
			t.Fatalf("at H=k=8 (V_7 still has B), B must still exist with obs=7, got ok=%v info=%+v", ok, infoB8)
		}

		// H=k+1=9: V_{H-1} = V_8 does NOT contain B -> B's entry MUST be deleted NOW!
		// (Catches RV #3: never deleting exited validators, and RV #20: deleting only tombstoned validators!)
		if _, err := ExecuteBlockV11(bond, com, 9, A.Address, v11SWMakeLastCommit(8, A, C), nil, nil); err != nil {
			t.Fatalf("H=9: %v", err)
		}
		if err := bond.CheckSigningInfoInvariantsV11(); err != nil {
			t.Fatalf("invariants H=9: %v", err)
		}
		if _, exists := bond.ValidatorSigningInfo[B.Address]; exists {
			t.Fatalf("at H=k+1=9 (first height where B not in V_{H-1}=V_8), B must be deleted from ValidatorSigningInfo")
		}
		if bond.WindowQualifiedV11(B.Address) {
			t.Fatalf("deleted B must not be WindowQualified")
		}

		// H=10: B re-stakes 200 NOE (nonce 1) -> re-enters active committee at V_12!
		txRestakeB, err := NewValidatorStakeTx(B, 200*protocol.NoetsPerNOE, 0, 1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ExecuteBlockV11(bond, com, 10, A.Address, v11SWMakeLastCommit(9, A, C), nil, []*Tx{txRestakeB}); err != nil {
			t.Fatalf("H=10 restake B: %v", err)
		}
		// H=11 (V_10 = {A, C}), H=12 (V_11 = {A, C}): B is NOT in V_{H-1} yet, so still absent.
		for _, h := range []uint64{11, 12} {
			if _, err := ExecuteBlockV11(bond, com, h, A.Address, v11SWMakeLastCommit(h-1, A, C), nil, nil); err != nil {
				t.Fatalf("H=%d: %v", h, err)
			}
			if _, exists := bond.ValidatorSigningInfo[B.Address]; exists {
				t.Fatalf("at H=%d (B not yet in V_{H-1}), B should still have no signing info", h)
			}
		}

		// H=13..16 (V_{H-1} = V_12..V_15 contain B): B signs EVERY block, starting fresh from 0!
		// Must stay NOT WindowQualified for W-1 = 3 blocks (obs 1, 2, 3), and become qualified at obs == W == 4!
		for i := uint64(1); i <= W; i++ {
			h := 12 + i
			if _, err := ExecuteBlockV11(bond, com, h, A.Address, v11SWMakeLastCommit(h-1, A, B, C), nil, nil); err != nil {
				t.Fatalf("H=%d (re-entry obs %d): %v", h, i, err)
			}
			if err := bond.CheckSigningInfoInvariantsV11(); err != nil {
				t.Fatalf("invariants H=%d: %v", h, err)
			}
			info := bond.ValidatorSigningInfo[B.Address]
			if info.ObservedBlocks != i || info.SignedCount != i {
				t.Fatalf("re-entry obs %d: got Observed=%d Signed=%d, want %d/%d", i, info.ObservedBlocks, info.SignedCount, i, i)
			}
			wantQual := i == W
			if gotQual := bond.WindowQualifiedV11(B.Address); gotQual != wantQual {
				t.Fatalf("re-entry obs %d: WindowQualified=%v want %v", i, gotQual, wantQual)
			}
		}
	})

	t.Run("TombstonedValidatorRetainedWhileInVPrevThenDeleted", func(t *testing.T) {
		bond, com := v11SWNewChain(t, keys, []uint64{
			200 * protocol.NoetsPerNOE,
			200 * protocol.NoetsPerNOE,
			200 * protocol.NoetsPerNOE,
		}, W, 5000)
		gen := sha256.Sum256([]byte("v11-12-tombstone"))

		if _, err := ExecuteBlockV11(bond, com, 1, A.Address, nil, nil, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := ExecuteBlockV11(bond, com, 2, A.Address, v11SWMakeLastCommit(1, A, B, C), nil, nil); err != nil {
			t.Fatal(err)
		}
		// H=3: evidence tombstones B -> B leaves at V_5 (still in V_3 and V_4).
		evB := v11BondMakePrevalidatedEvidence(gen, B, 2, 0)
		if _, err := ExecuteBlockV11(bond, com, 3, A.Address, v11SWMakeLastCommit(2, A, B, C), []*EquivocationEvidence{evB}, nil); err != nil {
			t.Fatalf("H=3 slash B: %v", err)
		}
		if !bond.TombstonedValidators[B.Address] {
			t.Fatal("expected B tombstoned at H=3")
		}
		if info, ok := bond.ValidatorSigningInfo[B.Address]; !ok || info.ObservedBlocks != 2 || info.SignedCount != 2 {
			t.Fatalf("at H=3 (B in V_2), expected B retained & updated to 2/2, got ok=%v %+v", ok, info)
		}
		// H=4 (V_3 has B) and H=5 (V_4 still has B): B's entry stays and updates!
		for _, h := range []uint64{4, 5} {
			if _, err := ExecuteBlockV11(bond, com, h, A.Address, v11SWMakeLastCommit(h-1, A, B, C), nil, nil); err != nil {
				t.Fatalf("H=%d: %v", h, err)
			}
			if err := bond.CheckSigningInfoInvariantsV11(); err != nil {
				t.Fatalf("invariants H=%d: %v", h, err)
			}
			if info, ok := bond.ValidatorSigningInfo[B.Address]; !ok || info.ObservedBlocks != h-1 {
				t.Fatalf("at H=%d (B still in V_%d), expected B retained with obs=%d, got ok=%v %+v", h, h-1, h-1, ok, info)
			}
		}
		// H=6: V_{H-1} = V_5 does NOT contain B -> B's entry MUST be deleted!
		if _, err := ExecuteBlockV11(bond, com, 6, A.Address, v11SWMakeLastCommit(5, A, C), nil, nil); err != nil {
			t.Fatalf("H=6: %v", err)
		}
		if err := bond.CheckSigningInfoInvariantsV11(); err != nil {
			t.Fatalf("invariants H=6: %v", err)
		}
		if _, exists := bond.ValidatorSigningInfo[B.Address]; exists {
			t.Fatalf("at H=6 (first height where tombstoned B is absent from V_5), B must be deleted")
		}
	})
}

// TestV11_12_WindowQualifiedBoundaries covers requirement (d):
//   - W=10, 5000 bps: 5/10 true, 4/10 false;
//   - ObservedBlocks = W-1 with all signed: false;
//   - 10000 bps: requires 100% signed (W/W true, (W-1)/W false);
//   - 1 bps: 1/W true, 0/W false;
//   - Missing entry: false;
//   - Mainnet defaults W=1000, 5000 bps: 500/1000 true, 499/1000 false.
func TestV11_12_WindowQualifiedBoundaries(t *testing.T) {
	addr := v11LCFillAddr(0x42)
	missingAddr := v11LCFillAddr(0x99)

	makeState := func(w uint64, bps uint32, obs, signed uint64) *BondingStateV11 {
		return &BondingStateV11{
			SunsetParams: protocol.SunsetPolicyParams{
				SignedBlocksWindow:    w,
				MinSignedPerWindowBps: bps,
			},
			ValidatorSigningInfo: map[ncrypto.Address]SigningInfoV11{
				addr: {
					ObservedBlocks: obs,
					SignedCount:    signed,
					WindowBitmap:   make([]byte, (w+7)/8),
				},
			},
		}
	}

	cases := []struct {
		name   string
		w      uint64
		bps    uint32
		obs    uint64
		signed uint64
		query  ncrypto.Address
		want   bool
	}{
		{"W10_5000bps_5of10_ExactThreshold", 10, 5000, 10, 5, addr, true},
		{"W10_5000bps_4of10_BelowThreshold", 10, 5000, 10, 4, addr, false},
		{"W10_5000bps_ObsWMinus1_AllSigned", 10, 5000, 9, 9, addr, false},
		{"W10_5000bps_ObsHigherThanW_5of10", 10, 5000, 25, 5, addr, true},
		{"W10_10000bps_10of10_FullRequired", 10, 10000, 10, 10, addr, true},
		{"W10_10000bps_9of10_Fails", 10, 10000, 10, 9, addr, false},
		{"W10_1bps_1of10_Passes", 10, 1, 10, 1, addr, true},
		{"W10_1bps_0of10_Fails", 10, 1, 10, 0, addr, false},
		{"W10_MissingEntry_False", 10, 5000, 10, 10, missingAddr, false},
		{"Mainnet_W1000_5000bps_500of1000_True", 1000, 5000, 1000, 500, addr, true},
		{"Mainnet_W1000_5000bps_499of1000_False", 1000, 5000, 1000, 499, addr, false},
		{"Mainnet_W1000_5000bps_999of999_ObsShort", 1000, 5000, 999, 999, addr, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := makeState(tc.w, tc.bps, tc.obs, tc.signed)
			if got := s.WindowQualifiedV11(tc.query); got != tc.want {
				t.Fatalf("%s: WindowQualifiedV11() = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

// TestV11_12_IndependentOfLocalQC covers requirement (e):
// ExecuteBlockV11, AssembleBlockV11, and ApplySigningWindowStepV11 intentionally
// accept NO Block.QC parameter at all (SPEC-005 §5.2 & SPEC-003 §4.5.8 #2:
// local Block.QC subsets vary across nodes and MUST NEVER influence state).
//   - Two nodes holding distinct local QCs (S1 vs S2) execute the same block
//     sequence with the same header-committed LastCommit (S3) -> identical
//     ValidatorSigningInfo (reflect.DeepEqual).
//   - Replacing Block_H's LastCommit with a different valid subset (S1 vs S3)
//     produces a DIFFERENT ValidatorSigningInfo (proving state is driven strictly
//     by the header-committed LastCommit).
func TestV11_12_IndependentOfLocalQC(t *testing.T) {
	keys := v11LCGetSortedKeys(t, 4)
	powers := []uint64{
		200 * protocol.NoetsPerNOE,
		200 * protocol.NoetsPerNOE,
		200 * protocol.NoetsPerNOE,
		200 * protocol.NoetsPerNOE,
	}

	nodeABond, nodeACom := v11SWNewChain(t, keys, powers, 10, 5000)
	nodeBBond, nodeBCom := v11SWNewChain(t, keys, powers, 10, 5000)
	altBond, altCom := v11SWNewChain(t, keys, powers, 10, 5000)

	// Block 1 (nil LastCommit on all nodes).
	for _, pair := range []struct {
		b *BondingStateV11
		c *CommitteeStateV11
	}{{nodeABond, nodeACom}, {nodeBBond, nodeBCom}, {altBond, altCom}} {
		if _, err := ExecuteBlockV11(pair.b, pair.c, 1, keys[0].Address, nil, nil, nil); err != nil {
			t.Fatal(err)
		}
	}

	// Distinct 3-of-4 valid subsets for H=2..5:
	// Node A locally observes S1 = {0,1,2} in Block.QC; Node B locally observes
	// S2 = {0,1,3} in Block.QC; Block_H header commits LastCommit = S3 = {1,2,3}.
	// Because ExecuteBlockV11 does not take Block.QC, Node A and Node B only pass S3.
	for h := uint64(2); h <= 5; h++ {
		localQCA := v11SWMakeLastCommit(h-1, keys[0], keys[1], keys[2]) // S1
		localQCB := v11SWMakeLastCommit(h-1, keys[0], keys[1], keys[3]) // S2
		committedLC := v11SWMakeLastCommit(h-1, keys[1], keys[2], keys[3])
		_ = localQCB

		if _, err := ExecuteBlockV11(nodeABond, nodeACom, h, keys[0].Address, committedLC, nil, nil); err != nil {
			t.Fatalf("nodeA H=%d: %v", h, err)
		}
		if _, err := ExecuteBlockV11(nodeBBond, nodeBCom, h, keys[0].Address, committedLC, nil, nil); err != nil {
			t.Fatalf("nodeB H=%d: %v", h, err)
		}
		if _, err := ExecuteBlockV11(altBond, altCom, h, keys[0].Address, localQCA, nil, nil); err != nil {
			t.Fatalf("alt H=%d: %v", h, err)
		}
		if err := nodeABond.CheckSigningInfoInvariantsV11(); err != nil {
			t.Fatal(err)
		}
		if err := altBond.CheckSigningInfoInvariantsV11(); err != nil {
			t.Fatal(err)
		}
	}

	if !reflect.DeepEqual(nodeABond.ValidatorSigningInfo, nodeBBond.ValidatorSigningInfo) {
		t.Fatalf("Node A and Node B ValidatorSigningInfo diverged despite identical LastCommit:\nA=%+v\nB=%+v",
			nodeABond.ValidatorSigningInfo, nodeBBond.ValidatorSigningInfo)
	}
	if reflect.DeepEqual(nodeABond.ValidatorSigningInfo, altBond.ValidatorSigningInfo) {
		t.Fatalf("different header-committed LastCommit subsets (S3 vs S1) must produce different ValidatorSigningInfo")
	}
}

// TestV11_12_Step1OrderingAndWholeBlockAtomicity covers requirement (f):
//  1. Block H carries evidence that tombstones v while v is in V_{H-1} and signed
//     lastCommit -> after Block H, v's entry reflects the signature (Step 1 ran
//     before evidence using V_{H-1}).
//  2. Block H has BOTH an invalid lastCommit (Step 1 error) AND an invalid tx
//     (Step 2 error) -> ExecuteBlockV11 returns ErrInvalidLastCommit, proving
//     Step 1 runs strictly BEFORE dryBond.ExecuteBlock (catches RV #1!).
//  3. Block H has a valid lastCommit AND a failing tx (or invalid evidence) ->
//     whole block rejected, and ValidatorSigningInfo is DeepEqual to pre-block
//     state (catches RV #18: mutating bond directly instead of dryBond!).
func TestV11_12_Step1OrderingAndWholeBlockAtomicity(t *testing.T) {
	keys := v11LCGetSortedKeys(t, 3)
	A, B, C := keys[0], keys[1], keys[2]
	gen := sha256.Sum256([]byte("v11-12-f-ordering"))

	t.Run("Step1UpdatesValidatorSignedBeforeEvidenceTombstonesIt", func(t *testing.T) {
		bond, com := v11SWNewChain(t, keys, []uint64{
			200 * protocol.NoetsPerNOE,
			200 * protocol.NoetsPerNOE,
			200 * protocol.NoetsPerNOE,
		}, 10, 5000)

		if _, err := ExecuteBlockV11(bond, com, 1, A.Address, nil, nil, nil); err != nil {
			t.Fatal(err)
		}
		// H=2: B signs lastCommit (for H=1) AND Block 2 carries equivocation evidence tombstoning B.
		evB := v11BondMakePrevalidatedEvidence(gen, B, 1, 0)
		lc2 := v11SWMakeLastCommit(1, A, B, C)
		if _, err := ExecuteBlockV11(bond, com, 2, A.Address, lc2, []*EquivocationEvidence{evB}, nil); err != nil {
			t.Fatalf("ExecuteBlockV11(2): %v", err)
		}
		if err := bond.CheckSigningInfoInvariantsV11(); err != nil {
			t.Fatal(err)
		}
		if !bond.TombstonedValidators[B.Address] {
			t.Fatal("expected B tombstoned in Block 2")
		}
		infoB, ok := bond.ValidatorSigningInfo[B.Address]
		if !ok || infoB.ObservedBlocks != 1 || infoB.SignedCount != 1 || infoB.WindowBitmap[0] != 0x01 {
			t.Fatalf("expected B's signing info updated as signed (1/1, 0x01) before tombstone, got ok=%v %+v", ok, infoB)
		}
	})

	t.Run("Step1RunsStrictlyBeforeBondingExecuteBlock", func(t *testing.T) {
		bond, com := v11SWNewChain(t, keys, []uint64{
			200 * protocol.NoetsPerNOE,
			200 * protocol.NoetsPerNOE,
			200 * protocol.NoetsPerNOE,
		}, 10, 5000)
		if _, err := ExecuteBlockV11(bond, com, 1, A.Address, nil, nil, nil); err != nil {
			t.Fatal(err)
		}
		before := bond.Clone()

		// Invalid tx (over-unstake) + invalid lastCommit (nil at H=2):
		// Step 1 MUST fail FIRST with ErrInvalidLastCommit (not ErrInsufficientStakedAmount).
		badTx, err := NewValidatorUnstakeTx(B, 999*protocol.NoetsPerNOE, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, err = ExecuteBlockV11(bond, com, 2, A.Address, nil, nil, []*Tx{badTx})
		v11SWAssertErrSentinels(t, "Step 1 must fail before failing tx in Step 2", err, ErrInvalidBlock)
		if errors.Is(err, ErrInsufficientStakedAmount) {
			t.Fatalf("Step 2 error leaked before Step 1: %v", err)
		}
		if !reflect.DeepEqual(bond.ValidatorSigningInfo, before.ValidatorSigningInfo) {
			t.Fatalf("ValidatorSigningInfo mutated on failure")
		}
	})

	t.Run("FailingTxOrEvidenceRollsBackSigningWindowAtomically", func(t *testing.T) {
		bond, com := v11SWNewChain(t, keys, []uint64{
			200 * protocol.NoetsPerNOE,
			200 * protocol.NoetsPerNOE,
			200 * protocol.NoetsPerNOE,
		}, 10, 5000)
		if _, err := ExecuteBlockV11(bond, com, 1, A.Address, nil, nil, nil); err != nil {
			t.Fatal(err)
		}
		// Advance H=2 so ValidatorSigningInfo is already populated before testing rollback at H=3.
		if _, err := ExecuteBlockV11(bond, com, 2, A.Address, v11SWMakeLastCommit(1, A, B), nil, nil); err != nil {
			t.Fatal(err)
		}
		before := bond.Clone()
		beforeCom := com.Clone()

		// (1) Valid LastCommit + failing tx -> rolled back completely.
		badTx, err := NewValidatorUnstakeTx(B, 999*protocol.NoetsPerNOE, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ExecuteBlockV11(bond, com, 3, A.Address, v11SWMakeLastCommit(2, A, B, C), nil, []*Tx{badTx}); !errors.Is(err, ErrInsufficientStakedAmount) {
			t.Fatalf("expected ErrInsufficientStakedAmount, got %v", err)
		}
		if !reflect.DeepEqual(bond.ValidatorSigningInfo, before.ValidatorSigningInfo) {
			t.Fatalf("ValidatorSigningInfo was NOT rolled back after failing tx:\ngot =%+v\nwant=%+v",
				bond.ValidatorSigningInfo, before.ValidatorSigningInfo)
		}
		assertCommitteeStateV11Equal(t, com, beforeCom)

		// (2) Valid LastCommit + duplicate (invalid) evidence -> rolled back completely.
		ev1 := v11BondMakePrevalidatedEvidence(gen, B, 2, 0)
		ev2 := v11BondMakePrevalidatedEvidence(gen, B, 2, 1)
		if _, err := ExecuteBlockV11(bond, com, 3, A.Address, v11SWMakeLastCommit(2, A, B, C), []*EquivocationEvidence{ev1, ev2}, nil); !errors.Is(err, ErrDuplicateEvidence) {
			t.Fatalf("expected ErrDuplicateEvidence, got %v", err)
		}
		if !reflect.DeepEqual(bond.ValidatorSigningInfo, before.ValidatorSigningInfo) {
			t.Fatalf("ValidatorSigningInfo was NOT rolled back after failing evidence")
		}
		assertCommitteeStateV11Equal(t, com, beforeCom)

		// (3) AssembleBlockV11 passes lastCommit cleanly without mutating state.
		evs, txs, deferred := AssembleBlockV11(bond, com, 3, A.Address, v11SWMakeLastCommit(2, A, B, C), []*EquivocationEvidence{ev1, ev2}, []*Tx{badTx})
		if len(evs) != 1 || evs[0] != ev1 || len(txs) != 0 || len(deferred) != 0 {
			t.Fatalf("unexpected AssembleBlockV11 output: evs=%d txs=%d deferred=%d", len(evs), len(txs), len(deferred))
		}
		if !reflect.DeepEqual(bond.ValidatorSigningInfo, before.ValidatorSigningInfo) {
			t.Fatalf("AssembleBlockV11 mutated ValidatorSigningInfo")
		}
	})
}

// TestV11_12_StructuralPreconditionsAndCommitteeTransition covers requirement (g):
//   - H >= 2 with nil lastCommit -> rejected (ErrInvalidLastCommit + ErrInvalidBlock);
//   - lastCommit.Height == H-2 or H -> rejected (ErrInvalidLastCommit + ErrInvalidBlock);
//   - Vote from address not in V_{H-1} -> rejected (ErrInvalidLastCommit + ErrUnknownValidator);
//   - Real V_{H-1} != V_H transition: vote from new member (only in V_H) rejected;
//     vote from exiting member (only in V_{H-1}) accepted and recorded.
//   - Every failure leaves state completely unmodified.
func TestV11_12_StructuralPreconditionsAndCommitteeTransition(t *testing.T) {
	keys := v11LCGetSortedKeys(t, 4)
	A, B, C, D := keys[0], keys[1], keys[2], keys[3]

	bond, com := v11SWNewChain(t, []*ncrypto.KeyPair{A, B, C}, []uint64{
		100 * protocol.NoetsPerNOE,
		200 * protocol.NoetsPerNOE,
		300 * protocol.NoetsPerNOE,
	}, 10, 5000)
	bond.Ledger.Mint(D.Address, 200*protocol.NoetsPerNOE)

	// H=1 (empty).
	if _, err := ExecuteBlockV11(bond, com, 1, C.Address, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	// H=2: D stakes 200 NOE (joins V_4) and B unstakes 200 NOE (exits V_4).
	txStakeD, _ := NewValidatorStakeTx(D, 200*protocol.NoetsPerNOE, 0, 0)
	txUnstakeB, _ := NewValidatorUnstakeTx(B, 200*protocol.NoetsPerNOE, 0, 0)
	if _, err := ExecuteBlockV11(bond, com, 2, C.Address, v11SWMakeLastCommit(1, A, B, C), nil, []*Tx{txStakeD, txUnstakeB}); err != nil {
		t.Fatal(err)
	}
	// H=3 (empty): now V_3 = {A, B, C} and V_4 = {A, C, D}.
	if _, err := ExecuteBlockV11(bond, com, 3, B.Address, v11SWMakeLastCommit(2, A, B, C), nil, nil); err != nil {
		t.Fatal(err)
	}

	v3, ok := com.ValidatorSetAtHeight(3)
	if !ok || !v3.HasValidator(B.Address) || v3.HasValidator(D.Address) {
		t.Fatal("expected V_3 = {A, B, C}")
	}
	v4, ok := com.ValidatorSetAtHeight(4)
	if !ok || v4.HasValidator(B.Address) || !v4.HasValidator(D.Address) {
		t.Fatal("expected V_4 = {A, C, D}")
	}

	// Execute at H=4: V_{H-1} = V_3 = {A, B, C}, V_H = V_4 = {A, C, D}.
	before := bond.Clone()
	beforeCom := com.Clone()

	// 1. nil lastCommit at H=4 -> rejected, state unchanged.
	_, err := ExecuteBlockV11(bond, com, 4, C.Address, nil, nil, nil)
	v11SWAssertErrSentinels(t, "H=4 nil lastCommit", err, ErrInvalidBlock)
	if !reflect.DeepEqual(bond.ValidatorSigningInfo, before.ValidatorSigningInfo) || com.Tip != beforeCom.Tip {
		t.Fatal("state changed on nil lastCommit")
	}

	// 2. lastCommit.Height == H-2 (2) and H (4) -> rejected, state unchanged (guards RV #17).
	for _, badH := range []uint64{2, 4} {
		_, err = ExecuteBlockV11(bond, com, 4, C.Address, v11SWMakeLastCommit(badH, A, B, C), nil, nil)
		v11SWAssertErrSentinels(t, fmt.Sprintf("H=4 lastCommit.Height=%d", badH), err, ErrInvalidBlock)
		if !reflect.DeepEqual(bond.ValidatorSigningInfo, before.ValidatorSigningInfo) || com.Tip != beforeCom.Tip {
			t.Fatalf("state changed on bad lastCommit.Height=%d", badH)
		}
	}

	// 3. Vote from new member D (only in V_4 = V_H, NOT in V_3 = V_{H-1}) -> rejected with ErrUnknownValidator!
	//    (Guards RV #2 and RV #16!)
	_, err = ExecuteBlockV11(bond, com, 4, C.Address, v11SWMakeLastCommit(3, A, C, D), nil, nil)
	v11SWAssertErrSentinels(t, "H=4 vote from new member D (V_4 only)", err, ErrUnknownValidator)
	if !reflect.DeepEqual(bond.ValidatorSigningInfo, before.ValidatorSigningInfo) || com.Tip != beforeCom.Tip {
		t.Fatal("state changed on unknown voter D")
	}

	// 4. Vote from exiting member B (only in V_3 = V_{H-1}, absent from V_4 = V_H) -> ACCEPTED and counted!
	//    (Also guards RV #2!)
	if _, err := ExecuteBlockV11(bond, com, 4, C.Address, v11SWMakeLastCommit(3, B, C), nil, nil); err != nil {
		t.Fatalf("H=4 with exiting member B + C (in V_3) must succeed: %v", err)
	}
	if err := bond.CheckSigningInfoInvariantsV11(); err != nil {
		t.Fatal(err)
	}
	// B signed H=2, H=3, H=4 -> 3/3; A signed H=2, H=3, absent H=4 -> 2/3; D not yet in V_3 -> absent.
	if got := bond.ValidatorSigningInfo[B.Address]; got.ObservedBlocks != 3 || got.SignedCount != 3 {
		t.Fatalf("exiting member B expected 3/3 at H=4, got %+v", got)
	}
	if got := bond.ValidatorSigningInfo[A.Address]; got.ObservedBlocks != 3 || got.SignedCount != 2 {
		t.Fatalf("absent member A expected 2/3 at H=4, got %+v", got)
	}
	if _, exists := bond.ValidatorSigningInfo[D.Address]; exists {
		t.Fatalf("new member D (not in V_3) must NOT have signing info yet at H=4")
	}
}

// TestV11_12_CloneDeepCopyIsolation covers requirement (h):
// Mutating WindowBitmap bytes, ObservedBlocks, SignedCount, or map entries on a
// Clone() never affects the original BondingStateV11 (guards RV #15).
func TestV11_12_CloneDeepCopyIsolation(t *testing.T) {
	keys := v11LCGetSortedKeys(t, 2)
	bond, com := v11SWNewChain(t, keys, []uint64{
		200 * protocol.NoetsPerNOE,
		200 * protocol.NoetsPerNOE,
	}, 10, 5000)

	if _, err := ExecuteBlockV11(bond, com, 1, keys[0].Address, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ExecuteBlockV11(bond, com, 2, keys[0].Address, v11SWMakeLastCommit(1, keys[0], keys[1]), nil, nil); err != nil {
		t.Fatal(err)
	}

	// Capture independent pre-mutation scalar and byte snapshots (NOT via Clone()).
	origInfo := bond.ValidatorSigningInfo[keys[0].Address]
	origObs := origInfo.ObservedBlocks
	origSigned := origInfo.SignedCount
	origBitmap := append([]byte(nil), origInfo.WindowBitmap...)

	cloned := bond.Clone()
	// Mutate underlying WindowBitmap bytes in-place, replace entry counts, and delete another entry.
	clonedEntry := cloned.ValidatorSigningInfo[keys[0].Address]
	clonedEntry.WindowBitmap[0] ^= 0xFF
	clonedEntry.ObservedBlocks = 999
	clonedEntry.SignedCount = 999
	cloned.ValidatorSigningInfo[keys[0].Address] = clonedEntry
	delete(cloned.ValidatorSigningInfo, keys[1].Address)

	afterInfo, ok := bond.ValidatorSigningInfo[keys[0].Address]
	if !ok {
		t.Fatal("original entry disappeared")
	}
	if afterInfo.ObservedBlocks != origObs || afterInfo.SignedCount != origSigned || !bytes.Equal(afterInfo.WindowBitmap, origBitmap) {
		t.Fatalf("mutating Clone() corrupted original ValidatorSigningInfo: got %+v (bitmap=%x), want obs=%d signed=%d bitmap=%x",
			afterInfo, afterInfo.WindowBitmap, origObs, origSigned, origBitmap)
	}
	if _, ok := bond.ValidatorSigningInfo[keys[1].Address]; !ok {
		t.Fatal("deleting key from Clone() deleted key from original")
	}
}

// TestV11_12_CorruptedWindowRejectionAndInvariants covers requirement (i):
//   - Truncating an existing validator's WindowBitmap by 1 byte causes the next
//     block to fail closed with ErrInvalidSigningInfo and leave state unchanged
//     (positioned at slot 1 / byte 0 so removing the length check would NOT panic,
//     cleanly catching RV #19).
//   - CheckSigningInfoInvariantsV11 detects truncated bitmap, non-zero high
//     padding bits, and SignedCount != popcount(WindowBitmap) separately.
func TestV11_12_CorruptedWindowRejectionAndInvariants(t *testing.T) {
	keys := v11LCGetSortedKeys(t, 2)
	bond, com := v11SWNewChain(t, keys, []uint64{
		200 * protocol.NoetsPerNOE,
		200 * protocol.NoetsPerNOE,
	}, 10, 5000) // W=10 -> 2-byte bitmap; byte 1 high 6 bits (0xFC) are padding.

	if _, err := ExecuteBlockV11(bond, com, 1, keys[0].Address, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	// H=2: ObservedBlocks=1 -> next block (H=3) writes slot=1 -> byteIdx=0!
	if _, err := ExecuteBlockV11(bond, com, 2, keys[0].Address, v11SWMakeLastCommit(1, keys[0], keys[1]), nil, nil); err != nil {
		t.Fatal(err)
	}

	// 1. Truncate keys[0]'s 2-byte bitmap to 1 byte (byte 0 still exists so slot 1
	//    would NOT panic if the length guard were missing — cleanly catches RV #19!).
	t.Run("TruncatedBitmapRejectedOnNextBlock", func(t *testing.T) {
		corruptBond := bond.Clone()
		corruptCom := com.Clone()
		entry := corruptBond.ValidatorSigningInfo[keys[0].Address]
		entry.WindowBitmap = entry.WindowBitmap[:1]
		corruptBond.ValidatorSigningInfo[keys[0].Address] = entry

		before := corruptBond.Clone()
		_, err := ExecuteBlockV11(corruptBond, corruptCom, 3, keys[0].Address, v11SWMakeLastCommit(2, keys[0], keys[1]), nil, nil)
		if !errors.Is(err, ErrInvalidSigningInfo) {
			t.Fatalf("truncated bitmap: got err=%v, want ErrInvalidSigningInfo", err)
		}
		if !reflect.DeepEqual(corruptBond.ValidatorSigningInfo, before.ValidatorSigningInfo) || corruptCom.Tip != 2 {
			t.Fatal("state mutated after ErrInvalidSigningInfo rejection")
		}
		if err := corruptBond.CheckSigningInfoInvariantsV11(); !errors.Is(err, ErrInvalidSigningInfo) {
			t.Fatalf("CheckSigningInfoInvariantsV11(truncated): got %v, want ErrInvalidSigningInfo", err)
		}
	})

	// 2. Non-zero high padding bit in final byte -> CheckSigningInfoInvariantsV11 fails.
	t.Run("NonZeroPaddingBitDetected", func(t *testing.T) {
		corruptBond := bond.Clone()
		entry := corruptBond.ValidatorSigningInfo[keys[0].Address]
		entry.ObservedBlocks = 10     // Full window: SignedCount=2 is within the limit.
		entry.WindowBitmap[1] |= 0x04 // bit 10 is padding for W=10
		entry.SignedCount++           // keep popcount matching so ONLY padding check fires
		corruptBond.ValidatorSigningInfo[keys[0].Address] = entry

		if err := corruptBond.CheckSigningInfoInvariantsV11(); !errors.Is(err, ErrInvalidSigningInfo) {
			t.Fatalf("CheckSigningInfoInvariantsV11(non-zero padding): got %v, want ErrInvalidSigningInfo", err)
		}
	})

	t.Run("SignedCountExceedsObservedBlocks", func(t *testing.T) {
		corruptBond := bond.Clone()
		entry := corruptBond.ValidatorSigningInfo[keys[0].Address]
		// Slot 1 is in the window but not yet observed. Popcount still
		// matches SignedCount and every padding bit remains zero.
		entry.WindowBitmap[0] |= 0x02
		entry.SignedCount++
		corruptBond.ValidatorSigningInfo[keys[0].Address] = entry
		if err := corruptBond.CheckSigningInfoInvariantsV11(); !errors.Is(err, ErrInvalidSigningInfo) {
			t.Fatalf("SignedCount > ObservedBlocks: got %v, want ErrInvalidSigningInfo", err)
		}
	})

	// 3. SignedCount != popcount(WindowBitmap) -> CheckSigningInfoInvariantsV11 fails.
	t.Run("SignedCountPopcountMismatchDetected", func(t *testing.T) {
		corruptBond := bond.Clone()
		entry := corruptBond.ValidatorSigningInfo[keys[0].Address]
		entry.SignedCount = 0 // bitmap still has 1 bit set (0x01)
		corruptBond.ValidatorSigningInfo[keys[0].Address] = entry

		if err := corruptBond.CheckSigningInfoInvariantsV11(); !errors.Is(err, ErrInvalidSigningInfo) {
			t.Fatalf("CheckSigningInfoInvariantsV11(popcount mismatch): got %v, want ErrInvalidSigningInfo", err)
		}
	})
}

// TestV11_12_ProductionCodeDoesNotReferenceV11SigningWindowSymbols covers
// requirement (j): verifies via go/ast that ZERO non-test Go files outside
// ledger/signing_window_v11.go, ledger/bonding_v11.go, and ledger/committee_v11.go
// reference any exported symbol declared in ledger/signing_window_v11.go before
// Wire v11 cutover (item 22).
func TestV11_12_ProductionCodeDoesNotReferenceV11SigningWindowSymbols(t *testing.T) {
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	targetRel := filepath.Join("ledger", "signing_window_v11.go")
	bondingRel := filepath.Join("ledger", "bonding_v11.go")
	committeeRel := filepath.Join("ledger", "committee_v11.go")
	allowedFiles := map[string]bool{
		targetRel:    true,
		bondingRel:   true, // Wire v11 Plan item 09 (test-only until item 22) holds SigningInfoV11 field
		committeeRel: true, // Wire v11 Plan item 10 (test-only until item 22) invokes Step 1 inside ExecuteBlockV11
	}
	allowedFiles[filepath.Join("ledger", "recovery_v12.go")] = true   // D7: isolated checkpoint validation.
	allowedFiles[filepath.Join("ledger", "state_root_v11.go")] = true // Item 15b, test-only until item 22.

	fset := token.NewFileSet()
	declaredSymbols := make(map[string]string)
	f, err := parser.ParseFile(fset, filepath.Join(repoRoot, targetRel), nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", targetRel, err)
	}
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Name != nil && d.Name.IsExported() && d.Name.Name != "Clone" {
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
	if len(declaredSymbols) < 5 {
		t.Fatalf("expected >= 5 exported Wire v11 item 12 symbols, got %d: %v", len(declaredSymbols), declaredSymbols)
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
		t.Fatalf("production code references Wire v11 item 12 symbols before item 22 cutover:\n%s", strings.Join(violations, "\n"))
	}
}
