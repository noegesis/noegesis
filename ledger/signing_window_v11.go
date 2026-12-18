package ledger

import (
	"fmt"
	"math/bits"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

const (
	// ErrInvalidSigningInfo is returned when ValidatorSigningInfo contains a
	// corrupted entry (bitmap length != (W+7)/8, non-zero trailing padding bits,
	// SignedCount != popcount(WindowBitmap), SignedCount > min(ObservedBlocks, W),
	// or invalid SignedBlocksWindow) (SPEC-005 §5.2, docs/WIRE-V11-PLAN.md item 12).
	ErrInvalidSigningInfo = ncrypto.SentinelError("ledger: invalid ValidatorSigningInfo")
)

// SigningInfoV11 tracks one validator's deterministic Wire v11 signing-window
// ring buffer updated strictly from header-committed Block.LastCommit as Step 1
// of ApplyBlock (SPEC-005 §5.2, SPEC-003 §3.8.2–§3.8.3 & §4.5.8).
//
// Fields match the StateRoot_v1 Wire v11 commitment layout:
//
//	Addr[32] || be64(ObservedBlocks) || be64(SignedCount) || be32(len(WindowBitmap)) || WindowBitmap
//
// Stored by value inside BondingStateV11.ValidatorSigningInfo; WindowBitmap has
// length (SignedBlocksWindow + 7) / 8 with LSB-first bit packing (bit 0 = 0x01,
// bit 7 = 0x80) and zero-padded unused trailing high bits.
//
// Test-only until Wire v11 cutover (docs/WIRE-V11-PLAN.md item 22).
type SigningInfoV11 struct {
	ObservedBlocks uint64
	SignedCount    uint64
	WindowBitmap   []byte
}

// Clone returns a deep copy of si with an isolated WindowBitmap byte slice.
func (si SigningInfoV11) Clone() SigningInfoV11 {
	var bm []byte
	if si.WindowBitmap != nil {
		bm = make([]byte, len(si.WindowBitmap))
		copy(bm, si.WindowBitmap)
	}
	return SigningInfoV11{
		ObservedBlocks: si.ObservedBlocks,
		SignedCount:    si.SignedCount,
		WindowBitmap:   bm,
	}
}

// ApplySigningWindowStepV11 executes Step 1 of Wire v11 ApplyBlock (Cosmos
// BeginBlock order, strictly BEFORE evidence execution, transactions, unbonding
// maturity, and H_final sunset evaluation; SPEC-005 §5.2 & SPEC-003 §4.5.8 #2).
//
// Structural prerequisites (fail-closed; cryptographic signature, quorum,
// round, and BlockHash validation are performed upstream by ValidateLastCommitV11):
//   - blockHeight 0 or 1: lastCommit MUST be nil; makes zero updates (no entries
//     added or deleted).
//   - blockHeight >= 2: lastCommit MUST be non-nil, lastCommit.Height MUST equal
//     blockHeight-1, vPrev (V_{H-1}) MUST be non-nil and non-empty, and every
//     vote's ValidatorAddr in lastCommit.Votes MUST belong to vPrev (never
//     silently ignored). Empty lastCommit.Votes is permitted and records every
//     member of vPrev as absent for this block.
//   - Any existing entry for a member of vPrev whose len(WindowBitmap) != (W+7)/8
//     fails closed with ErrInvalidSigningInfo without mutating s.
//
// Normative update order for blockHeight >= 2 (SPEC-005 §5.2 items 3–4):
//  1. Delete every ValidatorSigningInfo[addr] where addr is NOT in vPrev
//     (iterating addresses in canonical ascending order).
//  2. For each v in vPrev (in canonical ascending Address order):
//     - Initialize zeroed entry if absent (WindowBitmap length = (W+7)/8).
//     - slot = ObservedBlocks % W; byteIdx = slot / 8; mask = uint8(1) << (slot % 8).
//     - oldBit = (WindowBitmap[byteIdx] >> (slot % 8)) & 1.
//     - newBit = 1 iff v.Address appears in lastCommit.Votes (nil precommits are
//     absent from LastCommit and intentionally count as 0).
//     - If ObservedBlocks >= W && oldBit == 1: SignedCount--.
//     - If newBit == 1: WindowBitmap[byteIdx] |= mask; SignedCount++;
//     else: WindowBitmap[byteIdx] &^= mask.
//     - ObservedBlocks++.
//
// Never reads Block.QC. Atomic on error: if any validation check fails, s is
// left unmodified. Test-only until Wire v11 cutover (item 22).
func (s *BondingStateV11) ApplySigningWindowStepV11(
	blockHeight uint64,
	vPrev *ValidatorSet,
	lastCommit *QuorumCertificate,
) error {
	if s == nil {
		return fmt.Errorf("%w: nil BondingStateV11", ErrInvalidSigningInfo)
	}
	w := s.SunsetParams.SignedBlocksWindow
	if w == 0 {
		return fmt.Errorf("%w: SignedBlocksWindow must be >= 1", ErrInvalidSigningInfo)
	}

	// Heights 0 and 1: LastCommit MUST be nil and zero updates are performed.
	if blockHeight == 0 || blockHeight == 1 {
		if lastCommit != nil {
			return fmt.Errorf("%w: %w: block height %d requires nil LastCommit",
				ErrInvalidLastCommit, ErrInvalidBlock, blockHeight)
		}
		return nil
	}

	// Height >= 2 structural prerequisites (fail-closed).
	if lastCommit == nil {
		return fmt.Errorf("%w: %w: block height %d requires non-nil LastCommit",
			ErrInvalidLastCommit, ErrInvalidBlock, blockHeight)
	}
	if vPrev == nil || len(vPrev.Validators) == 0 {
		return fmt.Errorf("%w: %w: nil or empty previous validator set V_%d",
			ErrInvalidLastCommit, ErrInvalidBlock, blockHeight-1)
	}
	expectedHeight := blockHeight - 1
	if lastCommit.Height != expectedHeight {
		return fmt.Errorf("%w: %w: LastCommit height %d != expected %d",
			ErrInvalidLastCommit, ErrInvalidBlock, lastCommit.Height, expectedHeight)
	}

	signed := make(map[ncrypto.Address]bool, len(lastCommit.Votes))
	for i, vote := range lastCommit.Votes {
		if !vPrev.HasValidator(vote.ValidatorAddr) {
			return fmt.Errorf("%w: %w: LastCommit vote %d validator %s not in V_%d",
				ErrInvalidLastCommit, ErrUnknownValidator, i, vote.ValidatorAddr.Short(), expectedHeight)
		}
		signed[vote.ValidatorAddr] = true
	}

	// Pre-validate existing entries for vPrev members before any mutation so
	// direct standalone calls remain atomic on corruption.
	expectedLen := int((w + 7) / 8)
	for _, val := range vPrev.Validators {
		if info, exists := s.ValidatorSigningInfo[val.Address]; exists {
			if len(info.WindowBitmap) != expectedLen {
				return fmt.Errorf("%w: validator %s WindowBitmap length %d != expected %d (W=%d)",
					ErrInvalidSigningInfo, val.Address.Short(), len(info.WindowBitmap), expectedLen, w)
			}
			slot := info.ObservedBlocks % w
			oldBit := (info.WindowBitmap[slot/8] >> (slot % 8)) & 1
			if info.ObservedBlocks >= w && oldBit == 1 && info.SignedCount == 0 {
				return fmt.Errorf("%w: validator %s SignedCount underflow on ring eviction",
					ErrInvalidSigningInfo, val.Address.Short())
			}
		}
	}

	if s.ValidatorSigningInfo == nil {
		s.ValidatorSigningInfo = make(map[ncrypto.Address]SigningInfoV11, len(vPrev.Validators))
	}

	// 1. Delete entries for any address NOT in V_{H-1} (sorted ascending per Invariant #4).
	for _, addr := range ncrypto.SortedAddressKeys(s.ValidatorSigningInfo) {
		if !vPrev.HasValidator(addr) {
			delete(s.ValidatorSigningInfo, addr)
		}
	}

	// 2. Update ring buffer for every v in V_{H-1} (ascending Address order).
	for _, val := range vPrev.Validators {
		info, exists := s.ValidatorSigningInfo[val.Address]
		if !exists {
			info = SigningInfoV11{
				ObservedBlocks: 0,
				SignedCount:    0,
				WindowBitmap:   make([]byte, expectedLen),
			}
		}
		slot := info.ObservedBlocks % w
		byteIdx := slot / 8
		bitPos := slot % 8
		mask := uint8(1) << bitPos
		oldBit := (info.WindowBitmap[byteIdx] >> bitPos) & 1

		if info.ObservedBlocks >= w && oldBit == 1 {
			info.SignedCount--
		}
		if signed[val.Address] {
			info.WindowBitmap[byteIdx] |= mask
			info.SignedCount++
		} else {
			info.WindowBitmap[byteIdx] &^= mask
		}
		info.ObservedBlocks++
		s.ValidatorSigningInfo[val.Address] = info
	}

	return nil
}

// WindowQualifiedV11 reports whether addr currently satisfies the Wire v11
// signing-window liveness predicate WindowQualified(v) (SPEC-005 §5.2):
//   - ValidatorSigningInfo[addr] exists;
//   - ObservedBlocks >= SignedBlocksWindow (W);
//   - SignedCount * 10_000 >= W * uint64(MinSignedPerWindowBps) (pure integer, zero floats).
//
// Used by Wire v11 bootstrap sunset eligibility (Plan item 13).
// Test-only until Wire v11 cutover (item 22).
func (s *BondingStateV11) WindowQualifiedV11(addr ncrypto.Address) bool {
	if s == nil {
		return false
	}
	w := s.SunsetParams.SignedBlocksWindow
	if w == 0 {
		return false
	}
	info, ok := s.ValidatorSigningInfo[addr]
	if !ok {
		return false
	}
	if info.ObservedBlocks < w {
		return false
	}
	return info.SignedCount*10_000 >= w*uint64(s.SunsetParams.MinSignedPerWindowBps)
}

// CheckSigningInfoInvariantsV11 verifies all structural invariants on every
// entry in BondingStateV11.ValidatorSigningInfo (iterated in canonical ascending
// Address order):
//  1. SignedBlocksWindow >= 1 and len(WindowBitmap) == (W+7)/8;
//  2. Unused high padding bits in the final byte of WindowBitmap are all 0;
//  3. SignedCount == popcount(WindowBitmap);
//  4. SignedCount <= min(ObservedBlocks, W).
//
// Intentionally separate from CheckDualConservation (whose semantics stay unchanged).
// Test-only until Wire v11 cutover (item 22).
func (s *BondingStateV11) CheckSigningInfoInvariantsV11() error {
	if s == nil {
		return fmt.Errorf("%w: nil BondingStateV11", ErrInvalidSigningInfo)
	}
	w := s.SunsetParams.SignedBlocksWindow
	if w == 0 {
		return fmt.Errorf("%w: SignedBlocksWindow must be >= 1", ErrInvalidSigningInfo)
	}
	expectedLen := int((w + 7) / 8)
	var padMask uint8
	if rem := w % 8; rem != 0 {
		padMask = ^uint8((1 << rem) - 1)
	}

	for _, addr := range ncrypto.SortedAddressKeys(s.ValidatorSigningInfo) {
		info := s.ValidatorSigningInfo[addr]
		if len(info.WindowBitmap) != expectedLen {
			return fmt.Errorf("%w: validator %s WindowBitmap length %d != expected %d (W=%d)",
				ErrInvalidSigningInfo, addr.Short(), len(info.WindowBitmap), expectedLen, w)
		}
		if padMask != 0 && (info.WindowBitmap[expectedLen-1]&padMask) != 0 {
			return fmt.Errorf("%w: validator %s final bitmap byte 0x%02x has non-zero high padding bits (mask 0x%02x, W=%d)",
				ErrInvalidSigningInfo, addr.Short(), info.WindowBitmap[expectedLen-1], padMask, w)
		}
		var pop uint64
		for _, b := range info.WindowBitmap {
			pop += uint64(bits.OnesCount8(b))
		}
		if info.SignedCount != pop {
			return fmt.Errorf("%w: validator %s SignedCount %d != popcount(WindowBitmap) %d",
				ErrInvalidSigningInfo, addr.Short(), info.SignedCount, pop)
		}
		maxSigned := info.ObservedBlocks
		if w < maxSigned {
			maxSigned = w
		}
		if info.SignedCount > maxSigned {
			return fmt.Errorf("%w: validator %s SignedCount %d > min(ObservedBlocks=%d, W=%d)",
				ErrInvalidSigningInfo, addr.Short(), info.SignedCount, info.ObservedBlocks, w)
		}
	}
	return nil
}
