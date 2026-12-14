package crypto

import (
	"encoding/binary"
)

const (
	// SPEC-003 §5.3 domain separation tags for the ZIP-221 / FlyClient HistoryRoot MMR.
	DomainMMREmpty = "noegesis/v1/mmr-empty"
	DomainMMRLeaf  = "noegesis/v1/mmr-leaf"
	DomainMMRNode  = "noegesis/v1/mmr-node"
	DomainMMRBag   = "noegesis/v1/mmr-bag"
	DomainMMRRoot  = "noegesis/v1/mmr-root"

	ErrMMRHeightOutOfRange = SentinelError("crypto: mmr height out of range")
	ErrMMRCountOverflow    = SentinelError("crypto: mmr leaf count overflow")
)

// MMREmptyRoot returns the canonical HistoryRoot for an empty MMR (count == 0).
func MMREmptyRoot() Hash {
	return DomainHash(DomainMMREmpty)
}

// HashMMRLeaf computes MMRLeaf(height, blockHash) = DomainHash("noegesis/v1/mmr-leaf", be64(height) || blockHash).
func HashMMRLeaf(height uint64, blockHash Hash) Hash {
	var hBuf [8]byte
	binary.BigEndian.PutUint64(hBuf[:], height)
	return DomainHash(DomainMMRLeaf, hBuf[:], blockHash[:])
}

// HashMMRNode computes MMRNode(level, left, right) = DomainHash("noegesis/v1/mmr-node", uint8(level) || left || right).
func HashMMRNode(level uint8, left, right Hash) Hash {
	var lvl [1]byte
	lvl[0] = level
	return DomainHash(DomainMMRNode, lvl[:], left[:], right[:])
}

// HashMMRBag computes MMRBag(leftPeak, acc) = DomainHash("noegesis/v1/mmr-bag", leftPeak || acc).
func HashMMRBag(leftPeak, acc Hash) Hash {
	return DomainHash(DomainMMRBag, leftPeak[:], acc[:])
}

// HashMMRRoot computes MMRRoot(count, bagged) = DomainHash("noegesis/v1/mmr-root", be64(count) || bagged).
func HashMMRRoot(count uint64, bagged Hash) Hash {
	var cBuf [8]byte
	binary.BigEndian.PutUint64(cBuf[:], count)
	return DomainHash(DomainMMRRoot, cBuf[:], bagged[:])
}

type mmrPeak struct {
	level uint8
	hash  Hash
}

// HistoryMMR is an append-only, peak-only Merkle Mountain Range accumulator
// implementing SPEC-003 §5.3 (Zcash ZIP-221 / FlyClient). It retains only the
// O(log N) current peaks (at most 64 entries) and never stores all leaves.
type HistoryMMR struct {
	count uint64
	peaks []mmrPeak
}

// NewHistoryMMR returns an empty HistoryMMR (count == 0).
func NewHistoryMMR() *HistoryMMR {
	return &HistoryMMR{}
}

// Count returns the total number of leaves appended to m.
func (m *HistoryMMR) Count() uint64 {
	if m == nil {
		return 0
	}
	return m.count
}

// PeakCount returns the number of peaks currently stored in m (equals popcount(Count()) <= 64).
func (m *HistoryMMR) PeakCount() int {
	if m == nil {
		return 0
	}
	return len(m.peaks)
}

// Peaks returns a copy of the current peak hashes ordered strictly left-to-right
// from tallest peak to shortest peak.
func (m *HistoryMMR) Peaks() []Hash {
	if m == nil || len(m.peaks) == 0 {
		return nil
	}
	out := make([]Hash, len(m.peaks))
	for i, pk := range m.peaks {
		out[i] = pk.hash
	}
	return out
}

// Clone returns an independent copy of m.
func (m *HistoryMMR) Clone() *HistoryMMR {
	if m == nil {
		return nil
	}
	cp := &HistoryMMR{count: m.count}
	if len(m.peaks) > 0 {
		cp.peaks = append([]mmrPeak(nil), m.peaks...)
	}
	return cp
}

// Append adds the next sequential block header hash at height m.Count() and
// merges equal-level peaks right-to-left, retaining only the O(log N) peak stack.
func (m *HistoryMMR) Append(blockHash Hash) error {
	if m.count == ^uint64(0) {
		return ErrMMRCountOverflow
	}
	cur := mmrPeak{
		level: 0,
		hash:  HashMMRLeaf(m.count, blockHash),
	}
	for len(m.peaks) > 0 && m.peaks[len(m.peaks)-1].level == cur.level {
		left := m.peaks[len(m.peaks)-1]
		m.peaks = m.peaks[:len(m.peaks)-1]
		nextLevel := cur.level + 1
		cur = mmrPeak{
			level: nextLevel,
			hash:  HashMMRNode(nextLevel, left.hash, cur.hash),
		}
	}
	m.peaks = append(m.peaks, cur)
	m.count++
	return nil
}

// Root computes the canonical SPEC-003 §5.3 HistoryRoot using the fixed
// right-to-left peak bagging order.
func (m *HistoryMMR) Root() Hash {
	if m == nil || m.count == 0 || len(m.peaks) == 0 {
		return MMREmptyRoot()
	}
	acc := m.peaks[len(m.peaks)-1].hash
	for i := len(m.peaks) - 2; i >= 0; i-- {
		acc = HashMMRBag(m.peaks[i].hash, acc)
	}
	return HashMMRRoot(m.count, acc)
}

// ComputeHistoryMMRRoot computes the SPEC-003 §5.3 HistoryRoot for blockHashes[0..count-1].
func ComputeHistoryMMRRoot(blockHashes []Hash) Hash {
	m := NewHistoryMMR()
	for _, h := range blockHashes {
		_ = m.Append(h)
	}
	return m.Root()
}

// MMRInclusionProof proves inclusion of leaf (height, blockHash) inside an MMR
// committing blockHashes[0..count-1] per SPEC-003 §5.3.
type MMRInclusionProof struct {
	PeakSiblings []Hash
	LeftPeaks    []Hash
	RightPeaks   []Hash
}

// BuildMMRInclusionProof constructs the canonical SPEC-003 §5.3 inclusion proof
// for leaf height within blockHashes[0..len(blockHashes)-1].
func BuildMMRInclusionProof(blockHashes []Hash, height uint64) (*MMRInclusionProof, error) {
	count := uint64(len(blockHashes))
	if count == 0 || height >= count {
		return nil, ErrMMRHeightOutOfRange
	}

	targetPeakIdx, targetPeakLevel, localIdx, numPeaks, ok := mmrLocatePeak(count, height)
	if !ok {
		return nil, ErrMMRHeightOutOfRange
	}

	proof := &MMRInclusionProof{}
	if targetPeakLevel > 0 {
		proof.PeakSiblings = make([]Hash, targetPeakLevel)
	}
	if targetPeakIdx > 0 {
		proof.LeftPeaks = make([]Hash, 0, targetPeakIdx)
	}
	if rightCount := numPeaks - 1 - targetPeakIdx; rightCount > 0 {
		proof.RightPeaks = make([]Hash, 0, rightCount)
	}

	var offset uint64
	peakIdx := 0
	for bit := 63; bit >= 0; bit-- {
		if (count>>uint(bit))&1 == 0 {
			continue
		}
		size := uint64(1) << uint(bit)
		switch {
		case peakIdx < targetPeakIdx:
			proof.LeftPeaks = append(proof.LeftPeaks, mmrSubtreeRoot(blockHashes, offset, uint8(bit)))
		case peakIdx > targetPeakIdx:
			proof.RightPeaks = append(proof.RightPeaks, mmrSubtreeRoot(blockHashes, offset, uint8(bit)))
		default:
			mmrFillPeakSiblings(blockHashes, offset, uint8(bit), localIdx, proof.PeakSiblings)
		}
		offset += size
		peakIdx++
	}
	return proof, nil
}

// VerifyMMRInclusionProof verifies that proof proves leaf (height, blockHash)
// against the committed HistoryRoot for count leaves (SPEC-003 §5.3).
//
// Safe for all 64-bit count values up to math.MaxUint64 without integer overflow
// or count-proportional allocation: all three proof slice lengths are strictly
// verified against the bit decomposition of count before performing any hash.
func VerifyMMRInclusionProof(root Hash, count, height uint64, blockHash Hash, proof *MMRInclusionProof) bool {
	if proof == nil || count == 0 || height >= count {
		return false
	}

	targetPeakIdx, targetPeakLevel, localIdx, numPeaks, ok := mmrLocatePeak(count, height)
	if !ok {
		return false
	}

	// Strictly check all three list lengths BEFORE executing any hash.
	if len(proof.PeakSiblings) != targetPeakLevel {
		return false
	}
	if len(proof.LeftPeaks) != targetPeakIdx {
		return false
	}
	if len(proof.RightPeaks) != numPeaks-1-targetPeakIdx {
		return false
	}

	cur := HashMMRLeaf(height, blockHash)
	for lvl := 0; lvl < targetPeakLevel; lvl++ {
		if (localIdx>>uint(lvl))&1 == 1 {
			cur = HashMMRNode(uint8(lvl+1), proof.PeakSiblings[lvl], cur)
		} else {
			cur = HashMMRNode(uint8(lvl+1), cur, proof.PeakSiblings[lvl])
		}
	}

	var allPeaks [64]Hash
	copy(allPeaks[0:targetPeakIdx], proof.LeftPeaks)
	allPeaks[targetPeakIdx] = cur
	copy(allPeaks[targetPeakIdx+1:numPeaks], proof.RightPeaks)

	acc := allPeaks[numPeaks-1]
	for i := numPeaks - 2; i >= 0; i-- {
		acc = HashMMRBag(allPeaks[i], acc)
	}
	return HashMMRRoot(count, acc) == root
}

// mmrLocatePeak decomposes count into its 1-bits (MSB to LSB) and locates the
// unique peak covering height without overflowing uint64 even when count == ^uint64(0).
func mmrLocatePeak(count, height uint64) (targetPeakIdx int, targetPeakLevel int, localIdx uint64, numPeaks int, ok bool) {
	if count == 0 || height >= count {
		return 0, 0, 0, 0, false
	}
	var peakOffset uint64
	found := false
	for bit := 63; bit >= 0; bit-- {
		if (count>>uint(bit))&1 == 0 {
			continue
		}
		numPeaks++
		if !found {
			size := uint64(1) << uint(bit)
			// Safe because peakOffset <= height < count <= ^uint64(0):
			// if height-peakOffset >= size, then peakOffset+size <= height < ^uint64(0).
			if height-peakOffset < size {
				found = true
				targetPeakIdx = numPeaks - 1
				targetPeakLevel = bit
				localIdx = height - peakOffset
			} else {
				peakOffset += size
			}
		}
	}
	return targetPeakIdx, targetPeakLevel, localIdx, numPeaks, found
}

// mmrSubtreeRoot computes the root of a perfect binary subtree of height level
// covering blockHashes[offset : offset+(1<<level)] without allocating per level.
func mmrSubtreeRoot(blockHashes []Hash, offset uint64, level uint8) Hash {
	if level == 0 {
		return HashMMRLeaf(offset, blockHashes[offset])
	}
	half := uint64(1) << (level - 1)
	left := mmrSubtreeRoot(blockHashes, offset, level-1)
	right := mmrSubtreeRoot(blockHashes, offset+half, level-1)
	return HashMMRNode(level, left, right)
}

// mmrFillPeakSiblings populates dst[0..level-1] with the bottom-up sibling
// subtree hashes along the path to localIdx inside the perfect binary subtree
// rooted at [offset, offset+(1<<level)).
func mmrFillPeakSiblings(blockHashes []Hash, offset uint64, level uint8, localIdx uint64, dst []Hash) {
	curOff := offset
	for lvl := int(level); lvl > 0; lvl-- {
		half := uint64(1) << uint(lvl-1)
		if (localIdx>>uint(lvl-1))&1 == 1 {
			dst[lvl-1] = mmrSubtreeRoot(blockHashes, curOff, uint8(lvl-1))
			curOff += half
		} else {
			dst[lvl-1] = mmrSubtreeRoot(blockHashes, curOff+half, uint8(lvl-1))
		}
	}
}
