package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/bits"
	"sort"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

const (
	// ErrInvalidSamplingWeight is returned when a weighted-sampling candidate
	// has weight == 0 or weight > MaxExamDocBytesBound (2^60 - 1).
	ErrInvalidSamplingWeight = ncrypto.SentinelError("protocol: invalid weighted-sampling document weight")
)

// WeightedDocCandidate represents one document in a SPEC-004 Appendix A
// weighted-sampling pool. Weight is the document's raw byte length, strictly
// bounded to [1, MaxExamDocBytesBound] (< 2^60) so 128-bit cross-multiplication
// never overflows.
//
// Phase gate note: this file is a pure library implementation of SPEC-004
// Appendix A and is NOT wired into ledger consensus while Phase B stays frozen.
type WeightedDocCandidate struct {
	ContentHash ncrypto.Hash
	Weight      uint64
}

// NegLog2Q62 computes E = (64 - log2(u)) * 2^62 as an exact unsigned 128-bit
// pair (eHi, eLo) using Turner (2010) bit-by-bit squaring ("A fast binary
// logarithm algorithm", IEEE Signal Processing Magazine, 27(5), 2010).
// Pure integer, zero floating-point arithmetic.
//
// Precondition: u >= 1 (guaranteed when derived as be64(h[0:8]) | 1).
// Returns eHi in [0, 16] with (eHi*2^64 + eLo) in [1, 2^68].
func NegLog2Q62(u uint64) (eHi, eLo uint64) {
	if u == 0 {
		u = 1
	}
	lz := uint64(bits.LeadingZeros64(u)) // lz in [0, 63]; floor(log2(u)) = 63 - lz
	// Normalize m = u << lz into [2^63, 2^64 - 1], representing M = m / 2^63 in [1, 2).
	m := u << lz
	var fracQ62 uint64
	for i := 0; i < 62; i++ {
		hi, lo := bits.Mul64(m, m) // m^2 in [2^126, 2^128)
		fracQ62 <<= 1
		if hi>>63 == 1 {
			// M^2 >= 2 => next binary digit of log2(M) is 1, M <- M^2 / 2.
			fracQ62 |= 1
			m = hi
		} else {
			// M^2 < 2 => next binary digit of log2(M) is 0, M <- M^2.
			m = (hi << 1) | (lo >> 63)
		}
	}
	// E = 64 - log2(u) = (lz + 1) - fracQ62 / 2^62, scaled by 2^62.
	intPart := lz + 1 // in [1, 64]
	hi := intPart >> 2
	lo := intPart << 62
	var borrow uint64
	eLo, borrow = bits.Sub64(lo, fracQ62, 0)
	eHi = hi - borrow
	return eHi, eLo
}

// CompareWeightedKeys compares E_a / w_a vs E_b / w_b without division via
// exact 128-bit cross-multiplication (E_a * w_b vs E_b * w_a), breaking exact
// ties by tieA vs tieB ascending (h_i = SHA256(Seed || ContentHash_i)).
//
// Overflow safety: for all valid weights w in [1, 2^60 - 1] (enforced by
// MaxExamDocBytesBound and ExamOracleParams.Validate()), eHi <= 16 and
// pHi + eHi*w <= 16*w < 2^64, so (pHi, pLo) is exact with zero overflow.
func CompareWeightedKeys(
	eHiA, eLoA, wA uint64, tieA [32]byte,
	eHiB, eLoB, wB uint64, tieB [32]byte,
) int {
	pHiA, pLoA := bits.Mul64(eLoA, wB)
	pHiA += eHiA * wB

	pHiB, pLoB := bits.Mul64(eLoB, wA)
	pHiB += eHiB * wA

	if pHiA < pHiB {
		return -1
	}
	if pHiA > pHiB {
		return 1
	}
	if pLoA < pLoB {
		return -1
	}
	if pLoA > pLoB {
		return 1
	}
	return bytes.Compare(tieA[:], tieB[:])
}

type scoredDocKey struct {
	doc WeightedDocCandidate
	eHi uint64
	eLo uint64
	tie [32]byte
}

// RankWeightedDocs deterministically ranks docs for weighted sampling without
// replacement per SPEC-004 Appendix A (Efraimidis–Spirakis exponential keys
// E_i / w_i in Q62 Turner 2010 log2 with 128-bit cross-multiplication and
// seed-bound tie-breaking). Input docs is never mutated.
func RankWeightedDocs(seed ncrypto.Hash, docs []WeightedDocCandidate) ([]WeightedDocCandidate, error) {
	if len(docs) == 0 {
		return nil, nil
	}
	scored := make([]scoredDocKey, len(docs))
	var preimage [64]byte
	copy(preimage[:32], seed[:])
	for i, d := range docs {
		if d.Weight == 0 || d.Weight > MaxExamDocBytesBound {
			return nil, fmt.Errorf("%w: doc[%d] weight %d out of [1, %d]", ErrInvalidSamplingWeight, i, d.Weight, MaxExamDocBytesBound)
		}
		copy(preimage[32:], d.ContentHash[:])
		h := sha256.Sum256(preimage[:])
		u := binary.BigEndian.Uint64(h[0:8]) | 1
		eHi, eLo := NegLog2Q62(u)
		scored[i] = scoredDocKey{
			doc: d,
			eHi: eHi,
			eLo: eLo,
			tie: h,
		}
	}
	sort.Slice(scored, func(i, j int) bool {
		return CompareWeightedKeys(
			scored[i].eHi, scored[i].eLo, scored[i].doc.Weight, scored[i].tie,
			scored[j].eHi, scored[j].eLo, scored[j].doc.Weight, scored[j].tie,
		) < 0
	})
	out := make([]WeightedDocCandidate, len(scored))
	for i, s := range scored {
		out[i] = s.doc
	}
	return out, nil
}

// SelectWeightedDocs returns the top min(k, len(docs)) documents sampled
// without replacement by weight per SPEC-004 Appendix A. Pure library function
// (not wired into ledger consensus during Phase A).
func SelectWeightedDocs(seed ncrypto.Hash, docs []WeightedDocCandidate, k int) ([]WeightedDocCandidate, error) {
	if k < 0 {
		return nil, fmt.Errorf("%w: negative sample size %d", ErrInvalidSamplingWeight, k)
	}
	if k == 0 || len(docs) == 0 {
		return nil, nil
	}
	ranked, err := RankWeightedDocs(seed, docs)
	if err != nil {
		return nil, err
	}
	if k < len(ranked) {
		return ranked[:k], nil
	}
	return ranked, nil
}
