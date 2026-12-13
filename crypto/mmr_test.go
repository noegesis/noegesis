package crypto

import (
	"encoding/binary"
	"math"
	"math/bits"
	"runtime"
	"sync"
	"testing"
)

func testMMRBlockHash(h uint64) Hash {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], h)
	return DomainHash("noegesis/v1/test-mmr-block", b[:])
}

// refComputeMMRRoot is a straightforward from-scratch reference implementation
// kept strictly inside tests: it builds every peak directly from the full leaf
// slice on every call and bags peaks right-to-left per SPEC-003 §5.3.
func refComputeMMRRoot(leaves []Hash) Hash {
	count := uint64(len(leaves))
	if count == 0 {
		return MMREmptyRoot()
	}
	var peaks []Hash
	var offset uint64
	for bit := 63; bit >= 0; bit-- {
		if (count>>uint(bit))&1 == 0 {
			continue
		}
		size := uint64(1) << uint(bit)
		layer := make([]Hash, size)
		for i := uint64(0); i < size; i++ {
			layer[i] = HashMMRLeaf(offset+i, leaves[offset+i])
		}
		for lvl := uint8(1); len(layer) > 1; lvl++ {
			next := make([]Hash, len(layer)/2)
			for i := 0; i < len(layer); i += 2 {
				next[i/2] = HashMMRNode(lvl, layer[i], layer[i+1])
			}
			layer = next
		}
		peaks = append(peaks, layer[0])
		offset += size
	}
	acc := peaks[len(peaks)-1]
	for i := len(peaks) - 2; i >= 0; i-- {
		acc = HashMMRBag(peaks[i], acc)
	}
	return HashMMRRoot(count, acc)
}

func TestV11_14_MMRGoldenRootsAndProofs(t *testing.T) {
	// SPEC-003 §5.3 Normative MMR Golden Vectors (7 roots + 2 proofs).
	wantRoots := map[uint64]string{
		0: "3c69af03ac97abd31b455a05ccad884a5d5566b64f16208cc9ac580d515d57d0",
		1: "c74d55ef0170c0ae2facdaee7dc057cc88fb9b014d63c90bc4f0e487114b24b7",
		2: "eb6497b034a80ed53c622ecccfcf2d8c7529f15bb1c9861cf2bd5c8e9183ccec",
		3: "28c238fefa263b36a0845189b9a545f0d3cc15432983dd88e5e7950326d2b83d",
		4: "8f7a4b391c64c4031c54ef97107bd59765dc6fbe80fc098d0f4ee16003e25302",
		5: "da5a0edc656ddc6f773c4cb5372815bc42b247c58a3f5f6368683d44677e828f",
		7: "2b7b76bba06826a42d8e10bd6415b07eab217ada839d224e206093758249ef96",
	}

	leaves := make([]Hash, 7)
	for i := range leaves {
		leaves[i] = testMMRBlockHash(uint64(i))
	}

	mmr := NewHistoryMMR()
	for count := uint64(0); count <= 7; count++ {
		if want, ok := wantRoots[count]; ok {
			if got := mmr.Root().Hex(); got != want {
				t.Fatalf("HistoryMMR.Root() at count=%d = %s, want %s", count, got, want)
			}
			if got := ComputeHistoryMMRRoot(leaves[:count]).Hex(); got != want {
				t.Fatalf("ComputeHistoryMMRRoot(count=%d) = %s, want %s", count, got, want)
			}
			if got := refComputeMMRRoot(leaves[:count]).Hex(); got != want {
				t.Fatalf("refComputeMMRRoot(count=%d) = %s, want %s", count, got, want)
			}
		}
		if mmr.PeakCount() != bits.OnesCount64(count) {
			t.Fatalf("count=%d: PeakCount()=%d != popcount=%d", count, mmr.PeakCount(), bits.OnesCount64(count))
		}
		if count < 7 {
			if err := mmr.Append(leaves[count]); err != nil {
				t.Fatalf("Append(%d): %v", count, err)
			}
		}
	}

	// Golden proof 1: (count = 5, h = 2)
	p5_2, err := BuildMMRInclusionProof(leaves[:5], 2)
	if err != nil {
		t.Fatalf("BuildMMRInclusionProof(5, 2): %v", err)
	}
	wantP5_2Sibs := []string{
		"d02683f4afbeca99200f9911868aa04c74429245fd1b7cb9797ffbd9ba545e71",
		"f452d89e6af79b90c90e0af27aa8e409af095c86ea03e8b967680db1e9e4a086",
	}
	wantP5_2Right := []string{
		"70a94860ad903b3476658f183c29e6804680c09e2e9e932177f801340212930f",
	}
	assertHashSliceHex(t, "proof(5,2).PeakSiblings", p5_2.PeakSiblings, wantP5_2Sibs)
	assertHashSliceHex(t, "proof(5,2).LeftPeaks", p5_2.LeftPeaks, nil)
	assertHashSliceHex(t, "proof(5,2).RightPeaks", p5_2.RightPeaks, wantP5_2Right)

	root5 := ComputeHistoryMMRRoot(leaves[:5])
	if !VerifyMMRInclusionProof(root5, 5, 2, leaves[2], p5_2) {
		t.Fatalf("VerifyMMRInclusionProof failed on golden proof (5, 2)")
	}

	// Golden proof 2: (count = 7, h = 5)
	p7_5, err := BuildMMRInclusionProof(leaves[:7], 5)
	if err != nil {
		t.Fatalf("BuildMMRInclusionProof(7, 5): %v", err)
	}
	wantP7_5Sibs := []string{
		"70a94860ad903b3476658f183c29e6804680c09e2e9e932177f801340212930f",
	}
	wantP7_5Left := []string{
		"68a4226bfe3e9a6a32b9e5da9e46794e7a54329f4cdef40185038786e3cbc81a",
	}
	wantP7_5Right := []string{
		"c1398b8c749bbd7d5bf13e2f515c4da6624c1a7adc2dc0191f999a6b762d6737",
	}
	assertHashSliceHex(t, "proof(7,5).PeakSiblings", p7_5.PeakSiblings, wantP7_5Sibs)
	assertHashSliceHex(t, "proof(7,5).LeftPeaks", p7_5.LeftPeaks, wantP7_5Left)
	assertHashSliceHex(t, "proof(7,5).RightPeaks", p7_5.RightPeaks, wantP7_5Right)

	root7 := ComputeHistoryMMRRoot(leaves[:7])
	if !VerifyMMRInclusionProof(root7, 7, 5, leaves[5], p7_5) {
		t.Fatalf("VerifyMMRInclusionProof failed on golden proof (7, 5)")
	}
}

func assertHashSliceHex(t *testing.T, label string, got []Hash, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s len=%d, want %d", label, len(got), len(want))
	}
	for i := range want {
		if got[i].Hex() != want[i] {
			t.Fatalf("%s[%d] = %s, want %s", label, i, got[i].Hex(), want[i])
		}
	}
}

func TestV11_14_MMRReferenceParityAndExhaustiveProofs0To300(t *testing.T) {
	const maxCount = 300
	leaves := make([]Hash, maxCount)
	for i := 0; i < maxCount; i++ {
		leaves[i] = testMMRBlockHash(uint64(i))
	}

	mmr := NewHistoryMMR()
	roots := make([]Hash, maxCount+1)
	for count := uint64(0); count <= maxCount; count++ {
		if mmr.Count() != count {
			t.Fatalf("Count() = %d, want %d", mmr.Count(), count)
		}
		if mmr.PeakCount() != bits.OnesCount64(count) {
			t.Fatalf("count=%d: PeakCount()=%d, want popcount=%d", count, mmr.PeakCount(), bits.OnesCount64(count))
		}
		gotRoot := mmr.Root()
		refRoot := refComputeMMRRoot(leaves[:count])
		if gotRoot != refRoot {
			t.Fatalf("count=%d: HistoryMMR.Root()=%s != ref=%s", count, gotRoot.Hex(), refRoot.Hex())
		}
		roots[count] = gotRoot

		if count < maxCount {
			if err := mmr.Append(leaves[count]); err != nil {
				t.Fatalf("Append(%d): %v", count, err)
			}
		}
	}

	// Verify every height h in [0, count) for every count in [1, 300] has a valid
	// inclusion proof against roots[count] (45,150 proofs total). Running across
	// workers also exercises BuildMMRInclusionProof / VerifyMMRInclusionProof under -race.
	workers := runtime.GOMAXPROCS(0)
	if workers < 1 {
		workers = 1
	}
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for count := uint64(1 + workerID); count <= maxCount; count += uint64(workers) {
				sub := leaves[:count]
				root := roots[count]
				for h := uint64(0); h < count; h++ {
					proof, err := BuildMMRInclusionProof(sub, h)
					if err != nil {
						t.Errorf("count=%d h=%d: BuildMMRInclusionProof error: %v", count, h, err)
						return
					}
					if !VerifyMMRInclusionProof(root, count, h, sub[h], proof) {
						t.Errorf("count=%d h=%d: VerifyMMRInclusionProof returned false", count, h)
						return
					}
				}
			}
		}(w)
	}
	wg.Wait()
}

func cloneMMRProof(p *MMRInclusionProof) *MMRInclusionProof {
	if p == nil {
		return nil
	}
	return &MMRInclusionProof{
		PeakSiblings: append([]Hash(nil), p.PeakSiblings...),
		LeftPeaks:    append([]Hash(nil), p.LeftPeaks...),
		RightPeaks:   append([]Hash(nil), p.RightPeaks...),
	}
}

func TestV11_14_MMRAdversarialProofRejections(t *testing.T) {
	// Use count = 15 (peaks at levels [3, 2, 1, 0]) and h = 10 (inside level-2 peak:
	// len(PeakSiblings)=2, len(LeftPeaks)=1, len(RightPeaks)=2) so all three lists
	// are non-empty and PeakSiblings has >= 2 entries for sibling-swap testing.
	const (
		count  uint64 = 15
		height uint64 = 10
	)
	leaves := make([]Hash, count)
	for i := uint64(0); i < count; i++ {
		leaves[i] = testMMRBlockHash(i)
	}
	root := ComputeHistoryMMRRoot(leaves)
	validProof, err := BuildMMRInclusionProof(leaves, height)
	if err != nil {
		t.Fatalf("BuildMMRInclusionProof: %v", err)
	}
	if len(validProof.PeakSiblings) != 2 || len(validProof.LeftPeaks) != 1 || len(validProof.RightPeaks) != 2 {
		t.Fatalf("unexpected fixture proof lens: sibs=%d left=%d right=%d",
			len(validProof.PeakSiblings), len(validProof.LeftPeaks), len(validProof.RightPeaks))
	}
	if !VerifyMMRInclusionProof(root, count, height, leaves[height], validProof) {
		t.Fatalf("baseline proof must verify")
	}

	// Also build a symmetric-peak case: count = 11 (peaks [3, 1, 0]) h = 9 (len(LeftPeaks)=1, len(RightPeaks)=1)
	// so swapping LeftPeaks and RightPeaks keeps exact lengths identical while changing order.
	leaves11 := leaves[:11]
	root11 := ComputeHistoryMMRRoot(leaves11)
	validProof11, err := BuildMMRInclusionProof(leaves11, 9)
	if err != nil {
		t.Fatalf("BuildMMRInclusionProof(11, 9): %v", err)
	}
	if len(validProof11.LeftPeaks) != 1 || len(validProof11.RightPeaks) != 1 {
		t.Fatalf("unexpected (11,9) peak lens: left=%d right=%d", len(validProof11.LeftPeaks), len(validProof11.RightPeaks))
	}

	// 1. Nil proof
	if VerifyMMRInclusionProof(root, count, height, leaves[height], nil) {
		t.Errorf("accepted nil proof")
	}

	// 2. count == 0
	if VerifyMMRInclusionProof(MMREmptyRoot(), 0, 0, leaves[0], &MMRInclusionProof{}) {
		t.Errorf("accepted count == 0")
	}
	if _, err := BuildMMRInclusionProof(nil, 0); err != ErrMMRHeightOutOfRange {
		t.Errorf("BuildMMRInclusionProof(empty) = %v, want ErrMMRHeightOutOfRange", err)
	}

	// 3. h >= count (h == count, h == count+1, h == MaxUint64)
	for _, badH := range []uint64{count, count + 1, math.MaxUint64} {
		if VerifyMMRInclusionProof(root, count, badH, leaves[0], validProof) {
			t.Errorf("accepted h=%d >= count=%d", badH, count)
		}
		if _, err := BuildMMRInclusionProof(leaves, badH); err != ErrMMRHeightOutOfRange {
			t.Errorf("BuildMMRInclusionProof(h=%d) = %v, want ErrMMRHeightOutOfRange", badH, err)
		}
	}

	// 4. Wrong height (same peak and different peak)
	for _, altH := range []uint64{0, 8, 9, 11, 14} {
		if VerifyMMRInclusionProof(root, count, altH, leaves[height], validProof) {
			t.Errorf("accepted wrong height=%d for proof of h=%d", altH, height)
		}
		if VerifyMMRInclusionProof(root, count, altH, leaves[altH], validProof) {
			t.Errorf("accepted wrong height=%d with leaves[altH] under proof of h=%d", altH, height)
		}
	}

	// 5. Wrong count
	for _, altCount := range []uint64{count - 1, count + 1, 31, 100} {
		if VerifyMMRInclusionProof(root, altCount, height, leaves[height], validProof) {
			t.Errorf("accepted wrong count=%d (true count=%d)", altCount, count)
		}
	}

	// 6. Swapped sibling order in PeakSiblings
	swappedSib := cloneMMRProof(validProof)
	swappedSib.PeakSiblings[0], swappedSib.PeakSiblings[1] = swappedSib.PeakSiblings[1], swappedSib.PeakSiblings[0]
	if VerifyMMRInclusionProof(root, count, height, leaves[height], swappedSib) {
		t.Errorf("accepted swapped PeakSiblings order")
	}

	// 7. Sibling direction flip (verify h=10 proof at its direct sibling index h=11 where localIdx bit 0 flips)
	if VerifyMMRInclusionProof(root, count, 11, leaves[10], validProof) {
		t.Errorf("accepted proof with flipped sibling left/right direction (h=11)")
	}

	// 8. LeftPeaks and RightPeaks swapped (both equal-length and unequal-length cases)
	swappedLR := cloneMMRProof(validProof)
	swappedLR.LeftPeaks, swappedLR.RightPeaks = swappedLR.RightPeaks, swappedLR.LeftPeaks
	if VerifyMMRInclusionProof(root, count, height, leaves[height], swappedLR) {
		t.Errorf("accepted swapped LeftPeaks/RightPeaks (unequal length)")
	}
	swappedLREq := cloneMMRProof(validProof11)
	swappedLREq.LeftPeaks, swappedLREq.RightPeaks = swappedLREq.RightPeaks, swappedLREq.LeftPeaks
	if VerifyMMRInclusionProof(root11, 11, 9, leaves11[9], swappedLREq) {
		t.Errorf("accepted swapped LeftPeaks/RightPeaks (equal length 1 vs 1)")
	}

	// 9. Any of the three lists having +1 extra item or -1 missing item
	extra := Hash{0xaa}
	mutateLenCases := []struct {
		name string
		fn   func(*MMRInclusionProof)
	}{
		{"PeakSiblings+1", func(p *MMRInclusionProof) { p.PeakSiblings = append(p.PeakSiblings, extra) }},
		{"PeakSiblings-1", func(p *MMRInclusionProof) { p.PeakSiblings = p.PeakSiblings[:len(p.PeakSiblings)-1] }},
		{"LeftPeaks+1", func(p *MMRInclusionProof) { p.LeftPeaks = append(p.LeftPeaks, extra) }},
		{"LeftPeaks-1", func(p *MMRInclusionProof) { p.LeftPeaks = p.LeftPeaks[:len(p.LeftPeaks)-1] }},
		{"RightPeaks+1", func(p *MMRInclusionProof) { p.RightPeaks = append(p.RightPeaks, extra) }},
		{"RightPeaks-1", func(p *MMRInclusionProof) { p.RightPeaks = p.RightPeaks[:len(p.RightPeaks)-1] }},
	}
	for _, tc := range mutateLenCases {
		p := cloneMMRProof(validProof)
		tc.fn(p)
		if VerifyMMRInclusionProof(root, count, height, leaves[height], p) {
			t.Errorf("accepted proof with mutated list length: %s", tc.name)
		}
	}

	// 10. Flipping 1 bit in ANY hash (root, blockHash, every PeakSibling, LeftPeak, RightPeak)
	badRoot := root
	badRoot[0] ^= 0x01
	if VerifyMMRInclusionProof(badRoot, count, height, leaves[height], validProof) {
		t.Errorf("accepted proof with 1-bit flip in root")
	}
	badLeaf := leaves[height]
	badLeaf[31] ^= 0x80
	if VerifyMMRInclusionProof(root, count, height, badLeaf, validProof) {
		t.Errorf("accepted proof with 1-bit flip in blockHash")
	}
	for i := range validProof.PeakSiblings {
		p := cloneMMRProof(validProof)
		p.PeakSiblings[i][i%32] ^= 0x01
		if VerifyMMRInclusionProof(root, count, height, leaves[height], p) {
			t.Errorf("accepted proof with 1-bit flip in PeakSiblings[%d]", i)
		}
	}
	for i := range validProof.LeftPeaks {
		p := cloneMMRProof(validProof)
		p.LeftPeaks[i][15] ^= 0x04
		if VerifyMMRInclusionProof(root, count, height, leaves[height], p) {
			t.Errorf("accepted proof with 1-bit flip in LeftPeaks[%d]", i)
		}
	}
	for i := range validProof.RightPeaks {
		p := cloneMMRProof(validProof)
		p.RightPeaks[i][20] ^= 0x10
		if VerifyMMRInclusionProof(root, count, height, leaves[height], p) {
			t.Errorf("accepted proof with 1-bit flip in RightPeaks[%d]", i)
		}
	}
}

func TestV11_14_MMRNearMaxUint64NoOverflowNoAllocAndLengthCheckedBeforeHash(t *testing.T) {
	// 1. Construct a REAL valid proof & root at count == math.MaxUint64 (64 peaks: bits 63..0 all set).
	// Case A: height == math.MaxUint64 - 1 (last leaf, peak at level 0: 0 siblings, 63 LeftPeaks, 0 RightPeaks).
	const maxCount uint64 = math.MaxUint64
	lastHeight := maxCount - 1
	lastLeaf := testMMRBlockHash(lastHeight)
	left63 := make([]Hash, 63)
	for i := range left63 {
		left63[i] = testMMRBlockHash(uint64(1000 + i))
	}
	accA := HashMMRLeaf(lastHeight, lastLeaf)
	for i := 62; i >= 0; i-- {
		accA = HashMMRBag(left63[i], accA)
	}
	rootA := HashMMRRoot(maxCount, accA)
	proofA := &MMRInclusionProof{LeftPeaks: left63}
	if !VerifyMMRInclusionProof(rootA, maxCount, lastHeight, lastLeaf, proofA) {
		t.Fatalf("valid proof at count=MaxUint64 height=MaxUint64-1 rejected")
	}

	// Case B: height == 0 at count == math.MaxUint64 (first leaf, peak at level 63: 63 siblings, 0 LeftPeaks, 63 RightPeaks).
	leaf0 := testMMRBlockHash(0)
	sibs63 := make([]Hash, 63)
	right63 := make([]Hash, 63)
	for i := 0; i < 63; i++ {
		sibs63[i] = testMMRBlockHash(uint64(2000 + i))
		right63[i] = testMMRBlockHash(uint64(3000 + i))
	}
	curB := HashMMRLeaf(0, leaf0)
	for lvl := 0; lvl < 63; lvl++ {
		curB = HashMMRNode(uint8(lvl+1), curB, sibs63[lvl])
	}
	accB := right63[62]
	for i := 61; i >= 0; i-- {
		accB = HashMMRBag(right63[i], accB)
	}
	accB = HashMMRBag(curB, accB)
	rootB := HashMMRRoot(maxCount, accB)
	proofB := &MMRInclusionProof{PeakSiblings: sibs63, RightPeaks: right63}
	if !VerifyMMRInclusionProof(rootB, maxCount, 0, leaf0, proofB) {
		t.Fatalf("valid proof at count=MaxUint64 height=0 rejected")
	}

	// Case C: count == (1<<63) + 1, height == 1<<63 (two peaks: levels [63, 0]).
	const highBitCount uint64 = (uint64(1) << 63) + 1
	const highBitHeight uint64 = uint64(1) << 63
	leafC := testMMRBlockHash(highBitHeight)
	leftC := testMMRBlockHash(9999)
	rootC := HashMMRRoot(highBitCount, HashMMRBag(leftC, HashMMRLeaf(highBitHeight, leafC)))
	proofC := &MMRInclusionProof{LeftPeaks: []Hash{leftC}}
	if !VerifyMMRInclusionProof(rootC, highBitCount, highBitHeight, leafC, proofC) {
		t.Fatalf("valid proof at count=(1<<63)+1 height=1<<63 rejected")
	}

	// 2. Verify all three slice lengths are rejected BEFORE executing ANY DomainHash call,
	// even at count == math.MaxUint64 (zero hash work, zero overflow, zero count-sized allocation).
	badLenProofs := []struct {
		name   string
		count  uint64
		height uint64
		proof  *MMRInclusionProof
	}{
		{"MaxUint64_h0_missing_sibling", maxCount, 0, &MMRInclusionProof{PeakSiblings: sibs63[:62], RightPeaks: right63}},
		{"MaxUint64_h0_extra_sibling", maxCount, 0, &MMRInclusionProof{PeakSiblings: append(append([]Hash(nil), sibs63...), Hash{}), RightPeaks: right63}},
		{"MaxUint64_h0_extra_left", maxCount, 0, &MMRInclusionProof{PeakSiblings: sibs63, LeftPeaks: []Hash{{1}}, RightPeaks: right63}},
		{"MaxUint64_h0_missing_right", maxCount, 0, &MMRInclusionProof{PeakSiblings: sibs63, RightPeaks: right63[:62]}},
		{"MaxUint64_last_missing_left", maxCount, lastHeight, &MMRInclusionProof{LeftPeaks: left63[:62]}},
		{"MaxUint64_last_extra_right", maxCount, lastHeight, &MMRInclusionProof{LeftPeaks: left63, RightPeaks: []Hash{{2}}}},
	}
	for _, tc := range badLenProofs {
		before := DomainHashCallCount()
		ok := VerifyMMRInclusionProof(rootB, tc.count, tc.height, leaf0, tc.proof)
		after := DomainHashCallCount()
		if ok {
			t.Errorf("%s: unexpectedly accepted bad-length proof", tc.name)
		}
		if delta := after - before; delta != 0 {
			t.Errorf("%s: performed %d DomainHash calls before rejecting invalid proof slice lengths (want 0)", tc.name, delta)
		}
	}

	// 3. HistoryMMR.Append rejects count overflow when count == math.MaxUint64.
	full := &HistoryMMR{count: math.MaxUint64}
	if err := full.Append(leaf0); err != ErrMMRCountOverflow {
		t.Fatalf("Append at count=MaxUint64 returned %v, want ErrMMRCountOverflow", err)
	}
}
