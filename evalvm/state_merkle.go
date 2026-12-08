package evalvm

import (
	"crypto/sha256"
	"encoding/binary"
	"runtime"
	"sort"
	"sync"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

const (
	// StateMerkleThresholdBytes switches persistent StateRegs checkpointing from
	// flat full-buffer SHA-256 (SPEC-001 golden-vector path) to the canonical
	// incremental State Merkle Tree (SPEC-002 flagship LLM path) whenever total
	// persistent state exceeds 64 KiB.
	StateMerkleThresholdBytes = 64 * 1024

	// StateMerkleLeafElems is the fixed per-leaf chunk width (1024 int32s = 4 KiB).
	StateMerkleLeafElems = 1024
)

var (
	zeroFullLeafOnce sync.Once
	zeroFullLeafHash ncrypto.Hash
	statePadLeafHash ncrypto.Hash
)

func initStateMerkleConstants() {
	zeroFullLeafOnce.Do(func() {
		zeros := make([]int32, StateMerkleLeafElems)
		zeroFullLeafHash = hashStateLeafSlice(zeros)
		statePadLeafHash = ncrypto.DomainHash(DomainStatePad)
	})
}

func isAllZeroInt32(vals []int32) bool {
	for _, v := range vals {
		if v != 0 {
			return false
		}
	}
	return true
}

// hashStateLeafSlice computes SHA256("noegesis/v0/state-leaf" || 0x00 || be32(len) || le32(vals...)).
func hashStateLeafSlice(vals []int32) ncrypto.Hash {
	h := sha256.New()
	_, _ = h.Write([]byte(DomainStateLeaf))
	_, _ = h.Write([]byte{0})
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(vals)))
	_, _ = h.Write(lenBuf[:])
	// Encode in 256-element (1 KiB) stack chunks to avoid heap allocations
	var chunkBuf [256 * 4]byte
	for off := 0; off < len(vals); off += 256 {
		end := off + 256
		if end > len(vals) {
			end = len(vals)
		}
		n := end - off
		for i := 0; i < n; i++ {
			binary.LittleEndian.PutUint32(chunkBuf[i*4:i*4+4], uint32(vals[off+i]))
		}
		_, _ = h.Write(chunkBuf[:n*4])
	}
	var out ncrypto.Hash
	h.Sum(out[:0])
	return out
}

func hashStateLeafFast(vals []int32) ncrypto.Hash {
	if len(vals) == StateMerkleLeafElems && isAllZeroInt32(vals) {
		return zeroFullLeafHash
	}
	return hashStateLeafSlice(vals)
}

func hashStateNode(left, right ncrypto.Hash) ncrypto.Hash {
	return ncrypto.DomainHash(DomainStateNode, left[:], right[:])
}

func useStateMerkle(p *Program) bool {
	return stateRegsByteLen(p) > StateMerkleThresholdBytes
}

// stateMerkleTree maintains a 1-indexed complete binary Merkle tree over all
// persistent StateRegs partitioned into fixed 4 KiB (1024-int32) leaves.
// Dirty ranges written during a token step (e.g. OpRingWrite) update ONLY the
// touched leaves and their O(log N) ancestor paths, producing a root that is
// bit-identical to hashing the entire persistent state from scratch.
type stateMerkleTree struct {
	stateRegs     []uint16
	regToStateIdx []int // -1 for transient registers, 0..len(StateRegs)-1 for state registers
	regLeafOffset []int // starting global leaf index for each state register
	regLeafCount  []int // number of leaves for each state register
	regDims       []int // element length of each state register
	numLeaves     int
	leafBase      int // smallest power of two >= numLeaves (also index of leaf 0 in nodes)
	nodes         []ncrypto.Hash
	dirtyMask     []uint64 // bitset over [0, numLeaves)
	dirtyList     []int    // deduplicated dirty leaf indices for current step
	parentCur     []int    // reusable scratch buffers for bottom-up path updates
	parentNext    []int
}

func newStateMerkleTree(p *Program) *stateMerkleTree {
	initStateMerkleConstants()

	regToState := make([]int, len(p.RegisterDims))
	for i := range regToState {
		regToState[i] = -1
	}
	nState := len(p.StateRegs)
	offsets := make([]int, nState)
	counts := make([]int, nState)
	dims := make([]int, nState)
	totalLeaves := 0
	for i, r := range p.StateRegs {
		regToState[r] = i
		d := int(p.RegisterDims[r])
		dims[i] = d
		offsets[i] = totalLeaves
		c := (d + StateMerkleLeafElems - 1) / StateMerkleLeafElems
		if c == 0 {
			c = 1
		}
		counts[i] = c
		totalLeaves += c
	}

	leafBase := 1
	for leafBase < totalLeaves {
		leafBase <<= 1
	}
	nodes := make([]ncrypto.Hash, 2*leafBase)

	// Initialize all leaves assuming zero-initialized registers (zero SHA-256 on full 4 KiB zero chunks!)
	for i := 0; i < nState; i++ {
		d := dims[i]
		c := counts[i]
		base := offsets[i]
		for k := 0; k < c; k++ {
			chunkLen := StateMerkleLeafElems
			if (k+1)*StateMerkleLeafElems > d {
				chunkLen = d - k*StateMerkleLeafElems
			}
			if chunkLen == StateMerkleLeafElems {
				nodes[leafBase+base+k] = zeroFullLeafHash
			} else {
				nodes[leafBase+base+k] = hashStateLeafSlice(make([]int32, chunkLen))
			}
		}
	}
	for idx := totalLeaves; idx < leafBase; idx++ {
		nodes[leafBase+idx] = statePadLeafHash
	}

	// Build initial internal nodes bottom-up with identical-sibling short-circuiting
	// (nearly all subtrees are identical zero subtrees, so initialization takes <1ms even for 512 MiB!).
	var prevLeft, prevRight, prevParent ncrypto.Hash
	hasPrev := false
	for i := leafBase - 1; i >= 1; i-- {
		l := nodes[2*i]
		r := nodes[2*i+1]
		if hasPrev && l == prevLeft && r == prevRight {
			nodes[i] = prevParent
			continue
		}
		pHash := hashStateNode(l, r)
		nodes[i] = pHash
		prevLeft, prevRight, prevParent = l, r, pHash
		hasPrev = true
	}

	return &stateMerkleTree{
		stateRegs:     p.StateRegs,
		regToStateIdx: regToState,
		regLeafOffset: offsets,
		regLeafCount:  counts,
		regDims:       dims,
		numLeaves:     totalLeaves,
		leafBase:      leafBase,
		nodes:         nodes,
		dirtyMask:     make([]uint64, (totalLeaves+63)/64),
		dirtyList:     make([]int, 0, 256),
		parentCur:     make([]int, 0, 256),
		parentNext:    make([]int, 0, 256),
	}
}

func (t *stateMerkleTree) markLeaf(leafIdx int) {
	w := leafIdx >> 6
	bit := uint64(1) << uint(leafIdx&63)
	if (t.dirtyMask[w] & bit) == 0 {
		t.dirtyMask[w] |= bit
		t.dirtyList = append(t.dirtyList, leafIdx)
	}
}

// MarkDirtyRange marks only the leaves overlapping [startElem, endElem) of stateRegIdx.
func (t *stateMerkleTree) MarkDirtyRange(stateRegIdx, startElem, endElem int) {
	if startElem < 0 {
		startElem = 0
	}
	if endElem > t.regDims[stateRegIdx] {
		endElem = t.regDims[stateRegIdx]
	}
	if startElem >= endElem {
		return
	}
	firstChunk := startElem / StateMerkleLeafElems
	lastChunk := (endElem - 1) / StateMerkleLeafElems
	base := t.regLeafOffset[stateRegIdx]
	for c := firstChunk; c <= lastChunk; c++ {
		t.markLeaf(base + c)
	}
}

// MarkDirtyReg marks every leaf belonging to stateRegIdx as dirty.
func (t *stateMerkleTree) MarkDirtyReg(stateRegIdx int) {
	base := t.regLeafOffset[stateRegIdx]
	cnt := t.regLeafCount[stateRegIdx]
	for c := 0; c < cnt; c++ {
		t.markLeaf(base + c)
	}
}

func (t *stateMerkleTree) leafSlice(leafIdx int, regs [][]int32) []int32 {
	// Binary search stateReg owning leafIdx
	sIdx := sort.Search(len(t.regLeafOffset), func(i int) bool {
		return t.regLeafOffset[i]+t.regLeafCount[i] > leafIdx
	})
	chunk := leafIdx - t.regLeafOffset[sIdx]
	start := chunk * StateMerkleLeafElems
	end := start + StateMerkleLeafElems
	if end > t.regDims[sIdx] {
		end = t.regDims[sIdx]
	}
	return regs[t.stateRegs[sIdx]][start:end]
}

// UpdateAndRoot hashes ONLY the leaves dirtied during the current step and updates
// their ancestor paths up to the root. Result is guaranteed bit-identical to
// computeStateMerkleRootFromScratch(p, regs).
func (t *stateMerkleTree) UpdateAndRoot(regs [][]int32) ncrypto.Hash {
	if len(t.dirtyList) == 0 {
		return t.nodes[1]
	}

	sort.Ints(t.dirtyList)
	nDirty := len(t.dirtyList)
	workers := runtime.GOMAXPROCS(0)
	if workers > 1 && nDirty >= 32 {
		if workers > nDirty {
			workers = nDirty
		}
		var wg sync.WaitGroup
		wg.Add(workers)
		chunk := (nDirty + workers - 1) / workers
		for w := 0; w < workers; w++ {
			lo := w * chunk
			if lo >= nDirty {
				wg.Done()
				continue
			}
			hi := lo + chunk
			if hi > nDirty {
				hi = nDirty
			}
			go func(lo, hi int) {
				defer wg.Done()
				for i := lo; i < hi; i++ {
					leafIdx := t.dirtyList[i]
					t.nodes[t.leafBase+leafIdx] = hashStateLeafFast(t.leafSlice(leafIdx, regs))
				}
			}(lo, hi)
		}
		wg.Wait()
	} else {
		for _, leafIdx := range t.dirtyList {
			t.nodes[t.leafBase+leafIdx] = hashStateLeafFast(t.leafSlice(leafIdx, regs))
		}
	}

	// Propagate updates bottom-up level by level (deduplicated sorted parent indices)
	t.parentCur = t.parentCur[:0]
	for _, leafIdx := range t.dirtyList {
		t.dirtyMask[leafIdx>>6] = 0
		pIdx := (t.leafBase + leafIdx) >> 1
		if len(t.parentCur) == 0 || t.parentCur[len(t.parentCur)-1] != pIdx {
			t.parentCur = append(t.parentCur, pIdx)
		}
	}
	t.dirtyList = t.dirtyList[:0]

	for len(t.parentCur) > 0 && t.parentCur[0] >= 1 {
		t.parentNext = t.parentNext[:0]
		for _, idx := range t.parentCur {
			t.nodes[idx] = hashStateNode(t.nodes[2*idx], t.nodes[2*idx+1])
			if idx > 1 {
				parent := idx >> 1
				if len(t.parentNext) == 0 || t.parentNext[len(t.parentNext)-1] != parent {
					t.parentNext = append(t.parentNext, parent)
				}
			}
		}
		t.parentCur, t.parentNext = t.parentNext, t.parentCur
	}
	return t.nodes[1]
}

// computeStateMerkleRootFromScratch computes the exact canonical StateMerkleRoot
// directly from regs (used in O(1) VerifySingleStep bisection verification).
func computeStateMerkleRootFromScratch(p *Program, regs [][]int32) ncrypto.Hash {
	initStateMerkleConstants()
	t := newStateMerkleTree(p)
	// Hash every leaf in parallel (with zero-chunk fast path skipping untouched KV slots!)
	workers := runtime.GOMAXPROCS(0)
	if workers > 1 && t.numLeaves >= 64 {
		if workers > t.numLeaves {
			workers = t.numLeaves
		}
		var wg sync.WaitGroup
		wg.Add(workers)
		chunk := (t.numLeaves + workers - 1) / workers
		for w := 0; w < workers; w++ {
			lo := w * chunk
			if lo >= t.numLeaves {
				wg.Done()
				continue
			}
			hi := lo + chunk
			if hi > t.numLeaves {
				hi = t.numLeaves
			}
			go func(lo, hi int) {
				defer wg.Done()
				for leafIdx := lo; leafIdx < hi; leafIdx++ {
					t.nodes[t.leafBase+leafIdx] = hashStateLeafFast(t.leafSlice(leafIdx, regs))
				}
			}(lo, hi)
		}
		wg.Wait()
	} else {
		for leafIdx := 0; leafIdx < t.numLeaves; leafIdx++ {
			t.nodes[t.leafBase+leafIdx] = hashStateLeafFast(t.leafSlice(leafIdx, regs))
		}
	}

	var prevLeft, prevRight, prevParent ncrypto.Hash
	hasPrev := false
	for i := t.leafBase - 1; i >= 1; i-- {
		l := t.nodes[2*i]
		r := t.nodes[2*i+1]
		if hasPrev && l == prevLeft && r == prevRight {
			t.nodes[i] = prevParent
			continue
		}
		pHash := hashStateNode(l, r)
		t.nodes[i] = pHash
		prevLeft, prevRight, prevParent = l, r, pHash
		hasPrev = true
	}
	return t.nodes[1]
}

func stepCheckpointMerkle(prev ncrypto.Hash, step uint64, runningMicroNats int64, stateRoot ncrypto.Hash) ncrypto.Hash {
	var stepBuf [8]byte
	var runBuf [8]byte
	binary.BigEndian.PutUint64(stepBuf[:], step)
	binary.BigEndian.PutUint64(runBuf[:], uint64(runningMicroNats))
	return ncrypto.DomainHash(DomainStepMerkle, prev[:], stepBuf[:], runBuf[:], stateRoot[:])
}
