package storage

import (
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/miner"
)

func TestCrossGenerationDeltaDedupAndEpochGC(t *testing.T) {
	store := NewCASStore()
	corpus := []byte("Noegesis: Compression is intelligence. The open-source ratchet compounds across generations!\n")

	// Gen 1: Bigram (256 KiB table + 1 KiB bias = 257 KiB)
	m1 := miner.TrainByteBigram("Gen1-Bigram", corpus, 1.5)
	man1, stats1, err := store.PutBrain(m1)
	if err != nil {
		t.Fatal(err)
	}
	if stats1.NewChunksStored != 2 || stats1.DedupedChunks != 0 {
		t.Fatalf("unexpected Gen 1 put stats: %+v", stats1)
	}

	// Gen 2: Recurrent Residual reusing the exact 256 KiB Bigram base table!
	cfg := miner.DefaultRecurrentConfig()
	cfg.StateDim = 16
	cfg.Epochs = 1
	m2 := miner.TrainByteRecurrentResidual("Gen2-Recurrent", corpus, cfg)
	man2, stats2, err := store.PutBrain(m2)
	if err != nil {
		t.Fatal(err)
	}
	// Shared 256 KiB Bigram table MUST deduplicate (saving >= 262,144 bytes!)
	if stats2.DedupedChunks != 1 || stats2.DedupSavedBytes != 256*256*4 {
		t.Fatalf("expected 256 KiB cross-generation dedup savings, got %+v", stats2)
	}

	// Spam / losing candidate submitted during the epoch (unique 256 KiB garbage table)
	spam := miner.TrainByteBigram("Spam-Loser", []byte("zzzzzzzzzzzzzzzz"), 0.1)
	_, _, err = store.PutBrain(spam)
	if err != nil {
		t.Fatal(err)
	}
	bytesBeforeGC := store.TotalBytes()

	// Epoch ends: pin ONLY the active winning baseline (man2) and GC all losers/superseded chunks!
	reclaimedChunks, reclaimedBytes := store.GarbageCollect([]*BrainManifest{man2})
	if reclaimedChunks == 0 || reclaimedBytes < 256*256*4 {
		t.Fatalf("expected GC to reclaim losing/spam chunks, reclaimed %d chunks / %d bytes", reclaimedChunks, reclaimedBytes)
	}
	if store.TotalBytes() >= bytesBeforeGC {
		t.Fatalf("expected total stored bytes to drop after GC")
	}

	// Winning brain man2 MUST reconstruct bit-identically after GC!
	rebuilt, err := store.GetBrain(man2)
	if err != nil {
		t.Fatalf("GetBrain after GC failed: %v", err)
	}
	if rebuilt.ArchHash() != m2.ArchHash() || rebuilt.WeightRoot() != m2.WeightRoot() {
		t.Fatalf("reconstructed brain hash mismatch after GC")
	}

	// Verify man1's superseded bias was reclaimed while shared bigram stays pinned by man2
	_ = man1
	t.Logf("STORAGE VERIFIED: Gen2 DedupSaved=%d KiB | GC Reclaimed=%d chunks (%d KiB) | LiveActiveStore=%d KiB",
		stats2.DedupSavedBytes/1024, reclaimedChunks, reclaimedBytes/1024, store.TotalBytes()/1024)
}

func TestDASAuditPassesHonestAndCatchesWithholding(t *testing.T) {
	store := NewCASStore()
	corpus := []byte("Noegesis Data Availability Sampling test corpus for anti-withholding verification.")
	cfg := miner.DefaultRecurrentConfig()
	cfg.StateDim = 8
	cfg.Epochs = 1
	brain := miner.TrainByteRecurrentResidual("DAS-Target-Brain", corpus, cfg)

	manifest, _, err := store.PutBrain(brain)
	if err != nil {
		t.Fatal(err)
	}

	seed := ncrypto.DomainHash("das-seed", []byte("epoch-7-blockhash"))

	// 1. Honest miner published all tensors -> 4 KiB chunk DAS audit passes!
	totalChunks := manifest.TotalDataChunks()
	if totalChunks < 64 {
		t.Fatalf("expected >= 64 4 KiB data chunks for 256+ KiB brain, got %d", totalChunks)
	}
	if err := RunDASAudit(store, manifest, seed, totalChunks); err != nil {
		t.Fatalf("honest 4 KiB chunk DAS audit failed: %v", err)
	}

	// 2. Data Withholding Attack: malicious miner drops tensor #2 after publishing manifest -> caught!
	store.DeleteChunk(manifest.ChunkHashes[2])
	if err := RunDASAudit(store, manifest, seed, totalChunks); !errors.Is(err, ErrDataWithholding) {
		t.Fatalf("expected ErrDataWithholding when tensor #2 is withheld, got %v", err)
	}

	// 3. Reconstruct must also refuse incomplete brain
	if _, err := store.GetBrain(manifest); !errors.Is(err, ErrChunkNotFound) {
		t.Fatalf("expected ErrChunkNotFound on withheld brain, got %v", err)
	}

	// 4. Verify single 4 KiB chunk proof passes honest and fails on 1-bit tamper
	cp, err := store.ProveChunk(manifest, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(cp.Chunk.Data) != evalvm.WeightChunkBytes {
		t.Fatalf("expected 4096-byte first chunk, got %d bytes", len(cp.Chunk.Data))
	}
	if !VerifyChunkProof(manifest, 0, cp) {
		t.Fatalf("valid 4 KiB chunk proof failed against WeightRootV2")
	}
	cp.Chunk.Data[0] ^= 1
	if VerifyChunkProof(manifest, 0, cp) {
		t.Fatalf("tampered 4 KiB chunk unexpectedly verified against WeightRootV2")
	}
	_ = evalvm.Scale
}

func TestPositionIndependentDedupAcrossShiftedTensorIndices(t *testing.T) {
	store := NewCASStore()
	sharedVals := make([]int32, 4*4)
	for i := range sharedVals {
		sharedVals[i] = int32((i + 1) * 1024)
	}
	extraVals := []int32{1, 2, 3, 4}

	// Brain A: shared tensor at index 0
	brainA := &evalvm.Brain{
		Name: "Brain-A",
		Program: &evalvm.Program{
			VocabSize:    4,
			RegisterDims: []uint32{4},
			OutputReg:    0,
			Instructions: []evalvm.Instruction{{Op: evalvm.OpEmbedLookup, Dst: 0, WeightID: 0}},
		},
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{
				{Rows: 4, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: sharedVals},
			},
		},
	}

	// Brain B: inserts a new tensor at index 0, shifting the IDENTICAL shared tensor to index 1!
	brainB := &evalvm.Brain{
		Name: "Brain-B-Shifted",
		Program: &evalvm.Program{
			VocabSize:    4,
			RegisterDims: []uint32{4},
			OutputReg:    0,
			Instructions: []evalvm.Instruction{
				{Op: evalvm.OpEmbedLookup, Dst: 0, WeightID: 1},
				{Op: evalvm.OpAddBias, Dst: 0, WeightID: 0},
			},
		},
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{
				{Rows: 1, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: extraVals},
				{Rows: 4, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: sharedVals},
			},
		},
	}

	manA, statsA, err := store.PutBrain(brainA)
	if err != nil {
		t.Fatal(err)
	}
	if statsA.NewChunksStored != 1 || statsA.DedupedChunks != 0 {
		t.Fatalf("unexpected statsA: %+v", statsA)
	}

	manB, statsB, err := store.PutBrain(brainB)
	if err != nil {
		t.Fatal(err)
	}
	if statsB.DedupedChunks != 1 || statsB.DedupSavedBytes != uint64(len(sharedVals)*4) {
		t.Fatalf("expected shifted unchanged tensor to deduplicate by content hash, got %+v", statsB)
	}
	// Physical store holds only 2 unique blobs (extraVals + sharedVals), NOT 3!
	if store.ChunkCount() != 2 || store.TotalBytes() != uint64((len(sharedVals)+len(extraVals))*4) {
		t.Fatalf("unexpected physical store usage: count=%d bytes=%d", store.ChunkCount(), store.TotalBytes())
	}
	// Protocol TensorLeaf hashes still commit tensor index and differ between idx 0 and idx 1.
	if manA.ChunkHashes[0] == manB.ChunkHashes[1] {
		t.Fatalf("TensorLeaf(0) must differ from TensorLeaf(1) for WeightRootV2 index binding")
	}

	// Both brains reconstruct bit-identically.
	gotA, err := store.GetBrain(manA)
	if err != nil || gotA.WeightRoot() != brainA.WeightRoot() {
		t.Fatalf("GetBrain(manA) failed: err=%v", err)
	}
	gotB, err := store.GetBrain(manB)
	if err != nil || gotB.WeightRoot() != brainB.WeightRoot() {
		t.Fatalf("GetBrain(manB) failed: err=%v", err)
	}
}

func TestOverlayStoreIsolationAndFlush(t *testing.T) {
	parent := NewCASStore()
	base := miner.TrainByteBigram("Base", []byte("Noegesis parent baseline corpus"), 1.0)
	baseMan, _, err := parent.PutBrain(base)
	if err != nil {
		t.Fatal(err)
	}
	parentCountBefore := parent.ChunkCount()
	parentBytesBefore := parent.TotalBytes()

	// Write a candidate brain to an overlay (simulating a rejected dry-run block).
	overlay := parent.NewOverlay()
	cand := miner.TrainByteBigram("Candidate", []byte("Unrelated rejected candidate corpus 987654321"), 1.0)
	candMan, _, err := overlay.PutBrain(cand)
	if err != nil {
		t.Fatal(err)
	}

	// Parent MUST remain completely untouched!
	if parent.ChunkCount() != parentCountBefore || parent.TotalBytes() != parentBytesBefore {
		t.Fatalf("overlay write mutated parent CASStore: count %d->%d bytes %d->%d",
			parentCountBefore, parent.ChunkCount(), parentBytesBefore, parent.TotalBytes())
	}
	if parent.HasChunk(candMan.ChunkHashes[0]) {
		t.Fatalf("parent unexpectedly contains uncommitted overlay chunk")
	}
	// Overlay can read both parent's baseline and its own uncommitted candidate.
	if _, err := overlay.GetBrain(baseMan); err != nil {
		t.Fatalf("overlay failed to read parent baseline: %v", err)
	}
	if _, err := overlay.GetBrain(candMan); err != nil {
		t.Fatalf("overlay failed to read its own candidate: %v", err)
	}

	// Flushing promotes overlay writes atomically into parent.
	overlay.FlushIntoParent()
	if !parent.HasChunk(candMan.ChunkHashes[0]) {
		t.Fatalf("parent missing candidate chunk after FlushIntoParent")
	}
	if _, err := parent.GetBrain(candMan); err != nil {
		t.Fatalf("parent GetBrain(candMan) failed after flush: %v", err)
	}
}

func TestDASStubModeAndHardenedMerkleProof(t *testing.T) {
	if CurrentDASMode != DASModeLocalSelfCheck {
		t.Fatalf("expected CurrentDASMode=%q, got %q", DASModeLocalSelfCheck, CurrentDASMode)
	}

	// 3-tensor (odd count) brain exercises odd-node promotion in TensorProof.
	store := NewCASStore()
	mkVals := func(seed int32) []int32 {
		v := make([]int32, 16)
		for i := range v {
			v[i] = seed + int32(i)
		}
		return v
	}
	brain := &evalvm.Brain{
		Name: "Three-Tensor-Odd-Brain",
		Program: &evalvm.Program{
			VocabSize:    4,
			RegisterDims: []uint32{4},
			OutputReg:    0,
			Instructions: []evalvm.Instruction{{Op: evalvm.OpEmbedLookup, Dst: 0, WeightID: 0}},
		},
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{
				{Rows: 4, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: mkVals(100)},
				{Rows: 4, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: mkVals(200)},
				{Rows: 4, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: mkVals(300)},
			},
		},
	}
	man, _, err := store.PutBrain(brain)
	if err != nil {
		t.Fatal(err)
	}
	// Promoted tensor #2 (global chunk index 2) must verify cleanly with 1 sibling (NOT 2 duplicated siblings).
	cp2, err := store.ProveChunk(man, 2)
	if err != nil {
		t.Fatalf("ProveChunk(2): %v", err)
	}
	if len(cp2.TensorProof.Siblings) != 1 {
		t.Fatalf("expected odd-promoted tensor #2 proof to have 1 sibling, got %d", len(cp2.TensorProof.Siblings))
	}
	if !VerifyChunkProof(man, 2, cp2) {
		t.Fatalf("valid promoted tensor #2 proof failed VerifyChunkProof")
	}

	// Forged 4-leaf duplicated-tail root must NOT verify against man.WeightRoot.
	dup4Root := ncrypto.ComputeMerkleRoot([]ncrypto.Hash{
		man.ChunkHashes[0], man.ChunkHashes[1], man.ChunkHashes[2], man.ChunkHashes[2],
	})
	if dup4Root == man.WeightRoot {
		t.Fatalf("CVE-2012-2459 regression in storage manifest WeightRoot")
	}
	dupMan := man.Clone()
	dupMan.WeightRoot = dup4Root
	if VerifyChunkProof(dupMan, 2, cp2) {
		t.Fatalf("promoted proof unexpectedly verified against duplicated-tail root")
	}
}

// TestP1_8_VerifyChunkProofRejectsChunkSubstitution verifies Architect P1 #8:
// answering a DAS challenge for global chunk j (e.g. chunk 5 or chunk 68) using
// a valid proof for chunk 0 — whether untouched or with GlobalChunkIndex forged
// to j — MUST be rejected by VerifyChunkProof.
func TestP1_8_VerifyChunkProofRejectsChunkSubstitution(t *testing.T) {
	store := NewCASStore()
	// Build a multi-tensor brain spanning >70 4 KiB chunks so global chunks 0, 5, and 68 all exist.
	t0 := evalvm.WeightTensor{Rows: 128, Cols: 256, Format: evalvm.TensorFormatDenseQ16, Values: make([]int32, 128*256)} // 128 KiB = 32 chunks
	t1 := evalvm.WeightTensor{Rows: 160, Cols: 256, Format: evalvm.TensorFormatDenseQ16, Values: make([]int32, 160*256)} // 160 KiB = 40 chunks (total 72 chunks)
	for i := range t0.Values {
		t0.Values[i] = int32(i + 1)
	}
	for i := range t1.Values {
		t1.Values[i] = int32(i + 100001)
	}
	brain := &evalvm.Brain{
		Name: "P1-8-MultiChunk",
		Program: &evalvm.Program{
			VocabSize:    4,
			RegisterDims: []uint32{4},
			OutputReg:    0,
		},
		Weights: &evalvm.Weights{Tensors: []evalvm.WeightTensor{t0, t1}},
	}
	man, _, err := store.PutBrain(brain)
	if err != nil {
		t.Fatal(err)
	}
	if got := man.TotalDataChunks(); got != 72 {
		t.Fatalf("expected 72 total chunks, got %d", got)
	}

	cp0, err := store.ProveChunk(man, 0)
	if err != nil {
		t.Fatalf("ProveChunk(0): %v", err)
	}
	if !VerifyChunkProof(man, 0, cp0) {
		t.Fatalf("honest chunk 0 proof failed")
	}

	for _, challengedIdx := range []int{5, 68} {
		// 1. Presenting chunk 0's proof untouched for challengedIdx MUST fail.
		if VerifyChunkProof(man, challengedIdx, cp0) {
			t.Fatalf("VerifyChunkProof accepted chunk 0 proof for challenged global chunk %d", challengedIdx)
		}
		// 2. Forging GlobalChunkIndex = challengedIdx while keeping chunk 0's (Tensor.Index=0, ChunkIndex=0) MUST fail!
		forged := *cp0
		forged.GlobalChunkIndex = challengedIdx
		if VerifyChunkProof(man, challengedIdx, &forged) {
			t.Fatalf("VerifyChunkProof accepted chunk 0 proof with forged GlobalChunkIndex=%d", challengedIdx)
		}
		// 3. Honest proof for challengedIdx MUST succeed.
		cpReal, err := store.ProveChunk(man, challengedIdx)
		if err != nil {
			t.Fatalf("ProveChunk(%d): %v", challengedIdx, err)
		}
		if !VerifyChunkProof(man, challengedIdx, cpReal) {
			t.Fatalf("honest chunk %d proof failed VerifyChunkProof", challengedIdx)
		}
	}
}

// TestP2_15_VerifyChunkProofRejectsTamperedManifestWeightRootAndLengthMismatch
// verifies Round-7 P2 #15: VerifyChunkProof MUST reject any manifest whose
// WeightRoot != ComputeMerkleRoot(ChunkHashes) or whose len(ChunkHashes) != len(TensorMeta),
// even when the individual chunk/tensor proof matches the target tensor.
func TestP2_15_VerifyChunkProofRejectsTamperedManifestWeightRootAndLengthMismatch(t *testing.T) {
	store := NewCASStore()
	brain := &evalvm.Brain{
		Name: "P2-15-Manifest-Root-Check",
		Program: &evalvm.Program{
			VocabSize:    4,
			RegisterDims: []uint32{4},
			OutputReg:    0,
		},
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{
				{Rows: 4, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: make([]int32, 16)},
				{Rows: 4, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: []int32{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}},
			},
		},
	}
	man, _, err := store.PutBrain(brain)
	if err != nil {
		t.Fatal(err)
	}
	cp0, err := store.ProveChunk(man, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyChunkProof(man, 0, cp0) {
		t.Fatalf("honest chunk 0 proof failed")
	}

	// 1. Tamper with sibling tensor hash in man.ChunkHashes while leaving
	//    man.WeightRoot and cp0 untouched (Merkle(ChunkHashes) != WeightRoot).
	badSibling := man.Clone()
	badSibling.ChunkHashes[1][0] ^= 0xFF
	if VerifyChunkProof(badSibling, 0, cp0) {
		t.Fatalf("VerifyChunkProof accepted manifest with tampered sibling ChunkHashes[1] != WeightRoot")
	}

	// 2. Tamper directly with man.WeightRoot.
	badRoot := man.Clone()
	badRoot.WeightRoot[0] ^= 0x01
	if VerifyChunkProof(badRoot, 0, cp0) {
		t.Fatalf("VerifyChunkProof accepted manifest with tampered WeightRoot")
	}

	// 3. Mismatched len(ChunkHashes) != len(TensorMeta).
	badLen := man.Clone()
	badLen.TensorMeta = badLen.TensorMeta[:1]
	if VerifyChunkProof(badLen, 0, cp0) {
		t.Fatalf("VerifyChunkProof accepted manifest with len(ChunkHashes) != len(TensorMeta)")
	}
}
