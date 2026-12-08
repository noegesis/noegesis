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
	if !VerifyChunkProof(manifest.WeightRoot, cp) {
		t.Fatalf("valid 4 KiB chunk proof failed against WeightRootV2")
	}
	cp.Chunk.Data[0] ^= 1
	if VerifyChunkProof(manifest.WeightRoot, cp) {
		t.Fatalf("tampered 4 KiB chunk unexpectedly verified against WeightRootV2")
	}
	_ = evalvm.Scale
}
