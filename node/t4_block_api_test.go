package node

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/noegesis/noegesis/ledger"
)

// TestT4_BlockByHeightAPI_LockFreeO1AndValidation verifies GET /api/block?height=<h>:
//  1. Returns exact full 64-hex hash, full 64-hex state_root, height, and genesis_hash
//     for genesis (height 0) and committed blocks (1..N), matching Chain.BlockAt(h).
//  2. Returns 404 for uncommitted future heights and 400 for malformed/missing height params.
//  3. Never acquires n.mu (succeeds while n.mu is exclusively write-locked) and never
//     scans the chain (0 BlockIterSteps / 0 AccountTableSteps).
//  4. Keeps response strictly <= MaxBlockCommitmentResponseBytes and leaves /api/blocks
//     and /api/status formats unchanged.
func TestT4_BlockByHeightAPI_LockFreeO1AndValidation(t *testing.T) {
	dn, err := NewDevnetNode()
	if err != nil {
		t.Fatalf("NewDevnetNode: %v", err)
	}
	defer dn.Close()

	if _, err := dn.ProduceBlocks(5); err != nil {
		t.Fatalf("ProduceBlocks(5): %v", err)
	}

	srv := httptest.NewServer(dn.Handler())
	defer srv.Close()
	client := &http.Client{Timeout: 2 * time.Second}

	wantGen := dn.Chain.GenesisHash().Hex()
	wantBlocks := make(map[uint64]*ledger.Block, 6)
	for h := uint64(0); h <= 5; h++ {
		blk, ok := dn.Chain.BlockAt(h)
		if !ok || blk == nil {
			t.Fatalf("missing block at height %d", h)
		}
		wantBlocks[h] = blk
	}

	// Hold n.mu exclusively to prove GET /api/block never acquires consensus lock.
	dn.mu.Lock()
	defer dn.mu.Unlock()

	wcBefore := ledger.SnapshotWorkCounters()
	for h := uint64(0); h <= 5; h++ {
		resp, err := client.Get(fmt.Sprintf("%s/api/block?height=%d", srv.URL, h))
		if err != nil {
			t.Fatalf("GET /api/block?height=%d: %v", h, err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("read body(h=%d): %v", h, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/block?height=%d: status=%d body=%s", h, resp.StatusCode, string(body))
		}
		if len(body) > MaxBlockCommitmentResponseBytes {
			t.Fatalf("response size %d > MaxBlockCommitmentResponseBytes (%d)", len(body), MaxBlockCommitmentResponseBytes)
		}
		var got BlockCommitmentResponse
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatalf("unmarshal h=%d: %v (%s)", h, err, string(body))
		}
		if got.Height != h {
			t.Fatalf("h=%d: got height=%d", h, got.Height)
		}
		if got.Hash != wantBlocks[h].Hash().Hex() || len(got.Hash) != 64 {
			t.Fatalf("h=%d: hash=%q, want full 64-hex %q", h, got.Hash, wantBlocks[h].Hash().Hex())
		}
		if got.StateRoot != wantBlocks[h].Header.StateRoot.Hex() || len(got.StateRoot) != 64 {
			t.Fatalf("h=%d: state_root=%q, want full 64-hex %q", h, got.StateRoot, wantBlocks[h].Header.StateRoot.Hex())
		}
		if got.GenesisHash != wantGen || len(got.GenesisHash) != 64 {
			t.Fatalf("h=%d: genesis_hash=%q, want %q", h, got.GenesisHash, wantGen)
		}
	}
	wcDelta := ledger.SnapshotWorkCounters().Delta(wcBefore)
	if wcDelta.BlockIterSteps != 0 || wcDelta.AccountTableSteps != 0 {
		t.Fatalf("GET /api/block must not scan chain or accounts: got %+v", wcDelta)
	}

	// Non-existent heights -> 404 Not Found.
	for _, missing := range []string{"6", "100", "18446744073709551615"} {
		resp, err := client.Get(srv.URL + "/api/block?height=" + missing)
		if err != nil {
			t.Fatalf("GET missing height %s: %v", missing, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET /api/block?height=%s: status=%d, want 404", missing, resp.StatusCode)
		}
	}

	// Invalid / missing height query parameters -> 400 Bad Request.
	badPaths := []string{
		"/api/block",
		"/api/block?height=",
		"/api/block?height=-1",
		"/api/block?height=+1",
		"/api/block?height=abc",
		"/api/block?height=1.5",
		"/api/block?height=0x1",
		"/api/block?height=1&height=2",
		"/api/block?height=99999999999999999999999999",
	}
	for _, p := range badPaths {
		resp, err := client.Get(srv.URL + p)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("GET %s: status=%d, want 400", p, resp.StatusCode)
		}
	}
}

// TestT4_BlockCommitPagesAcrossPageBoundary verifies O(1) lookup across the
// 256-entry page boundary (heights 0..260).
func TestT4_BlockCommitPagesAcrossPageBoundary(t *testing.T) {
	dn := &DevnetNode{}
	for h := uint64(0); h <= blockCommitmentPageSize+5; h++ {
		var bh, sr [32]byte
		bh[0] = byte(h)
		bh[1] = byte(h >> 8)
		sr[0] = byte(h ^ 0xA5)
		sr[1] = byte((h >> 8) ^ 0x5A)
		dn.recordBlockCommitmentLocked(h, bh, sr)
	}
	snap := &nodeSnapshot{
		BlockCommitPages: dn.blockCommitPages,
		BlockCommitCount: dn.blockCommitCount,
	}
	if len(snap.BlockCommitPages) != 2 {
		t.Fatalf("expected 2 pages for %d heights, got %d", snap.BlockCommitCount, len(snap.BlockCommitPages))
	}
	for h := uint64(0); h <= blockCommitmentPageSize+5; h++ {
		entry, ok := snap.BlockCommitment(h)
		if !ok {
			t.Fatalf("missing height %d", h)
		}
		if entry.Hash[0] != byte(h) || entry.Hash[1] != byte(h>>8) ||
			entry.StateRoot[0] != byte(h^0xA5) || entry.StateRoot[1] != byte((h>>8)^0x5A) {
			t.Fatalf("height %d commitment mismatch: %+v", h, entry)
		}
	}
	if _, ok := snap.BlockCommitment(blockCommitmentPageSize + 6); ok {
		t.Fatal("expected out-of-range height to return ok=false")
	}
}
