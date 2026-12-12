package node

import (
	"bytes"
	"encoding/gob"
	"strings"
	"testing"

	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/p2p"
)

// ExamPayload.Name is uncommitted (known v10 gap) AND has no size bound in the
// gate, so a relay can pad a genuine QC block to the frame limit. With trimmed
// gob type descriptors the wire frame fits 16 MiB while the victim's own
// re-encoding does not: AppendBlock writes a record LoadBlocks refuses.
func TestAuditR15B2_ExamNamePaddingBricksRestart(t *testing.T) {
	type trimmed struct { // same field names; gob omits the rest
		Header      ledger.BlockHeader
		ExamPayload *ledger.BlockExamPayload
	}
	mk := func(n int) trimmed {
		return trimmed{Header: ledger.BlockHeader{Height: 1, Epoch: 1}, ExamPayload: &ledger.BlockExamPayload{Name: strings.Repeat("a", n), CanaryTokens: []uint32{1, 2}, FullTokens: []uint32{1, 2}}}
	}
	enc := func(v any) []byte {
		var b bytes.Buffer
		if err := gob.NewEncoder(&b).Encode(v); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	over := len(enc(mk(1<<20))) - 1<<20
	wire := enc(mk(p2p.MaxFrameBytes - 1 - over - 8))
	if len(wire)+1 > p2p.MaxFrameBytes {
		t.Fatalf("wire frame too big: %d", len(wire)+1)
	}
	blk, err := p2p.DecodeBlock(wire)
	if err != nil {
		t.Fatal(err)
	}
	if err := blk.ExamPayload.Validate(); err != nil {
		t.Fatalf("Validate rejects padding: %v", err)
	}
	re, err := p2p.EncodeBlock(blk)
	if err != nil {
		t.Fatal(err)
	}
	ds, err := OpenDiskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	aerr := ds.AppendBlock(blk)
	_, lerr := ds.LoadBlocks()
	t.Logf("wire frame=%d (max %d) re-encoded=%d AppendBlock=%v LoadBlocks=%v", len(wire)+1, p2p.MaxFrameBytes, len(re), aerr, lerr)
	if aerr == nil && lerr != nil {
		t.Errorf("RESTART BRICK: persisted block cannot be reloaded: %v", lerr)
	}
}
