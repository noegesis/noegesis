package ledger

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/protocol"
)

func TestP0_1_BlockAtAndBlockRangeDeepCopyAndBounds(t *testing.T) {
	proposer, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("p0-1-ledger", []byte("proposer")))
	if err != nil {
		t.Fatal(err)
	}
	sched := DefaultTestnetSchedule()
	sched.CommitBlocks = 20
	chain, err := NewChain(
		sched,
		protocol.DefaultEdgePolicy(),
		proposer,
		map[ncrypto.Address]uint64{proposer.Address: 100 * protocol.NoetsPerNOE},
		testfixtures.NewGenesisUniformBrain(),
	)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 10; i++ {
		if _, err := chain.ProduceBlock(proposer, int64(1700000000+i*10)); err != nil {
			t.Fatalf("ProduceBlock %d: %v", i, err)
		}
	}

	// Out-of-bounds checks
	if blk, ok := chain.BlockAt(11); ok || blk != nil {
		t.Fatalf("expected BlockAt(11) out of range, got ok=%v blk=%v", ok, blk)
	}
	if got := chain.BlockRange(11, 20); len(got) != 0 {
		t.Fatalf("expected empty BlockRange(11,20), got %d", len(got))
	}
	if got := chain.BlockRange(5, 3); len(got) != 0 {
		t.Fatalf("expected empty BlockRange(5,3), got %d", len(got))
	}

	// Clamping to tip
	clamped := chain.BlockRange(8, 99)
	if len(clamped) != 3 || clamped[0].Header.Height != 8 || clamped[2].Header.Height != 10 {
		t.Fatalf("unexpected clamped range: len=%d", len(clamped))
	}

	// Deep-copy isolation (Consensus Invariant #5)
	origHash := clamped[1].Hash()
	clamped[1].Header.TimestampUnix = 999999999
	clamped[1].Header.PrevHash[0] ^= 0xff

	fresh, ok := chain.BlockAt(9)
	if !ok {
		t.Fatal("BlockAt(9) unexpectedly missing")
	}
	if fresh.Hash() != origHash {
		t.Fatalf("mutating BlockRange output corrupted Chain internal block 9: got %s want %s", fresh.Hash().Short(), origHash.Short())
	}
	fresh.Header.TimestampUnix = 12345
	fresh2, ok := chain.BlockAt(9)
	if !ok || fresh2.Hash() != origHash {
		t.Fatal("mutating BlockAt output corrupted Chain internal block 9")
	}
}

// TestP0_1_NoProductionBlocksSnapshotCalls ensures no non-test Go source file in the
// repository calls Chain.BlocksSnapshot() (Round-6 P0 #1). Production code must use
// BlockAt or BlockRange so read latency and lock-hold duration remain O(1) in chain length.
func TestP0_1_NoProductionBlocksSnapshotCalls(t *testing.T) {
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var violations []string
	err = filepath.WalkDir(repoRoot, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "vendor" || name == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, parseErr := parser.ParseFile(fset, path, nil, 0)
		if parseErr != nil {
			return parseErr
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if ok && sel.Sel.Name == "BlocksSnapshot" {
				pos := fset.Position(sel.Pos())
				rel, _ := filepath.Rel(repoRoot, pos.Filename)
				violations = append(violations, fmt.Sprintf("%s:%d", rel, pos.Line))
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(violations) > 0 {
		t.Fatalf("non-test code MUST NOT call BlocksSnapshot() (use BlockAt/BlockRange): %v", violations)
	}
}
