package p2p

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

func buildDistinctHeight1BlocksForWALTest(t *testing.T) (*a5Cluster, *ledger.Block, []byte, *ledger.Block, []byte) {
	t.Helper()
	c := newA5Cluster(t, "p1-4-wal", ledger.DefaultTestnetSchedule(), 1_800_000_000, false, true)
	vs := c.nodes[0].Chain.Validators()
	tipHash := c.nodes[0].Chain.TipHash()
	prop0Addr := mustProposerForRound(t, vs, 1, 0, tipHash).Address
	prop1Addr := mustProposerForRound(t, vs, 1, 1, tipHash).Address
	var prop0, prop1 *ncrypto.KeyPair
	for _, kp := range c.kps {
		if kp.Address == prop0Addr {
			prop0 = kp
		}
		if kp.Address == prop1Addr {
			prop1 = kp
		}
	}
	blkA, _, err := c.nodes[0].Chain.BuildCandidateBlockForRoundWithExamReport(prop0, 0, 1_800_000_001, nil)
	if err != nil {
		t.Fatalf("build blkA: %v", err)
	}
	blkB, _, err := c.nodes[0].Chain.BuildCandidateBlockForRoundWithExamReport(prop1, 1, 1_800_000_002, nil)
	if err != nil {
		t.Fatalf("build blkB: %v", err)
	}
	if blkA.Hash() == blkB.Hash() {
		t.Fatalf("expected distinct hashes for blkA and blkB")
	}
	wireA, err := encodeBlockForWAL(blkA)
	if err != nil {
		t.Fatalf("encode blkA: %v", err)
	}
	wireB, err := encodeBlockForWAL(blkB)
	if err != nil {
		t.Fatalf("encode blkB: %v", err)
	}
	return c, blkA, wireA, blkB, wireB
}

// TestP1_4_WALRefusesStartupOnCorruptOrMismatchedBlockBody verifies Round-7
// Architect P1 #4: OpenSignStateStore and SetSignStatePath MUST refuse startup
// with ErrSignStateCorrupt whenever any persisted WAL block payload fails
// decoding, disagrees with its committed hash or height, or is missing for a
// distinct ValidBlockHash (never silently downgrading to unlocked state).
func TestP1_4_WALRefusesStartupOnCorruptOrMismatchedBlockBody(t *testing.T) {
	c, blkA, wireA, blkB, wireB := buildDistinctHeight1BlocksForWALTest(t)
	genHash := c.nodes[0].Chain.GenesisHash()

	writeState := func(t *testing.T, st ValidatorSignState) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "priv_validator_state.json")
		if err := atomicWriteSyncJSON(p, st); err != nil {
			t.Fatalf("write WAL: %v", err)
		}
		return p
	}

	var polA []ledger.CommitVote
	for i := 0; i < 3; i++ {
		cv, err := ledger.SignPrevote(c.kps[i], genHash, 1, 0, blkA.Hash())
		if err != nil {
			t.Fatalf("sign polA[%d]: %v", i, err)
		}
		polA = append(polA, cv)
	}

	baseValid := ValidatorSignState{
		GenesisHashHex:   genHash.Hex(),
		LastHeight:       1,
		LastRound:        0,
		LastStep:         ledger.VoteTypeCommit,
		LastBlockHash:    blkA.Hash().Hex(),
		LockedHeight:     1,
		LockedRound:      0,
		LockedBlockHash:  blkA.Hash().Hex(),
		LockedBlockHex:   hex.EncodeToString(wireA),
		ValidHeight:      1,
		ValidRound:       0,
		ValidBlockHash:   blkA.Hash().Hex(),
		ValidBlockHex:    "", // single-copy deduplicated
		ValidPOLPrevotes: polA,
	}
	// Sanity: untampered WAL opens cleanly both statelessly and with validator-set verification.
	if _, err := OpenSignStateStore(writeState(t, baseValid), genHash); err != nil {
		t.Fatalf("expected clean WAL to open, got %v", err)
	}
	sanityNode := NewPeerNode("wal-sanity", c.nodes[0].Chain)
	if err := sanityNode.SetSignStatePath(writeState(t, baseValid)); err != nil {
		t.Fatalf("expected clean WAL to pass SetSignStatePath, got %v", err)
	}

	cases := []struct {
		name   string
		mutate func(st *ValidatorSignState)
	}{
		{
			name: "invalid_hex_in_locked_block_hex",
			mutate: func(st *ValidatorSignState) {
				st.LockedBlockHex = "not-valid-hex!!!"
			},
		},
		{
			name: "corrupt_gob_in_locked_block_hex",
			mutate: func(st *ValidatorSignState) {
				st.LockedBlockHex = hex.EncodeToString([]byte{0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02})
			},
		},
		{
			name: "locked_block_hash_mismatch",
			mutate: func(st *ValidatorSignState) {
				// Valid WireBlock bytes for blkB stuffed under blkA's hash!
				st.LockedBlockHex = hex.EncodeToString(wireB)
			},
		},
		{
			name: "locked_block_height_mismatch",
			mutate: func(st *ValidatorSignState) {
				// blkA has Header.Height == 1, claimed under LockedHeight == 2.
				st.LockedHeight = 2
				st.ValidHeight = 2
			},
		},
		{
			name: "corrupt_gob_in_valid_block_hex",
			mutate: func(st *ValidatorSignState) {
				st.ValidBlockHash = blkB.Hash().Hex()
				st.ValidBlockHex = hex.EncodeToString([]byte{0xFF, 0x00, 0xAB, 0xCD})
			},
		},
		{
			name: "valid_block_hash_mismatch",
			mutate: func(st *ValidatorSignState) {
				st.ValidBlockHash = blkB.Hash().Hex()
				st.ValidBlockHex = hex.EncodeToString(wireA) // blkA bytes under blkB hash
			},
		},
		{
			name: "tampered_valid_block_hex_even_when_hash_matches_locked",
			mutate: func(st *ValidatorSignState) {
				// Must never silently ignore a corrupt ValidBlockHex alongside valid LockedBlockHex!
				st.ValidBlockHex = hex.EncodeToString(wireB)
			},
		},
		{
			name: "missing_valid_block_hex_for_distinct_valid_hash",
			mutate: func(st *ValidatorSignState) {
				st.ValidBlockHash = blkB.Hash().Hex()
				st.ValidBlockHex = ""
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := baseValid
			tc.mutate(&st)
			walPath := writeState(t, st)
			if _, err := OpenSignStateStore(walPath, genHash); !errors.Is(err, ErrSignStateCorrupt) {
				t.Fatalf("OpenSignStateStore(%s): expected ErrSignStateCorrupt, got %v", tc.name, err)
			}
			// PeerNode.SetSignStatePath (startup path) must equally refuse startup!
			node := NewPeerNode("wal-refuse-"+tc.name, c.nodes[0].Chain)
			if err := node.SetSignStatePath(walPath); !errors.Is(err, ErrSignStateCorrupt) {
				t.Fatalf("SetSignStatePath(%s): expected ErrSignStateCorrupt, got %v", tc.name, err)
			}
		})
	}
}

// TestP1_4_WALDeduplicatesSameBlockAndPreservesDistinctBlocks verifies Round-7
// Architect P1 #4 single-copy storage when lockedValue == validValue, plus safe
// materialization when locked and valid later diverge to distinct blocks.
func TestP1_4_WALDeduplicatesSameBlockAndPreservesDistinctBlocks(t *testing.T) {
	c, blkA, wireA, blkB, wireB := buildDistinctHeight1BlocksForWALTest(t)
	genHash := c.nodes[0].Chain.GenesisHash()

	var polA []ledger.CommitVote
	for i := 0; i < 3; i++ {
		cv, err := ledger.SignPrevote(c.kps[i], genHash, 1, 0, blkA.Hash())
		if err != nil {
			t.Fatal(err)
		}
		polA = append(polA, cv)
	}
	var polB []ledger.CommitVote
	for i := 0; i < 3; i++ {
		cv, err := ledger.SignPrevote(c.kps[i], genHash, 1, 1, blkB.Hash())
		if err != nil {
			t.Fatal(err)
		}
		polB = append(polB, cv)
	}

	// 1. Same block for Locked and Valid -> persisted ONCE on disk (ValidBlockHex omitted).
	walPath := filepath.Join(t.TempDir(), "priv_validator_state.json")
	store, err := InitSignStateStore(walPath, genHash, 0)
	if err != nil {
		t.Fatalf("InitSignStateStore: %v", err)
	}
	if err := store.PersistLockAndValid(1, true, 0, blkA.Hash(), wireA, 0, blkA.Hash(), wireA, polA); err != nil {
		t.Fatalf("PersistLockAndValid same block: %v", err)
	}
	rawJSON, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatalf("read WAL: %v", err)
	}
	hexA := hex.EncodeToString(wireA)
	if count := strings.Count(string(rawJSON), hexA); count != 1 {
		t.Fatalf("expected exactly 1 serialized copy of blkA on disk when locked==valid, found %d", count)
	}
	var parsed ValidatorSignState
	if err := json.Unmarshal(rawJSON, &parsed); err != nil {
		t.Fatalf("unmarshal WAL: %v", err)
	}
	if parsed.LockedBlockHex != hexA || parsed.ValidBlockHex != "" {
		t.Fatalf("expected LockedBlockHex populated and ValidBlockHex omitted, got locked=%d valid=%d",
			len(parsed.LockedBlockHex), len(parsed.ValidBlockHex))
	}

	// Reload into a fresh PeerNode -> BOTH lockedValue and validValue restore blkA from the single copy!
	n1 := NewPeerNode("wal-dedup-reload", c.nodes[0].Chain)
	if err := n1.SetSignStatePath(walPath); err != nil {
		t.Fatalf("SetSignStatePath after single-copy dedup: %v", err)
	}
	n1.bftMu.Lock()
	gotLocked1 := n1.bft.lockedValue
	gotValid1 := n1.bft.validValue
	n1.bftMu.Unlock()
	if gotLocked1 == nil || gotLocked1.Hash() != blkA.Hash() || gotValid1 == nil || gotValid1.Hash() != blkA.Hash() {
		t.Fatalf("single-copy WAL failed to restore both lockedValue and validValue to blkA")
	}

	// 2. Diverge Valid to blkB while staying locked on blkA (updateLock=false):
	//    on-disk WAL now stores BOTH distinct blocks cleanly.
	if err := store.PersistLockAndValid(1, false, -1, ncrypto.Hash{}, nil, 1, blkB.Hash(), wireB, polB); err != nil {
		t.Fatalf("PersistLockAndValid distinct valid blkB: %v", err)
	}
	stDistinct := store.State()
	if stDistinct.LockedBlockHex != hexA || stDistinct.ValidBlockHex != hex.EncodeToString(wireB) {
		t.Fatalf("expected distinct LockedBlockHex(A) and ValidBlockHex(B), got locked=%d valid=%d",
			len(stDistinct.LockedBlockHex), len(stDistinct.ValidBlockHex))
	}
	n2 := NewPeerNode("wal-distinct-reload", c.nodes[0].Chain)
	if err := n2.SetSignStatePath(walPath); err != nil {
		t.Fatalf("SetSignStatePath distinct blocks: %v", err)
	}
	n2.bftMu.Lock()
	gotLocked2 := n2.bft.lockedValue
	gotValid2 := n2.bft.validValue
	n2.bftMu.Unlock()
	if gotLocked2 == nil || gotLocked2.Hash() != blkA.Hash() || gotValid2 == nil || gotValid2.Hash() != blkB.Hash() {
		t.Fatalf("distinct WAL failed to restore lockedValue=A and validValue=B")
	}

	// 3. Reverse transition: start from deduplicated locked==valid==A, then update ONLY
	//    Locked to blkB (validRound=-1) -> existing Valid(A) must materialize into ValidBlockHex!
	walPath2 := filepath.Join(t.TempDir(), "priv_validator_state.json")
	store2, err := InitSignStateStore(walPath2, genHash, 0)
	if err != nil {
		t.Fatalf("InitSignStateStore 2: %v", err)
	}
	if err := store2.PersistLockAndValid(1, true, 0, blkA.Hash(), wireA, 0, blkA.Hash(), wireA, polA); err != nil {
		t.Fatalf("seed dedup WAL 2: %v", err)
	}
	if err := store2.PersistLockAndValid(1, true, 1, blkB.Hash(), wireB, -1, ncrypto.Hash{}, nil, nil); err != nil {
		t.Fatalf("update lock only to blkB: %v", err)
	}
	n3 := NewPeerNode("wal-materialize-reload", c.nodes[0].Chain)
	if err := n3.SetSignStatePath(walPath2); err != nil {
		t.Fatalf("SetSignStatePath after lock-only update: %v", err)
	}
	n3.bftMu.Lock()
	gotLocked3 := n3.bft.lockedValue
	gotValid3 := n3.bft.validValue
	n3.bftMu.Unlock()
	if gotLocked3 == nil || gotLocked3.Hash() != blkB.Hash() || gotValid3 == nil || gotValid3.Hash() != blkA.Hash() {
		t.Fatalf("expected lockedValue=B and materialized validValue=A, got locked=%v valid=%v", gotLocked3, gotValid3)
	}
}
