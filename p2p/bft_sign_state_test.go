package p2p

import (
	"bytes"
	"encoding/gob"
	"errors"
	"path/filepath"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
	"github.com/noegesis/noegesis/internal/testfixtures"
)

// TestA8SignStateStoreCrashRestartRefusesConflictingVote verifies the crash-safe
// priv_validator_state.json WAL enforces strict anti-equivocation across restarts.
func TestA8SignStateStoreCrashRestartRefusesConflictingVote(t *testing.T) {
	walPath := filepath.Join(t.TempDir(), "priv_validator_state.json")
	genesisA := ncrypto.DomainHash("test/wal", []byte("noegesis-genesis-A"))
	genesisB := ncrypto.DomainHash("test/wal", []byte("noegesis-genesis-B"))
	hashA := ncrypto.DomainHash("test/wal", []byte("block-5-A"))
	hashB := ncrypto.DomainHash("test/wal", []byte("block-5-B"))
	hashC := ncrypto.DomainHash("test/wal", []byte("block-6-C"))

	// 0. Missing WAL MUST fail OpenSignStateStore with ErrSignStateMissing (never silently init from 0).
	if _, err := OpenSignStateStore(walPath, genesisA); !errors.Is(err, ErrSignStateMissing) {
		t.Fatalf("expected ErrSignStateMissing for absent WAL, got %v", err)
	}
	// Explicit init at genesis (skipThroughHeight = 0) creates fsynced WAL; second init refuses overwrite.
	st1, err := InitSignStateStore(walPath, genesisA, 0)
	if err != nil {
		t.Fatalf("InitSignStateStore: %v", err)
	}
	if _, err := InitSignStateStore(walPath, genesisA, 0); !errors.Is(err, ErrSignStateAlreadyExists) {
		t.Fatalf("expected ErrSignStateAlreadyExists on duplicate init, got %v", err)
	}
	if err := st1.CheckAndPersistVote(5, 0, ledger.VoteTypeCommit, hashA); err != nil {
		t.Fatalf("initial persist failed: %v", err)
	}

	// Simulate abrupt crash & restart by reopening the WAL from disk.
	st2, err := OpenSignStateStore(walPath, genesisA)
	if err != nil {
		t.Fatalf("reopen SignStateStore: %v", err)
	}

	// 1. Conflicting block hash at same (H=5, R=0, Commit) MUST be refused.
	if err := st2.CheckAndPersistVote(5, 0, ledger.VoteTypeCommit, hashB); !errors.Is(err, ErrDoubleSignPrevented) {
		t.Fatalf("expected ErrDoubleSignPrevented for conflicting hash after restart, got %v", err)
	}
	// 2. Regressing height or step MUST be refused.
	if err := st2.CheckAndPersistVote(4, 0, ledger.VoteTypeCommit, hashC); !errors.Is(err, ErrDoubleSignPrevented) {
		t.Fatalf("expected ErrDoubleSignPrevented for regressing height, got %v", err)
	}
	if err := st2.CheckAndPersistVote(5, 0, ledger.VoteTypePrevote, hashA); !errors.Is(err, ErrDoubleSignPrevented) {
		t.Fatalf("expected ErrDoubleSignPrevented for regressing step, got %v", err)
	}
	// 3. Re-signing the exact same (H=5, R=0, Commit, hashA) is idempotent.
	if err := st2.CheckAndPersistVote(5, 0, ledger.VoteTypeCommit, hashA); err != nil {
		t.Fatalf("idempotent re-sign must succeed, got %v", err)
	}
	// 4. P0 #2 (v7): conflicting BlockHash at a HIGHER round for the SAME height MUST be refused!
	if err := st2.CheckAndPersistVote(5, 1, ledger.VoteTypeCommit, hashB); !errors.Is(err, ErrDoubleSignPrevented) {
		t.Fatalf("v7 WAL must refuse conflicting BlockHash at same height higher round, got %v", err)
	}
	// Same BlockHash at a higher round for the same height is allowed (re-proposing identical locked block).
	if err := st2.CheckAndPersistVote(5, 1, ledger.VoteTypeCommit, hashA); err != nil {
		t.Fatalf("same BlockHash at higher round should succeed, got %v", err)
	}
	// 5. Advancing height succeeds.
	if err := st2.CheckAndPersistVote(6, 0, ledger.VoteTypeCommit, hashC); err != nil {
		t.Fatalf("advancing height must succeed, got %v", err)
	}
	// 6. Reopening the same WAL on a different chain genesis MUST fail.
	if _, err := OpenSignStateStore(walPath, genesisB); err == nil {
		t.Fatalf("expected error opening WAL with mismatched genesis hash")
	}

	// 7. P0 #2: Explicit init with skipThroughHeight=10 refuses height 10 and allows height 11.
	skipPath := filepath.Join(t.TempDir(), "priv_validator_state.json")
	stSkip, err := InitSignStateStore(skipPath, genesisA, 10)
	if err != nil {
		t.Fatalf("InitSignStateStore(skip=10): %v", err)
	}
	if err := stSkip.CheckAndPersistVote(10, 0, ledger.VoteTypeCommit, hashA); !errors.Is(err, ErrDoubleSignPrevented) {
		t.Fatalf("skipped height 10 must be refused after init, got %v", err)
	}
	if err := stSkip.CheckAndPersistVote(11, 0, ledger.VoteTypeCommit, hashC); err != nil {
		t.Fatalf("height 11 after skipped height 10 must succeed, got %v", err)
	}
}

// TestA8RestartedValidatorPeerRefusesConflictingProposal simulates a validator
// signing a proposal at height 1, crashing (losing all in-memory votedHeight state),
// restarting with its persisted priv_validator_state.json WAL, and refusing to sign
// a conflicting block at height 1 round 0 (both as proposer and as voter).
func TestA8RestartedValidatorPeerRefusesConflictingProposal(t *testing.T) {
	kps := make([]*ncrypto.KeyPair, 4)
	vals := make([]ledger.Validator, 4)
	balances := make(map[ncrypto.Address]uint64, 4)
	for i := 0; i < 4; i++ {
		kps[i] = p2pKey(t, "wal-peer-v"+string(rune('0'+i)))
		vals[i] = ledger.Validator{Address: kps[i].Address, PubKey: kps[i].PublicKeyBytes(), VotingPower: 100}
		balances[kps[i].Address] = 100 * protocol.NoetsPerNOE
	}
	vs, err := ledger.NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	sched := ledger.DefaultTestnetSchedule()
	pol := protocol.DefaultEdgePolicy()

	makeChain := func() *ledger.Chain {
		ch, err := ledger.NewChain(sched, pol, kps[0], balances, testfixtures.NewGenesisUniformBrain())
		if err != nil {
			t.Fatal(err)
		}
		ch.EnableBFT(vs)
		return ch
	}

	// Determine the Round-0 proposer for height 1 so both candA and candB are valid proposals.
	baseChain := makeChain()
	propVal := vs.ProposerForRound(1, 0, baseChain.Tip().Hash())
	var propIdx int
	for i, kp := range kps {
		if kp.Address == propVal.Address {
			propIdx = i
			break
		}
	}
	propKP := kps[propIdx]
	voterIdx := (propIdx + 1) % 4
	voterKP := kps[voterIdx]

	// Build two distinct valid Round-0 candidate blocks at height 1 (differing timestamps).
	candA, _, err := baseChain.BuildCandidateBlockForRoundWithExamReport(propKP, 0, 1770000001, nil)
	if err != nil {
		t.Fatalf("candA: %v", err)
	}
	candB, _, err := baseChain.BuildCandidateBlockForRoundWithExamReport(propKP, 0, 1770000002, nil)
	if err != nil {
		t.Fatalf("candB: %v", err)
	}
	if candA.Hash() == candB.Hash() {
		t.Fatalf("expected distinct hashes for candA and candB")
	}

	walDir := t.TempDir()
	propWAL := filepath.Join(walDir, "prop_priv_validator_state.json")
	voterWAL := filepath.Join(walDir, "voter_priv_validator_state.json")
	fixedNow := func() time.Time { return time.Unix(1770000002, 0) }

	// Step 0 (P0 #2): A PeerNode with NO WAL (signState == nil / empty DataDir) MUST refuse to sign!
	noWALNode := NewPeerNode("no-wal-proposer", makeChain())
	defer noWALNode.Close()
	noWALNode.NowFunc = fixedNow
	noWALNode.SetValidatorKey(propKP)
	if _, err := noWALNode.ProposeBFTBlockOverP2PForRound(0, 1770000001, 50*time.Millisecond); !errors.Is(err, ErrSignStateRequired) {
		t.Fatalf("proposer without WAL must fail with ErrSignStateRequired, got %v", err)
	}

	// Step 1: First run — explicitly initialize WALs at genesis (skip=0); proposer signs candA
	// (times out waiting for quorum, simulating crash before commit) and voter signs candA via handleProposal.
	propNode1 := NewPeerNode("prop-run1", makeChain())
	propNode1.NowFunc = fixedNow
	propNode1.SetValidatorKey(propKP)
	if err := propNode1.InitSignStatePath(propWAL, 0); err != nil {
		t.Fatal(err)
	}
	_, _ = propNode1.ProposeBFTBlockOverP2PForRound(0, 1770000001, 50*time.Millisecond)
	propNode1.Close()

	voterNode1 := NewPeerNode("voter-run1", makeChain())
	voterNode1.NowFunc = fixedNow
	voterNode1.SetValidatorKey(voterKP)
	if err := voterNode1.InitSignStatePath(voterWAL, 0); err != nil {
		t.Fatal(err)
	}
	wbA, err := toWireBlock(candA)
	if err != nil {
		t.Fatal(err)
	}
	var bufA bytes.Buffer
	if err := gob.NewEncoder(&bufA).Encode(ProposalMsg{Block: wbA}); err != nil {
		t.Fatal(err)
	}
	voterNode1.handleProposal(nil, bufA.Bytes())
	voterNode1.bftMu.Lock()
	_, votedA := voterNode1.bft.votes[candA.Hash()][voterKP.Address]
	voterNode1.bftMu.Unlock()
	if !votedA {
		t.Fatalf("voterNode1 should have signed candA before crash")
	}
	voterNode1.Close()

	// Step 2: Crash & Restart — brand-new PeerNodes with empty in-memory votedHeight,
	// backed ONLY by their persisted WAL files!
	propNode2 := NewPeerNode("prop-run2", makeChain())
	defer propNode2.Close()
	propNode2.NowFunc = fixedNow
	propNode2.SetValidatorKey(propKP)
	if err := propNode2.SetSignStatePath(propWAL); err != nil {
		t.Fatal(err)
	}
	// Attempting to propose conflicting timestamp 1770000002 at (H=1, R=0) MUST fail with ErrDoubleSignPrevented!
	if _, err := propNode2.ProposeBFTBlockOverP2PForRound(0, 1770000002, 100*time.Millisecond); !errors.Is(err, ErrDoubleSignPrevented) {
		t.Fatalf("restarted proposer must refuse conflicting proposal with ErrDoubleSignPrevented, got %v", err)
	}

	voterNode2 := NewPeerNode("voter-run2", makeChain())
	defer voterNode2.Close()
	voterNode2.NowFunc = fixedNow
	voterNode2.SetValidatorKey(voterKP)
	if err := voterNode2.SetSignStatePath(voterWAL); err != nil {
		t.Fatal(err)
	}
	wbB, err := toWireBlock(candB)
	if err != nil {
		t.Fatal(err)
	}
	var bufB bytes.Buffer
	if err := gob.NewEncoder(&bufB).Encode(ProposalMsg{Block: wbB}); err != nil {
		t.Fatal(err)
	}
	voterNode2.handleProposal(nil, bufB.Bytes())
	voterNode2.bftMu.Lock()
	_, votedB := voterNode2.bft.votes[candB.Hash()][voterKP.Address]
	voterNode2.bftMu.Unlock()
	if votedB {
		t.Fatalf("restarted voter signed conflicting proposal candB despite persisted WAL!")
	}
	if voterNode2.RejectedProposals() == 0 {
		t.Fatalf("expected restarted voter to record WAL rejection of conflicting proposal")
	}
}
