package p2p

import (
	"bytes"
	"encoding/gob"
	"errors"
	"path/filepath"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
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
	kp := p2pKey(t, "wal-voter-kp")
	if _, err := st1.SignAndPersistVote(kp, genesisA, 5, 0, ledger.VoteTypeCommit, hashA); err != nil {
		t.Fatalf("initial persist failed: %v", err)
	}

	// Simulate abrupt crash & restart by reopening the WAL from disk.
	st2, err := OpenSignStateStore(walPath, genesisA)
	if err != nil {
		t.Fatalf("reopen SignStateStore: %v", err)
	}

	// 1. Conflicting block hash at same (H=5, R=0, Commit) MUST be refused.
	if _, err := st2.SignAndPersistVote(kp, genesisA, 5, 0, ledger.VoteTypeCommit, hashB); !errors.Is(err, ErrDoubleSignPrevented) {
		t.Fatalf("expected ErrDoubleSignPrevented for conflicting hash after restart, got %v", err)
	}
	// 2. Regressing height or step MUST be refused.
	if _, err := st2.SignAndPersistVote(kp, genesisA, 4, 0, ledger.VoteTypeCommit, hashC); !errors.Is(err, ErrDoubleSignPrevented) {
		t.Fatalf("expected ErrDoubleSignPrevented for regressing height, got %v", err)
	}
	if _, err := st2.SignAndPersistVote(kp, genesisA, 5, 0, ledger.VoteTypePrevote, hashA); !errors.Is(err, ErrDoubleSignPrevented) {
		t.Fatalf("expected ErrDoubleSignPrevented for regressing step, got %v", err)
	}
	// 3. Re-signing the exact same (H=5, R=0, Commit, hashA) is idempotent.
	if _, err := st2.SignAndPersistVote(kp, genesisA, 5, 0, ledger.VoteTypeCommit, hashA); err != nil {
		t.Fatalf("idempotent re-sign must succeed, got %v", err)
	}
	// 4. Wire v8 (Tendermint with POL): advancing to a HIGHER round (round=1) at the
	// same height IS allowed (for POL unlock / nil progression), while regressing back
	// to round 0 or equivocating in the same (H=5, R=1, Commit) MUST be refused!
	if _, err := st2.SignAndPersistVote(kp, genesisA, 5, 1, ledger.VoteTypeCommit, hashB); err != nil {
		t.Fatalf("Tendermint v8 WAL must allow higher round vote at same height, got %v", err)
	}
	if _, err := st2.SignAndPersistVote(kp, genesisA, 5, 1, ledger.VoteTypeCommit, hashA); !errors.Is(err, ErrDoubleSignPrevented) {
		t.Fatalf("Tendermint v8 WAL must refuse conflicting hash at same (H=5, R=1, Commit), got %v", err)
	}
	if _, err := st2.SignAndPersistVote(kp, genesisA, 5, 0, ledger.VoteTypeCommit, hashA); !errors.Is(err, ErrDoubleSignPrevented) {
		t.Fatalf("Tendermint v8 WAL must refuse round regression, got %v", err)
	}
	// PersistLock requires a valid signed block body (Round-8 P1 #6), survives
	// crash-restart, and is cleared when advancing to height 6.
	if err := st2.PersistLock(5, 1, hashB, nil); !errors.Is(err, ErrSignStateCorrupt) {
		t.Fatalf("PersistLock without block body must fail with ErrSignStateCorrupt, got %v", err)
	}
	// Round-11 P1 #5: ErrSignStateCorrupt immediately latches s.fatalErr inside
	// SignStateStore so no subsequent signing/persist call can succeed on that handle.
	if !errors.Is(st2.FatalError(), ErrSignStateCorrupt) {
		t.Fatalf("expected ErrSignStateCorrupt to latch st2.FatalError immediately, got %v", st2.FatalError())
	}
	if _, err := st2.SignAndPersistVote(kp, genesisA, 6, 0, ledger.VoteTypePrevote, hashC); !errors.Is(err, ErrSignStateCorrupt) {
		t.Fatalf("latched SignStateStore must refuse subsequent vote signing, got %v", err)
	}
	// Reopen from the untouched on-disk WAL to verify valid PersistLock round-trip.
	st2, err = OpenSignStateStore(walPath, genesisA)
	if err != nil {
		t.Fatalf("reopen clean WAL after rejected PersistLock: %v", err)
	}
	lockKP := p2pKey(t, "wal-lock-proposer")
	lockHdr := ledger.BlockHeader{
		Height:        5,
		Epoch:         1,
		TimestampUnix: 1_800_000_005,
		TxRoot:        ledger.ComputeTxRoot(nil),
		EvidenceHash:  ledger.ComputeEvidenceRoot(nil),
		Round:         1,
		Proposer:      lockKP.Address,
	}
	lockSig, err := lockKP.SignDeterministic(ledger.ContextBlock, lockHdr.Encode())
	if err != nil {
		t.Fatalf("sign lockHdr: %v", err)
	}
	lockBlk := &ledger.Block{
		Header:         lockHdr,
		ProposerPubKey: lockKP.PublicKeyBytes(),
		ProposerSig:    lockSig,
	}
	lockWire, err := encodeBlockForWAL(lockBlk)
	if err != nil {
		t.Fatalf("encode lockBlk: %v", err)
	}
	if err := st2.PersistLock(5, 1, lockBlk.Hash(), lockWire); err != nil {
		t.Fatalf("PersistLock: %v", err)
	}
	stLockReload, err := OpenSignStateStore(walPath, genesisA)
	if err != nil {
		t.Fatalf("reload lock WAL: %v", err)
	}
	if got := stLockReload.State(); got.LockedHeight != 5 || got.LockedRound != 1 || got.LockedBlockHash == "" || got.LockedBlockHex == "" {
		t.Fatalf("persisted Tendermint lock not restored after restart: %+v", got)
	}
	// 5. Advancing height succeeds and clears the previous height's lock.
	if _, err := stLockReload.SignAndPersistVote(kp, genesisA, 6, 0, ledger.VoteTypeCommit, hashC); err != nil {
		t.Fatalf("advancing height must succeed, got %v", err)
	}
	if got := stLockReload.State(); got.LockedRound != -1 {
		t.Fatalf("lock should reset on height advance, got LockedRound=%d", got.LockedRound)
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
	if _, err := stSkip.SignAndPersistVote(kp, genesisA, 10, 0, ledger.VoteTypeCommit, hashA); !errors.Is(err, ErrDoubleSignPrevented) {
		t.Fatalf("skipped height 10 must be refused after init, got %v", err)
	}
	if _, err := stSkip.SignAndPersistVote(kp, genesisA, 11, 0, ledger.VoteTypeCommit, hashC); err != nil {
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
	pol := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())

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
	propVal := mustProposerForRound(t, vs, 1, 0, baseChain.Tip().Hash())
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
	genHash := baseChain.GenesisHash()
	sigA, err := ledger.SignProposal(propKP, genHash, 1, 0, -1, candA.Hash())
	if err != nil {
		t.Fatal(err)
	}
	var bufA bytes.Buffer
	if err := gob.NewEncoder(&bufA).Encode(ProposalMsg{
		Height: 1, Round: 0, ValidRound: -1, Block: wbA,
		Proposer: propKP.Address, ProposerPubKey: propKP.PublicKeyBytes(), ProposerSig: sigA,
	}); err != nil {
		t.Fatal(err)
	}
	voterNode1.handleProposal(nil, bufA.Bytes())
	voterNode1.bftMu.Lock()
	pvA, votedA := voterNode1.bft.prevotes[hrKey{Height: 1, Round: 0}][voterKP.Address]
	voterNode1.bftMu.Unlock()
	if !votedA || pvA.BlockHash != candA.Hash() {
		t.Fatalf("voterNode1 should have signed prevote for candA before crash")
	}
	voterNode1.Close()

	// Step 2: Crash & Restart — brand-new PeerNodes with empty in-memory state,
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
	sigB, err := ledger.SignProposal(propKP, genHash, 1, 0, -1, candB.Hash())
	if err != nil {
		t.Fatal(err)
	}
	var bufB bytes.Buffer
	if err := gob.NewEncoder(&bufB).Encode(ProposalMsg{
		Height: 1, Round: 0, ValidRound: -1, Block: wbB,
		Proposer: propKP.Address, ProposerPubKey: propKP.PublicKeyBytes(), ProposerSig: sigB,
	}); err != nil {
		t.Fatal(err)
	}
	voterNode2.handleProposal(nil, bufB.Bytes())
	voterNode2.bftMu.Lock()
	vote, hasVote := voterNode2.bft.prevotes[hrKey{Height: 1, Round: 0}][voterKP.Address]
	voterNode2.bftMu.Unlock()
	if hasVote && vote.BlockHash == candB.Hash() {
		t.Fatalf("restarted voter signed conflicting proposal candB despite persisted WAL!")
	}
	if !hasVote || vote.BlockHash != candA.Hash() {
		t.Fatalf("expected WAL replay to preserve original vote for candA, got hasVote=%v hash=%s", hasVote, vote.BlockHash.Short())
	}
	if voterNode2.RejectedProposals() == 0 {
		t.Fatalf("expected restarted voter to record WAL rejection of conflicting proposal")
	}
}
