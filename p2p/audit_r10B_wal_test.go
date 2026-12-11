package p2p

import (
	"bytes"
	"encoding/gob"
	"errors"
	"path/filepath"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

func auditR10BProposerKP(t *testing.T, kps []*ncrypto.KeyPair, vs *ledger.ValidatorSet, chain *ledger.Chain) *ncrypto.KeyPair {
	t.Helper()
	prop, err := vs.ProposerForRound(1, 0, chain.TipHash())
	if err != nil {
		t.Fatal(err)
	}
	for _, kp := range kps {
		if kp.Address == prop.Address {
			return kp
		}
	}
	t.Fatal("proposer kp not found")
	return nil
}

func auditR10BFeedPrevotes(t *testing.T, node *PeerNode, kps []*ncrypto.KeyPair, genHash ncrypto.Hash, blkHash ncrypto.Hash) {
	t.Helper()
	for i := 0; i < 3; i++ {
		cv, err := ledger.SignBFTVote(kps[i], genHash, 1, 0, ledger.VoteTypePrevote, blkHash)
		if err != nil {
			t.Fatal(err)
		}
		var payload bytes.Buffer
		if err := gob.NewEncoder(&payload).Encode(BFTVoteMsg{Height: 1, Round: 0, VoteType: ledger.VoteTypePrevote, BlockHash: blkHash, Vote: cv}); err != nil {
			t.Fatal(err)
		}
		node.handleBFTVote(nil, MsgPrevote, payload.Bytes())
	}
}

// (1) Liveness: a Byzantine proposer attaches an arbitrary (unverified) QC to its
// proposal block. Block hash is unchanged (QC is outside the header), the
// candidate verifier ignores it (requireQC=false), but the new WAL rule
// "QC must be nil" makes PersistLockAndValid fail with a NON-fatal
// ErrSignStateCorrupt -> honest validators never lock/precommit the block.
func TestAuditR10B_ProposalWithJunkQCBlocksLockAndPrecommit(t *testing.T) {
	for _, withQC := range []bool{false, true} {
		dir := t.TempDir()
		kps, vs, chain := buildR8WALTestChain(t)
		genHash := chain.GenesisHash()
		propKP := auditR10BProposerKP(t, kps, vs, chain)
		cand, err := chain.BuildCandidateBlock(propKP, 1_800_000_001)
		if err != nil {
			t.Fatal(err)
		}
		hashBefore := cand.Hash()
		if withQC {
			cand.QC = &ledger.QuorumCertificate{Height: 1, Round: 0, BlockHash: hashBefore}
		}
		if cand.Hash() != hashBefore {
			t.Fatalf("QC changed block hash")
		}
		verr := chain.VerifyCandidateBlock(cand)
		node := NewPeerNode("r10b-qc", chain)
		node.SetValidatorKey(kps[0])
		if err := node.InitSignStatePath(filepath.Join(dir, "pv.json"), 0); err != nil {
			t.Fatal(err)
		}
		node.bftMu.Lock()
		node.resetHeightLocked(1)
		node.bft.step = StepPrevote
		node.bft.blocksByHash[hashBefore] = cand
		node.bft.proposalsByHR[hrKey{Height: 1, Round: 0}] = &storedProposal{Block: cand, BlockHash: hashBefore, Valid: verr == nil, Timely: true}
		node.bftMu.Unlock()
		auditR10BFeedPrevotes(t, node, kps, genHash, hashBefore)
		node.bftMu.Lock()
		lockedR := node.bft.lockedRound
		_, precommitted := node.bft.precommits[hrKey{Height: 1, Round: 0}][kps[0].Address]
		node.bftMu.Unlock()
		t.Logf("withQC=%v VerifyCandidateBlock=%v lockedRound=%d precommitted=%v fatal=%v", withQC, verr, lockedR, precommitted, node.FatalError())
		if verr == nil && (lockedR != 0 || !precommitted) {
			t.Errorf("LIVENESS: candidate accepted by VerifyCandidateBlock (withQC=%v) but honest validator did not lock/precommit (WAL rejects non-nil QC non-fatally)", withQC)
		}
	}
}

// (2) Fatal is not a halt: after ErrFatalWALPersist fired, the un-gated
// GossipCurrentBFTVotes path re-runs advanceBFTStateLocked and signs/persists
// a precommit once the disk "recovers" (transient EIO). CometBFT panics on
// the first failed FilePV save; no further signature may be produced.
func TestAuditR10B_SigningContinuesAfterFatalWALPersist(t *testing.T) {
	dir := t.TempDir()
	kps, vs, chain := buildR8WALTestChain(t)
	genHash := chain.GenesisHash()
	propKP := auditR10BProposerKP(t, kps, vs, chain)
	cand, err := chain.BuildCandidateBlock(propKP, 1_800_000_001)
	if err != nil {
		t.Fatal(err)
	}
	h := cand.Hash()
	node := NewPeerNode("r10b-fatal", chain)
	node.SetValidatorKey(kps[0])
	if err := node.InitSignStatePath(filepath.Join(dir, "pv.json"), 0); err != nil {
		t.Fatal(err)
	}
	node.bftMu.Lock()
	node.resetHeightLocked(1)
	node.bft.step = StepPrevote
	node.bft.blocksByHash[h] = cand
	node.bft.proposalsByHR[hrKey{Height: 1, Round: 0}] = &storedProposal{Block: cand, BlockHash: h, Valid: true, Timely: true}
	node.bft.signState.dirSyncer = failingWALDirSyncer{err: errors.New("EIO")}
	node.bftMu.Unlock()
	auditR10BFeedPrevotes(t, node, kps, genHash, h)
	if !errors.Is(node.FatalError(), ErrFatalWALPersist) {
		t.Fatalf("precondition: fatal not triggered: %v", node.FatalError())
	}
	before := node.bft.signState.State()
	// transient disk error clears
	node.bftMu.Lock()
	node.bft.signState.dirSyncer = nil
	node.bftMu.Unlock()
	node.GossipCurrentBFTVotes()
	after := node.bft.signState.State()
	node.bftMu.Lock()
	_, precommitted := node.bft.precommits[hrKey{Height: 1, Round: 0}][kps[0].Address]
	node.bftMu.Unlock()
	t.Logf("before: step=%d locked=%d; after GossipCurrentBFTVotes: step=%d locked=%d precommitted=%v", before.LastStep, before.LockedRound, after.LastStep, after.LockedRound, precommitted)
	if precommitted || after.LastStep != before.LastStep {
		t.Errorf("NOT HALTED: node signed+persisted a precommit after FatalError()=%v", node.FatalError())
	}
}

// (3) Same (h, r, propose) restart with the SAME block but a different
// validRound: CometFT FilePV refuses (sign bytes differ beyond timestamp).
// Here the cached-signature check fails and the "legacy" fallback signs fresh
// over different sign bytes -> two distinct valid proposal signatures at (1, 2).
func TestAuditR10B_SameHRProposalDifferentValidRoundSignsTwice(t *testing.T) {
	dir := t.TempDir()
	kps, vs, chain := buildR8WALTestChain(t)
	genHash := chain.GenesisHash()
	propKP := auditR10BProposerKP(t, kps, vs, chain)
	walPath := filepath.Join(dir, "pv.json")
	store1, err := InitSignStateStore(walPath, genHash, 0)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := chain.BuildCandidateBlock(propKP, 1_800_000_001)
	if err != nil {
		t.Fatal(err)
	}
	_, sig1, err := store1.SignAndPersistProposal(propKP, genHash, 2, -1, blk)
	if err != nil {
		t.Fatal(err)
	}
	store2, err := OpenSignStateStore(walPath, genHash)
	if err != nil {
		t.Fatal(err)
	}
	_, sig2, err := store2.SignAndPersistProposal(propKP, genHash, 2, 1, blk)
	if err != nil {
		t.Logf("refused: %v", err)
		return
	}
	sb1 := ledger.BFTProposalSignBytes(genHash, 1, 2, -1, blk.Hash())
	sb2 := ledger.BFTProposalSignBytes(genHash, 1, 2, 1, blk.Hash())
	v1 := ncrypto.Verify(propKP.PublicKeyBytes(), ledger.ContextBFTProposal, sb1, sig1)
	v2 := ncrypto.Verify(propKP.PublicKeyBytes(), ledger.ContextBFTProposal, sb2, sig2)
	t.Logf("sig1 verifies=%v sig2 verifies=%v signBytesEqual=%v", v1 == nil, v2 == nil, bytes.Equal(sb1, sb2))
	if v1 == nil && v2 == nil && !bytes.Equal(sb1, sb2) {
		t.Errorf("DOUBLE-SIGN: two distinct signed proposals at (h=1, r=2): validRound -1 and 1")
	}
}
