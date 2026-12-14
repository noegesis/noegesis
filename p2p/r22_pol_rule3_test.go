package p2p

import (
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

func signPrevotesForBlock(t *testing.T, kps []*ncrypto.KeyPair, genHash ncrypto.Hash, h uint64, r uint32, blkHash ncrypto.Hash) []ledger.CommitVote {
	t.Helper()
	votes := make([]ledger.CommitVote, 0, len(kps))
	for _, kp := range kps {
		cv, err := ledger.SignPrevote(kp, genHash, h, r, blkHash)
		if err != nil {
			t.Fatalf("SignPrevote: %v", err)
		}
		votes = append(votes, cv)
	}
	return votes
}

// TestR22_POLRule3RejectsInvalidPOLAndPreservesEquivocation verifies:
//   - Invalid POL prevotes (insufficient votes, wrong BlockHash, wrong ValidRound,
//     or corrupted signature) NEVER pass Rule 3.
//   - When a valid POL carries an equivocator's vote for A while this node's
//     local prevotes table already recorded the equivocator's conflicting vote
//     for B, Rule 3 still accepts the verified POL and prevotes A, WITHOUT
//     overwriting the old vote B and while recording double-sign evidence.
func TestR22_POLRule3RejectsInvalidPOLAndPreservesEquivocation(t *testing.T) {
	const t0 int64 = 1_800_000_000

	setupCluster := func(t *testing.T, name string) (*a5Cluster, ncrypto.Hash, *ledger.Block, *ledger.Block, *ncrypto.KeyPair, *PeerNode) {
		t.Helper()
		cl := newA5Cluster(t, name, ledger.DefaultTestnetSchedule(), t0, false, true)
		g := cl.nodes[0].Chain.GenesisHash()
		v0 := mustProposerForRound(t, cl.vs, 1, 0, g)
		v1 := mustProposerForRound(t, cl.vs, 1, 1, g)
		kp0 := cl.kpByAddr[v0.Address]
		kp1 := cl.kpByAddr[v1.Address]
		blkA, err := cl.nodeByAddr[v0.Address].Chain.BuildCandidateBlockForRound(kp0, 0, t0)
		if err != nil {
			t.Fatalf("build blkA: %v", err)
		}
		blkB, err := cl.nodeByAddr[v0.Address].Chain.BuildCandidateBlockForRound(kp0, 0, t0+1)
		if err != nil {
			t.Fatalf("build blkB: %v", err)
		}
		// Pick an honest victim validator distinct from v0 and v1.
		var victim *PeerNode
		for _, n := range cl.nodes {
			if n != cl.nodeByAddr[v0.Address] && n != cl.nodeByAddr[v1.Address] {
				victim = n
				break
			}
		}
		if victim == nil {
			t.Fatal("missing victim node")
		}
		return cl, g, blkA, blkB, kp1, victim
	}

	t.Run("InsufficientPOLVotesRejected", func(t *testing.T) {
		cl, g, blkA, _, kp1, victim := setupCluster(t, "r22-insuff")
		victim.bftMu.Lock()
		victim.enterRoundLocked(1, 1)
		victim.bftMu.Unlock()

		// Only 2/4 prevotes (< quorum 3/4).
		pol := signPrevotesForBlock(t, cl.kps[:2], g, 1, 0, blkA.Hash())
		pm := makeSignedProposal(t, kp1, g, 1, 0, blkA, pol)
		victim.processProposalMsg(nil, pm)

		victim.bftMu.Lock()
		_, hasProp := victim.bft.proposalsByHR[hrKey{Height: 1, Round: 1}]
		_, castVote := victim.bft.prevotes[hrKey{Height: 1, Round: 1}][victim.bft.validatorKey.Address]
		victim.bftMu.Unlock()
		if hasProp || castVote {
			t.Fatalf("insufficient POL must not store proposal or pass Rule 3 (hasProp=%v castVote=%v)", hasProp, castVote)
		}
	})

	t.Run("WrongBlockHashPOLRejected", func(t *testing.T) {
		cl, g, blkA, blkB, kp1, victim := setupCluster(t, "r22-wronghash")
		victim.bftMu.Lock()
		victim.enterRoundLocked(1, 1)
		victim.bftMu.Unlock()

		// 3/4 prevotes signed for blkB, attached to proposal for blkA.
		pol := signPrevotesForBlock(t, cl.kps[:3], g, 1, 0, blkB.Hash())
		pm := makeSignedProposal(t, kp1, g, 1, 0, blkA, pol)
		victim.processProposalMsg(nil, pm)

		victim.bftMu.Lock()
		_, hasProp := victim.bft.proposalsByHR[hrKey{Height: 1, Round: 1}]
		_, castVote := victim.bft.prevotes[hrKey{Height: 1, Round: 1}][victim.bft.validatorKey.Address]
		victim.bftMu.Unlock()
		if hasProp || castVote {
			t.Fatalf("wrong-BlockHash POL must not pass Rule 3 (hasProp=%v castVote=%v)", hasProp, castVote)
		}
	})

	t.Run("WrongValidRoundPOLRejected", func(t *testing.T) {
		cl, g, blkA, _, _, victim := setupCluster(t, "r22-wrongvr")
		v2 := mustProposerForRound(t, cl.vs, 1, 2, g)
		kp2 := cl.kpByAddr[v2.Address]
		victim.bftMu.Lock()
		victim.enterRoundLocked(1, 2)
		victim.bftMu.Unlock()

		// 3/4 prevotes signed at round 0, but proposal claims ValidRound = 1.
		pol := signPrevotesForBlock(t, cl.kps[:3], g, 1, 0, blkA.Hash())
		pm := makeSignedProposal(t, kp2, g, 2, 1, blkA, pol)
		victim.processProposalMsg(nil, pm)

		victim.bftMu.Lock()
		_, hasProp := victim.bft.proposalsByHR[hrKey{Height: 1, Round: 2}]
		_, castVote := victim.bft.prevotes[hrKey{Height: 1, Round: 2}][victim.bft.validatorKey.Address]
		victim.bftMu.Unlock()
		if hasProp || castVote {
			t.Fatalf("wrong-ValidRound POL must not pass Rule 3 (hasProp=%v castVote=%v)", hasProp, castVote)
		}
	})

	t.Run("InvalidSignaturePOLRejected", func(t *testing.T) {
		cl, g, blkA, _, kp1, victim := setupCluster(t, "r22-badsig")
		victim.bftMu.Lock()
		victim.enterRoundLocked(1, 1)
		victim.bftMu.Unlock()

		pol := signPrevotesForBlock(t, cl.kps[:3], g, 1, 0, blkA.Hash())
		pol[2].Signature[0] ^= 0xff
		pm := makeSignedProposal(t, kp1, g, 1, 0, blkA, pol)
		victim.processProposalMsg(nil, pm)

		victim.bftMu.Lock()
		_, hasProp := victim.bft.proposalsByHR[hrKey{Height: 1, Round: 1}]
		_, castVote := victim.bft.prevotes[hrKey{Height: 1, Round: 1}][victim.bft.validatorKey.Address]
		victim.bftMu.Unlock()
		if hasProp || castVote {
			t.Fatalf("corrupted-signature POL must not pass Rule 3 (hasProp=%v castVote=%v)", hasProp, castVote)
		}
	})

	t.Run("EquivocationPreservedAndOldVoteNotOverwritten", func(t *testing.T) {
		cl, g, blkA, blkB, kp1, victim := setupCluster(t, "r22-equiv")
		v0 := mustProposerForRound(t, cl.vs, 1, 0, g)
		byzKP := cl.kpByAddr[v0.Address]

		// Step 1: Equivocator first sends prevote(B) for (h=1, r=0) to victim.
		pvB, err := ledger.SignPrevote(byzKP, g, 1, 0, blkB.Hash())
		if err != nil {
			t.Fatal(err)
		}
		victim.processBFTVote(nil, MsgPrevote, BFTVoteMsg{
			Height: 1, Round: 0, VoteType: ledger.VoteTypePrevote, BlockHash: blkB.Hash(), Vote: pvB,
		})

		// Step 2: Advance victim to round 1 StepPropose and deliver round-1 proposal
		// for blkA carrying a valid 3/4 POL for (h=1, vr=0, blkA) that includes byzKP -> blkA.
		victim.bftMu.Lock()
		victim.enterRoundLocked(1, 1)
		victim.bftMu.Unlock()

		var polSigners []*ncrypto.KeyPair
		polSigners = append(polSigners, byzKP)
		for _, kp := range cl.kps {
			if kp.Address != byzKP.Address && kp.Address != victim.bft.validatorKey.Address {
				polSigners = append(polSigners, kp)
				if len(polSigners) == 3 {
					break
				}
			}
		}
		pol := signPrevotesForBlock(t, polSigners, g, 1, 0, blkA.Hash())
		pm := makeSignedProposal(t, kp1, g, 1, 0, blkA, pol)
		victim.processProposalMsg(nil, pm)

		victim.bftMu.Lock()
		oldVote, hasOld := victim.bft.prevotes[hrKey{Height: 1, Round: 0}][byzKP.Address]
		r1Vote, hasR1 := victim.bft.prevotes[hrKey{Height: 1, Round: 1}][victim.bft.validatorKey.Address]
		equivs := victim.bft.detectedEquivocations
		victim.bftMu.Unlock()

		if !hasR1 || r1Vote.BlockHash != blkA.Hash() {
			t.Fatalf("expected victim to prevote blkA at round 1 via verified POL, got hasR1=%v hash=%s", hasR1, r1Vote.BlockHash.Short())
		}
		if !hasOld || oldVote.BlockHash != blkB.Hash() {
			t.Fatalf("old equivocator vote for blkB must NOT be overwritten (hasOld=%v hash=%s)", hasOld, oldVote.BlockHash.Short())
		}
		if equivs < 1 {
			t.Fatalf("expected equivocation evidence recorded (>=1), got %d", equivs)
		}
	})
}

// TestR22_POLRule3HigherRoundLockNotOverriddenByOlderValidPOL verifies that
// when a validator is locked on block B at lockedRound=2, receiving a valid
// round-3 proposal for a different block A with an older valid POL (ValidRound=1
// < lockedRound=2) MUST NOT make it prevote A (must prevote nil and keep lock).
func TestR22_POLRule3HigherRoundLockNotOverriddenByOlderValidPOL(t *testing.T) {
	const t0 int64 = 1_800_000_000
	cl := newA5Cluster(t, "r22-higher-lock", ledger.DefaultTestnetSchedule(), t0, false, true)
	g := cl.nodes[0].Chain.GenesisHash()

	v1 := mustProposerForRound(t, cl.vs, 1, 1, g)
	v2 := mustProposerForRound(t, cl.vs, 1, 2, g)
	v3 := mustProposerForRound(t, cl.vs, 1, 3, g)
	kp1 := cl.kpByAddr[v1.Address]
	kp2 := cl.kpByAddr[v2.Address]
	kp3 := cl.kpByAddr[v3.Address]

	blkA, err := cl.nodeByAddr[v1.Address].Chain.BuildCandidateBlockForRound(kp1, 1, t0)
	if err != nil {
		t.Fatalf("build blkA: %v", err)
	}
	blkB, err := cl.nodeByAddr[v2.Address].Chain.BuildCandidateBlockForRound(kp2, 2, t0+2)
	if err != nil {
		t.Fatalf("build blkB: %v", err)
	}
	if blkA.Hash() == blkB.Hash() {
		t.Fatal("expected distinct blkA and blkB")
	}

	victim := cl.nodes[0]
	// Lock victim on blkB at lockedRound = 2, then enter round 3 StepPropose.
	victim.bftMu.Lock()
	if err := victim.resetHeightLocked(1); err != nil {
		victim.bftMu.Unlock()
		t.Fatalf("resetHeightLocked: %v", err)
	}
	victim.bft.lockedValue = blkB
	victim.bft.lockedRound = 2
	victim.bft.lockedBlockHash = blkB.Hash()
	victim.enterRoundLocked(1, 3)
	victim.bftMu.Unlock()

	// Deliver a cryptographically valid round-3 proposal for blkA with older
	// ValidRound = 1 (< lockedRound = 2) and valid 3/4 POL for (1, 1, blkA).
	pol := signPrevotesForBlock(t, cl.kps[:3], g, 1, 1, blkA.Hash())
	pm := makeSignedProposal(t, kp3, g, 3, 1, blkA, pol)
	victim.processProposalMsg(nil, pm)

	victim.bftMu.Lock()
	r3Vote, hasR3 := victim.bft.prevotes[hrKey{Height: 1, Round: 3}][victim.bft.validatorKey.Address]
	lr := victim.bft.lockedRound
	lh := victim.bft.lockedBlockHash
	victim.bftMu.Unlock()

	var zeroHash ncrypto.Hash
	if !hasR3 {
		t.Fatal("expected victim to cast prevote(nil) in round 3")
	}
	if r3Vote.BlockHash != zeroHash {
		t.Fatalf("higher-round lock (r=2 on blkB) violated by older ValidRound=1 POL: voted %s instead of nil", r3Vote.BlockHash.Short())
	}
	if lr != 2 || lh != blkB.Hash() {
		t.Fatalf("lock mutated unexpectedly: lockedRound=%d lockedHash=%s", lr, lh.Short())
	}
}
