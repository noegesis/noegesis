package ledger

import (
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/protocol"
)

// TestP2_15_ValidatorSetAtHeightPrunedToEvidenceWindow verifies Round-7 P2 #15:
//  1. Chain.validatorSetAtHeight is pruned on every committed height so its
//     cardinality never exceeds Schedule.EpochDuration() (the evidence slashing window).
//  2. Heights older than (tip - EpochDuration) are evicted and evidence at those
//     heights is rejected as stale (ErrStaleEvidence).
//  3. Heights inside (tip - EpochDuration, tip] remain queryable for slashing.
//  4. Both VerifyHeaders() and VerifyChain() continue to pass across chains
//     spanning multiple epochs (> 2 * EpochDuration blocks).
func TestP2_15_ValidatorSetAtHeightPrunedToEvidenceWindow(t *testing.T) {
	sched := DefaultTestnetSchedule() // EpochDuration = 10
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())

	v1, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("p2-15-v1", []byte("seed")))
	if err != nil {
		t.Fatal(err)
	}
	v2, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("p2-15-v2", []byte("seed")))
	if err != nil {
		t.Fatal(err)
	}
	v3, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("p2-15-v3", []byte("seed")))
	if err != nil {
		t.Fatal(err)
	}
	kps := []*ncrypto.KeyPair{v1, v2, v3}
	vs, err := NewValidatorSet([]Validator{
		{Address: v1.Address, PubKey: v1.PublicKeyBytes(), VotingPower: 1},
		{Address: v2.Address, PubKey: v2.PublicKeyBytes(), VotingPower: 1},
		{Address: v3.Address, PubKey: v3.PublicKeyBytes(), VotingPower: 1},
	})
	if err != nil {
		t.Fatal(err)
	}

	chain, err := NewChainWithCommittee(sched, policy, v1, nil, testfixtures.NewGenesisUniformBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	if err := chain.EnableBFT(vs); err != nil {
		t.Fatal(err)
	}

	genHash := chain.GenesisHash()
	epDur := sched.EpochDuration()
	totalBlocks := int(epDur)*2 + 5 // 25 blocks across >2 epochs
	ts := chain.Tip().Header.TimestampUnix
	kpByAddr := map[ncrypto.Address]*ncrypto.KeyPair{
		v1.Address: v1,
		v2.Address: v2,
		v3.Address: v3,
	}

	for h := uint64(1); h <= uint64(totalBlocks); h++ {
		ts += 10
		curVS := chain.Validators()
		prop, err := curVS.ProposerForRound(h, 0, chain.TipHash())
		if err != nil {
			t.Fatalf("ProposerForRound(%d): %v", h, err)
		}
		propKP := kpByAddr[prop.Address]
		cand, err := chain.BuildCandidateBlock(propKP, ts)
		if err != nil {
			t.Fatalf("BuildCandidateBlock(%d): %v", h, err)
		}
		qc := &QuorumCertificate{
			Height:    cand.Header.Height,
			Round:     0,
			BlockHash: cand.Hash(),
		}
		for _, kp := range kps {
			v, err := SignPrecommit(kp, genHash, cand.Header.Height, 0, cand.Hash())
			if err != nil {
				t.Fatal(err)
			}
			qc.Votes = append(qc.Votes, v)
		}
		cand.QC = qc
		if err := chain.ApplyBlock(cand); err != nil {
			t.Fatalf("ApplyBlock(%d): %v", h, err)
		}

		// Map cardinality MUST never exceed EpochDuration.
		if got := len(chain.validatorSetAtHeight); got > int(epDur) {
			t.Fatalf("height %d: validatorSetAtHeight grew to %d > EpochDuration=%d", h, got, epDur)
		}
		if h > epDur {
			evictedH := h - epDur
			if chain.ValidatorSetAtHeight(evictedH) != nil {
				t.Fatalf("height %d: expected expired height %d to be pruned from validatorSetAtHeight", h, evictedH)
			}
			oldestRetained := evictedH + 1
			if chain.ValidatorSetAtHeight(oldestRetained) == nil {
				t.Fatalf("height %d: expected in-window height %d to be retained in validatorSetAtHeight", h, oldestRetained)
			}
		}
	}

	// Adversarial check: equivocation evidence for a pruned height MUST be rejected as stale.
	prunedH := uint64(1)
	if chain.ValidatorSetAtHeight(prunedH) != nil {
		t.Fatalf("expected height 1 to be pruned at tip %d", chain.Height())
	}
	hashA := ncrypto.DomainHash("p2-15-a", []byte("1"))
	hashB := ncrypto.DomainHash("p2-15-b", []byte("2"))
	voteA, err := SignPrevote(v1, genHash, prunedH, 0, hashA)
	if err != nil {
		t.Fatal(err)
	}
	voteB, err := SignPrevote(v1, genHash, prunedH, 0, hashB)
	if err != nil {
		t.Fatal(err)
	}
	ev := &EquivocationEvidence{
		GenesisHash:    genHash,
		Height:         prunedH,
		Round:          0,
		VoteType:       VoteTypePrevote,
		BlockHashA:     hashA,
		BlockHashB:     hashB,
		OffenderPubKey: v1.PublicKeyBytes(),
		VoteA:          voteA,
		VoteB:          voteB,
	}
	if err := chain.SubmitEvidence(ev); !errors.Is(err, ErrStaleEvidence) {
		t.Fatalf("expected ErrStaleEvidence for pruned height %d, got %v", prunedH, err)
	}

	// Both VerifyHeaders() and full Genesis-to-Tip VerifyChain() MUST succeed even after pruning.
	if err := chain.VerifyHeaders(); err != nil {
		t.Fatalf("VerifyHeaders() failed after validatorSetAtHeight pruning: %v", err)
	}
	if err := chain.VerifyChain(); err != nil {
		t.Fatalf("VerifyChain() failed after validatorSetAtHeight pruning: %v", err)
	}
}
