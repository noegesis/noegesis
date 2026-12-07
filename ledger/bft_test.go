package ledger

import (
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/protocol"
	"github.com/noegesis/noegesis/sim"
)

func TestPostQuantumBFTCommitteeFinalityAndAdversarialDefenses(t *testing.T) {
	// Build a 4-validator committee (each power 100 => total 400, quorum = 267 => needs >= 3 of 4)
	kps := []*ncrypto.KeyPair{
		chainKey(t, "val-0"),
		chainKey(t, "val-1"),
		chainKey(t, "val-2"),
		chainKey(t, "val-3"),
	}
	kpByAddr := make(map[ncrypto.Address]*ncrypto.KeyPair, len(kps))
	vals := make([]Validator, len(kps))
	for i, kp := range kps {
		kpByAddr[kp.Address] = kp
		vals[i] = Validator{
			Address:     kp.Address,
			PubKey:      kp.PublicKeyBytes(),
			VotingPower: 100,
		}
	}
	vs, err := NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	if vs.QuorumPower() != 267 {
		t.Fatalf("expected quorum 267 for total power 400, got %d", vs.QuorumPower())
	}

	examProvider := func(epoch uint64, bh ncrypto.Hash) (*evalvm.Exam, *evalvm.Exam, error) {
		return &evalvm.Exam{Name: "bft-c", Tokens: []uint32{0, 1, 2, 3, 0}},
			&evalvm.Exam{Name: "bft-f", Tokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3, 0}}, nil
	}
	genBalances := map[ncrypto.Address]uint64{
		kps[0].Address: 1_000 * protocol.NoetsPerNOE,
	}

	producerChain, err := NewChain(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy(), kps[0], genBalances, sim.NewGenesisUniformBrain(), examProvider)
	if err != nil {
		t.Fatal(err)
	}
	verifierChain, err := NewChain(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy(), kps[0], genBalances, sim.NewGenesisUniformBrain(), examProvider)
	if err != nil {
		t.Fatal(err)
	}
	producerChain.EnableBFT(vs)
	verifierChain.EnableBFT(vs)

	// 1. Fault Tolerance: 1 of 4 validators is offline; remaining 3 (power 300 >= 267) finalize 4 rotating blocks!
	seenProposers := make(map[ncrypto.Address]bool)
	for h := uint64(1); h <= 4; h++ {
		sched := vs.ProposerForHeight(h, producerChain.Tip().Hash())
		proposerKP := kpByAddr[sched.Address]
		seenProposers[sched.Address] = true

		// Pick 3 of 4 validators (simulating 1 offline validator)
		signers := []*ncrypto.KeyPair{proposerKP}
		for _, kp := range kps {
			if kp.Address != proposerKP.Address && len(signers) < 3 {
				signers = append(signers, kp)
			}
		}

		blk, err := producerChain.ProduceBFTBlock(proposerKP, signers, int64(5000+h))
		if err != nil {
			t.Fatalf("height %d ProduceBFTBlock failed: %v", h, err)
		}
		// Independent verifier node replays & checks rotating proposer + 2/3+ ML-DSA-65 QC
		if err := verifierChain.ApplyBlock(blk); err != nil {
			t.Fatalf("height %d verifier ApplyBlock failed: %v", h, err)
		}
	}
	if len(seenProposers) < 2 {
		t.Fatalf("expected proposer rotation across validators, only saw %d unique proposer(s)", len(seenProposers))
	}

	// 2. Adversarial check: wrong-turn proposer MUST be rejected
	nextH := producerChain.Height() + 1
	sched := vs.ProposerForHeight(nextH, producerChain.Tip().Hash())
	var wrongProposer *ncrypto.KeyPair
	for _, kp := range kps {
		if kp.Address != sched.Address {
			wrongProposer = kp
			break
		}
	}
	if _, err := producerChain.ProduceBFTBlock(wrongProposer, kps[:3], 5010); !errors.Is(err, ErrUnexpectedProposer) {
		t.Fatalf("expected ErrUnexpectedProposer, got %v", err)
	}

	// 3. Adversarial check: < 2/3 quorum (only 2 of 4 signers = 200 < 267) MUST be rejected
	rightProposer := kpByAddr[sched.Address]
	if _, err := producerChain.ProduceBFTBlock(rightProposer, kps[:2], 5010); !errors.Is(err, ErrInsufficientQuorum) {
		t.Fatalf("expected ErrInsufficientQuorum with 2/4 signers, got %v", err)
	}

	// 4. Adversarial check: duplicate vote stuffing MUST be rejected
	dupSigners := []*ncrypto.KeyPair{rightProposer, rightProposer, rightProposer}
	if _, err := producerChain.ProduceBFTBlock(rightProposer, dupSigners, 5010); !errors.Is(err, ErrDuplicateVote) {
		t.Fatalf("expected ErrDuplicateVote, got %v", err)
	}

	// 5. Adversarial check: non-validator forged QC vote MUST be rejected by VerifyQuorumCertificate
	outsider := chainKey(t, "outsider-attacker")
	tip := producerChain.Tip()
	badVote, _ := SignCommitVote(outsider, tip.Header)
	badQC := &QuorumCertificate{
		Height:    tip.Header.Height,
		BlockHash: tip.Hash(),
		Votes:     append(append([]CommitVote(nil), tip.QC.Votes[:2]...), badVote),
	}
	if err := VerifyQuorumCertificate(vs, tip.Header, badQC); !errors.Is(err, ErrUnknownValidator) {
		t.Fatalf("expected ErrUnknownValidator for outsider vote, got %v", err)
	}

	// 6. Full chain BFT verification passes on both producer and verifier
	if err := producerChain.VerifyChain(); err != nil {
		t.Fatalf("producer VerifyChain: %v", err)
	}
	if err := verifierChain.VerifyChain(); err != nil {
		t.Fatalf("verifier VerifyChain: %v", err)
	}
}
