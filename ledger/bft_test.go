package ledger

import (
	"errors"
	"fmt"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/protocol"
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

	genBalances := map[ncrypto.Address]uint64{
		kps[0].Address: 1_000 * protocol.NoetsPerNOE,
	}

	producerChain, err := NewChain(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), kps[0], genBalances, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	verifierChain, err := NewChain(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), kps[0], genBalances, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	producerChain.EnableBFT(vs)
	verifierChain.EnableBFT(vs)

	// 1. Fault Tolerance: 1 of 4 validators is offline; remaining 3 (power 300 >= 267) finalize 4 rotating blocks!
	seenProposers := make(map[ncrypto.Address]bool)
	for h := uint64(1); h <= 4; h++ {
		sched := mustProposerForHeight(t, producerChain.Validators(), h, producerChain.Tip().Hash())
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
	sched := mustProposerForHeight(t, producerChain.Validators(), nextH, producerChain.Tip().Hash())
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
	genesisHash := producerChain.blocks[0].Hash()
	badVote, _ := SignCommitVote(outsider, genesisHash, tip.Header)
	badQC := &QuorumCertificate{
		Height:    tip.Header.Height,
		BlockHash: tip.Hash(),
		Votes:     append(append([]CommitVote(nil), tip.QC.Votes[:2]...), badVote),
	}
	if err := VerifyQuorumCertificate(vs, genesisHash, tip.Header, badQC); !errors.Is(err, ErrUnknownValidator) {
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

func TestWeightedRoundRobinProposerPriorityAndPOLQC(t *testing.T) {
	// 3 heavy honest validators (1000 power each) vs 6 light Sybil validators (100 each)
	kps := make([]*ncrypto.KeyPair, 9)
	vals := make([]Validator, 9)
	heavy := make(map[ncrypto.Address]bool, 3)
	for i := 0; i < 9; i++ {
		kps[i] = chainKey(t, fmt.Sprintf("wrr-val-%d", i))
		pow := uint64(100)
		if i < 3 {
			pow = 1000
			heavy[kps[i].Address] = true
		}
		vals[i] = Validator{Address: kps[i].Address, PubKey: kps[i].PublicKeyBytes(), VotingPower: pow}
	}
	vs, err := NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	prevHash := ncrypto.DomainHash("test/wrr", []byte("prev"))
	r0 := mustProposerForRound(t, vs, 1, 0, prevHash)
	r1 := mustProposerForRound(t, vs, 1, 1, prevHash)
	if r0.Address == r1.Address {
		t.Fatalf("Round 1 proposer must always rotate away from Round 0 proposer")
	}
	// Across rounds 1..12, heavy validators (3000/3600 = 83% stake) must hold the majority of backup turns.
	heavyCount := 0
	for r := uint32(1); r <= 12; r++ {
		if heavy[mustProposerForRound(t, vs, 1, r, prevHash).Address] {
			heavyCount++
		}
	}
	if heavyCount < 8 {
		t.Fatalf("expected stake-proportional WRR backup turns for 83%% heavy validators, got %d/12", heavyCount)
	}

	// Verify QC.Round > Header.Round works for POL re-proposals while preserving BlockHeader.Hash()!
	genHash := ncrypto.DomainHash("test/wrr", []byte("gen"))
	hdr := BlockHeader{Height: 5, PrevHash: prevHash, Round: 0, Proposer: r0.Address}
	hashBeforeQC := hdr.Hash()
	votes := make([]CommitVote, 0, 3)
	for i := 0; i < 3; i++ {
		cv, err := SignPrecommit(kps[i], genHash, hdr.Height, 2, hashBeforeQC)
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, cv)
	}
	qc := &QuorumCertificate{Height: hdr.Height, Round: 2, BlockHash: hashBeforeQC, Votes: votes}
	if err := VerifyQuorumCertificate(vs, genHash, hdr, qc); err != nil {
		t.Fatalf("QC at commit round 2 for Round-0 header must verify: %v", err)
	}
	if hdr.Hash() != hashBeforeQC {
		t.Fatalf("QC must never affect BlockHeader.Hash()")
	}
	// QC.Round < Header.Round MUST be rejected!
	hdrR3 := hdr
	hdrR3.Round = 3
	if err := VerifyQuorumCertificate(vs, genHash, hdrR3, &QuorumCertificate{Height: hdrR3.Height, Round: 2, BlockHash: hdrR3.Hash(), Votes: votes}); err == nil {
		t.Fatalf("expected error when QC.Round < Header.Round")
	}
}

// TestP0_2_ProposerSelectionIndependentOfBlockContent verifies Architect P0 #2:
// CometBFT ProposerPriority WRR is persisted across heights, committed inside
// BlockHeader.StateRoot, and strictly independent of block content. A malicious
// proposer grinding block timestamps or transaction sets cannot alter the
// scheduled proposer for the next height (or any backup round).
func TestP0_2_ProposerSelectionIndependentOfBlockContent(t *testing.T) {
	kps := make([]*ncrypto.KeyPair, 4)
	vals := make([]Validator, 4)
	kpByAddr := make(map[ncrypto.Address]*ncrypto.KeyPair, 4)
	powers := []uint64{
		300 * protocol.NoetsPerNOE,
		200 * protocol.NoetsPerNOE,
		150 * protocol.NoetsPerNOE,
		100 * protocol.NoetsPerNOE,
	}
	for i := 0; i < 4; i++ {
		kps[i] = chainKey(t, fmt.Sprintf("p0-2-grind-val-%d", i))
		kpByAddr[kps[i].Address] = kps[i]
		vals[i] = Validator{Address: kps[i].Address, PubKey: kps[i].PublicKeyBytes(), VotingPower: powers[i]}
	}
	vs, err := NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	alice := chainKey(t, "p0-2-alice")
	bob := chainKey(t, "p0-2-bob")
	balances := map[ncrypto.Address]uint64{
		alice.Address: 500 * protocol.NoetsPerNOE,
	}

	chainA, err := NewChainWithCommittee(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), kps[0], balances, testfixtures.NewGenesisUniformBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	chainB, err := NewChainWithCommittee(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), kps[0], balances, testfixtures.NewGenesisUniformBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	chainC, err := NewChainWithCommittee(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), kps[0], balances, testfixtures.NewGenesisUniformBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}

	prop1 := mustProposerForHeight(t, chainA.Validators(), 1, chainA.Tip().Hash())
	prop1KP := kpByAddr[prop1.Address]

	// Variant A: baseline timestamp T=5000, empty tx set.
	blkA, err := chainA.ProduceBFTBlock(prop1KP, kps, 5000)
	if err != nil {
		t.Fatalf("chainA block 1: %v", err)
	}

	// Variant B: malicious proposer grinds block timestamp to T=5777.
	blkB, err := chainB.ProduceBFTBlock(prop1KP, kps, 5777)
	if err != nil {
		t.Fatalf("chainB block 1: %v", err)
	}

	// Variant C: malicious proposer grinds transaction set (adds transfer tx) at T=5000.
	tx, err := NewTransferTx(alice, bob.Address, 10*protocol.NoetsPerNOE, DefaultMinMempoolFeeNoets, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := chainC.SubmitTx(tx); err != nil {
		t.Fatalf("submit tx: %v", err)
	}
	blkC, err := chainC.ProduceBFTBlock(prop1KP, kps, 5000)
	if err != nil {
		t.Fatalf("chainC block 1: %v", err)
	}

	if blkA.Hash() == blkB.Hash() || blkA.Hash() == blkC.Hash() || blkB.Hash() == blkC.Hash() {
		t.Fatalf("expected distinct block hashes across timestamp/tx variations")
	}

	// Next-height proposer (and all backup rounds 0..15) MUST be bit-identical across A, B, C!
	for r := uint32(0); r <= 15; r++ {
		pA := mustProposerForRound(t, chainA.Validators(), 2, r, blkA.Hash()).Address
		pB := mustProposerForRound(t, chainB.Validators(), 2, r, blkB.Hash()).Address
		pC := mustProposerForRound(t, chainC.Validators(), 2, r, blkC.Hash()).Address
		if pA != pB || pA != pC {
			t.Fatalf("grinding changed height-2 round-%d proposer: A=%s B=%s C=%s", r, pA.Short(), pB.Short(), pC.Short())
		}
	}

	// Verify ProposerPriority is committed inside StateRoot: altering a single validator's
	// priority changes ComputeStateRoot() immediately.
	srBefore := chainA.ComputeStateRoot()
	chainA.validators.Validators[0].ProposerPriority += 1
	srAfter := chainA.ComputeStateRoot()
	if srBefore == srAfter {
		t.Fatalf("ProposerPriority mutation did not change StateRoot")
	}
	chainA.validators.Validators[0].ProposerPriority -= 1

	if err := chainA.VerifyChain(); err != nil {
		t.Fatalf("chainA VerifyChain: %v", err)
	}
	if err := chainC.VerifyChain(); err != nil {
		t.Fatalf("chainC VerifyChain: %v", err)
	}
}
