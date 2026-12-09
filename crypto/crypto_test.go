package crypto

import (
	"bytes"
	"testing"
)

func TestMLDSA65SignAndVerify(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	if len(kp.PublicKeyBytes()) != PublicKeySize {
		t.Fatalf("expected pubkey size %d, got %d", PublicKeySize, len(kp.PublicKeyBytes()))
	}

	msg := []byte("noegesis genesis block proof of intelligence")
	sig, err := kp.SignDeterministic(ContextCommit, msg)
	if err != nil {
		t.Fatalf("SignDeterministic failed: %v", err)
	}
	if len(sig) != SignatureSize {
		t.Fatalf("expected signature size %d, got %d", SignatureSize, len(sig))
	}

	// Valid verification
	if err := Verify(kp.PublicKeyBytes(), ContextCommit, msg, sig); err != nil {
		t.Fatalf("Verify failed on valid signature: %v", err)
	}

	// Deterministic re-signing produces identical bytes
	sig2, err := kp.SignDeterministic(ContextCommit, msg)
	if err != nil {
		t.Fatalf("second SignDeterministic failed: %v", err)
	}
	if !bytes.Equal(sig, sig2) {
		t.Fatalf("deterministic ML-DSA-65 signature differed across calls")
	}

	// Tampered message must fail
	tampered := append([]byte(nil), msg...)
	tampered[0] ^= 0xff
	if err := Verify(kp.PublicKeyBytes(), ContextCommit, tampered, sig); err == nil {
		t.Fatalf("expected verification failure on tampered message")
	}

	// Wrong context must fail (FIPS 204 domain separation)
	if err := Verify(kp.PublicKeyBytes(), ContextReveal, msg, sig); err == nil {
		t.Fatalf("expected verification failure on mismatched context")
	}

	// Deterministic seed reconstruction must yield identical address and valid verify
	seed := kp.Seed()
	kp2, err := KeyPairFromSeed(seed)
	if err != nil {
		t.Fatalf("KeyPairFromSeed failed: %v", err)
	}
	if kp2.Address != kp.Address {
		t.Fatalf("seed-reconstructed address mismatch: %s != %s", kp2.Address, kp.Address)
	}
}

func TestCommitRevealPreventsPlagiarism(t *testing.T) {
	var aliceSeed, eveSeed [SeedSize]byte
	aliceSeed[0] = 0xA1
	eveSeed[0] = 0xE5

	alice, err := KeyPairFromSeed(aliceSeed)
	if err != nil {
		t.Fatal(err)
	}
	eve, err := KeyPairFromSeed(eveSeed)
	if err != nil {
		t.Fatal(err)
	}

	archHash := DomainHash("test/arch", []byte("brain-v1"))
	weightRoot := DomainHash("test/weights", []byte("quantized-q16"))
	nonce := [NonceSize]byte{1, 2, 3, 4, 5}

	alicePayload := CommitmentPayload{
		MinerAddr:  alice.Address,
		Tier:       0,
		Epoch:      1,
		ArchHash:   archHash,
		WeightRoot: weightRoot,
		Nonce:      nonce,
	}
	commitHash := ComputeCommitment(alicePayload)

	sc, err := SignCommitment(alice, 0, 1, 100_000_000, commitHash)
	if err != nil {
		t.Fatalf("SignCommitment failed: %v", err)
	}
	if err := VerifySignedCommitment(sc); err != nil {
		t.Fatalf("VerifySignedCommitment failed: %v", err)
	}
	if !VerifyCommitment(sc.Commitment, alicePayload) {
		t.Fatalf("Alice's own reveal should match her commitment")
	}

	// Eve copies Alice's revealed (archHash, weightRoot, nonce) and tries to claim under Eve's address
	evePayload := alicePayload
	evePayload.MinerAddr = eve.Address
	if VerifyCommitment(sc.Commitment, evePayload) {
		t.Fatalf("plagiarized payload under Eve's address MUST NOT match Alice's commitment")
	}

	// Even if Eve pre-committed a dummy brain before cutoff, Alice's revealed brain cannot match Eve's pre-cutoff commitment
	eveDummyPayload := CommitmentPayload{
		MinerAddr:  eve.Address,
		Tier:       0,
		Epoch:      1,
		ArchHash:   DomainHash("test/arch", []byte("dummy")),
		WeightRoot: DomainHash("test/weights", []byte("dummy")),
		Nonce:      [NonceSize]byte{9, 9, 9},
	}
	eveCommit := ComputeCommitment(eveDummyPayload)
	if VerifyCommitment(eveCommit, evePayload) {
		t.Fatalf("Alice's weights MUST NOT match Eve's pre-cutoff commitment")
	}

	// Forging address on a signed commitment must fail
	forged := *sc
	forged.MinerAddr = eve.Address
	if err := VerifySignedCommitment(&forged); err == nil {
		t.Fatalf("expected address mismatch / signature error on forged commitment")
	}
}

func TestMerkleTreeAndProofs(t *testing.T) {
	if ComputeMerkleRoot(nil).IsZero() {
		t.Fatalf("empty merkle root should be domain hash, not zero")
	}

	for _, n := range []int{1, 2, 3, 4, 5, 7, 8} {
		leaves := make([]Hash, n)
		for i := 0; i < n; i++ {
			leaves[i] = DomainHash("leaf", []byte{byte(i), byte(n)})
		}
		root := ComputeMerkleRoot(leaves)
		for i := 0; i < n; i++ {
			proof, err := BuildMerkleProof(leaves, i)
			if err != nil {
				t.Fatalf("n=%d i=%d BuildMerkleProof error: %v", n, i, err)
			}
			if !VerifyMerkleProof(root, leaves[i], n, proof) {
				t.Fatalf("n=%d i=%d VerifyMerkleProof returned false", n, i)
			}
			// Mutated leaf must fail
			badLeaf := leaves[i]
			badLeaf[0] ^= 0x01
			if VerifyMerkleProof(root, badLeaf, n, proof) {
				t.Fatalf("n=%d i=%d mutated leaf unexpectedly verified", n, i)
			}
		}
	}
}
