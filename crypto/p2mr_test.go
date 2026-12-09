package crypto

import (
	"errors"
	"testing"
)

func TestP2MRDualLeafLatticeHashHybridAndTripwire(t *testing.T) {
	seed := DomainHash("p2mr-test-master", []byte("genesis-user1"))
	acc, err := NewP2MRAccount(seed, P2MRWOTSTreeHeight) // 16 pure-SHA-256 WOTS+ backup slots
	if err != nil {
		t.Fatal(err)
	}

	msg := []byte("Noegesis: transfer 100 NOE under P2MR post-quantum agility")
	normalPolicy := P2MRPolicy{LatticeTripwireTripped: false}
	trippedPolicy := P2MRPolicy{LatticeTripwireTripped: true}

	// 1. Leaf (a): Fast ML-DSA-65 lattice path works under normal policy
	sigLat, err := acc.Sign(P2MRLeafLattice, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyP2MRSignature(acc.Address, msg, sigLat, normalPolicy); err != nil {
		t.Fatalf("normal lattice leaf verification failed: %v", err)
	}
	// Tampering 1 byte of msg must fail
	if err := VerifyP2MRSignature(acc.Address, []byte("tampered"), sigLat, normalPolicy); err == nil {
		t.Fatalf("expected tampered message to fail lattice leaf verification")
	}

	// 2. Tripwire fires (simulated future lattice break): Leaf (a) MUST be disabled immediately!
	if err := VerifyP2MRSignature(acc.Address, msg, sigLat, trippedPolicy); !errors.Is(err, ErrLatticeTripwireTripped) {
		t.Fatalf("expected ErrLatticeTripwireTripped when tripwire is active, got %v", err)
	}

	// 3. Leaf (b): Pure SHA-256 WOTS+ Merkle fallback stays 100% spendable even after Tripwire!
	sigHash, err := acc.Sign(P2MRLeafHashOnly, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyP2MRSignature(acc.Address, msg, sigHash, trippedPolicy); err != nil {
		t.Fatalf("pure SHA-256 fallback leaf MUST succeed after lattice tripwire: %v", err)
	}
	// Flipping 1 bit in WOTS+ hash signature must fail
	sigHashBad := *sigHash
	badHS := *sigHash.HashSig
	badHS.WOTSSig[0][0] ^= 0x01
	sigHashBad.HashSig = &badHS
	if err := VerifyP2MRSignature(acc.Address, msg, &sigHashBad, trippedPolicy); !errors.Is(err, ErrInvalidHashSignature) {
		t.Fatalf("expected ErrInvalidHashSignature on 1-bit flipped WOTS+ sig, got %v", err)
	}

	// 4. Leaf (c): Hybrid (ML-DSA-65 + pure SHA-256 WOTS+, BOTH must verify!)
	sigHyb, err := acc.Sign(P2MRLeafHybrid, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyP2MRSignature(acc.Address, msg, sigHyb, normalPolicy); err != nil {
		t.Fatalf("hybrid dual-signature leaf verification failed: %v", err)
	}
	// Breaking ONLY the lattice half of a hybrid signature must fail
	sigHybBadLat := *sigHyb
	sigHybBadLat.LatticeSig = append([]byte(nil), sigHyb.LatticeSig...)
	sigHybBadLat.LatticeSig[10] ^= 0xFF
	if err := VerifyP2MRSignature(acc.Address, msg, &sigHybBadLat, normalPolicy); err == nil {
		t.Fatalf("expected hybrid leaf to fail when ML-DSA half is corrupted")
	}

	// Wrong account address must reject valid leaf proof
	otherAcc, _ := NewP2MRAccount(DomainHash("other", []byte("bob")), P2MRWOTSTreeHeight)
	if err := VerifyP2MRSignature(otherAcc.Address, msg, sigHash, trippedPolicy); !errors.Is(err, ErrInvalidP2MRProof) {
		t.Fatalf("expected ErrInvalidP2MRProof against wrong account address, got %v", err)
	}

	t.Logf("P2MR POST-QUANTUM AGILITY VERIFIED: Addr=%s | Lattice=3309B (tripwire-guarded) | Pure-SHA256-WOTS+=%dB (immune to tripwire) | Hybrid=BOTH",
		acc.Address, wotsTotalLen*32+int(acc.HashKey.Height)*32)
}

// TestP1_6_WOTSTreeHeightFromPolicyConstantRejectsProverAuthPathLength verifies
// Round-6 P1 #6 & Round-8 P2 #12 (SPEC-003 §1.2): P2MR WOTS+ tree height is
// fixed to the protocol constant P2MRWOTSTreeHeight (4) — non-canonical account
// creation heights and prover-supplied AuthPaths with non-canonical lengths are
// unconditionally rejected.
func TestP1_6_WOTSTreeHeightFromPolicyConstantRejectsProverAuthPathLength(t *testing.T) {
	seed := DomainHash("p2mr-p1-6-height", []byte("wots-height-constant"))
	for _, badH := range []uint8{0, 1, 2, 3, 5, 8, 12} {
		if _, err := NewP2MRAccount(seed, badH); !errors.Is(err, ErrUnsupportedWOTSTreeHeight) {
			t.Fatalf("NewP2MRAccount(height=%d) = %v, want ErrUnsupportedWOTSTreeHeight", badH, err)
		}
	}

	// Even if a malicious prover manually constructs a 3-leaf P2MR account around
	// a height-3 WOTS+ tree (8 leaves), VerifyP2MRSignature strictly enforces the
	// canonical protocol constant P2MRWOTSTreeHeight=4 and rejects it.
	msg := []byte("height-constant-binding")
	latKP, err := KeyPairFromSeed(DomainHash("noegesis/v0/p2mr-seed-lattice", seed[:]))
	if err != nil {
		t.Fatal(err)
	}
	hashKPH3, err := NewHashSigKeyPair(DomainHash("noegesis/v0/p2mr-seed-hash", seed[:]), 3)
	if err != nil {
		t.Fatal(err)
	}
	forgedLeaves := []Hash{
		DomainHash(DomainP2MRLattice, latKP.PublicKeyBytes()),
		DomainHash(DomainP2MRHash, hashKPH3.Root[:]),
		DomainHash(DomainP2MRHybrid, latKP.PublicKeyBytes(), hashKPH3.Root[:]),
	}
	forgedAddr := Address(ComputeMerkleRoot(forgedLeaves))
	forgedLeafProof, err := BuildMerkleProof(forgedLeaves, 1)
	if err != nil {
		t.Fatal(err)
	}
	forgedHS, err := hashKPH3.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	forgedSig := &P2MRSignature{
		LeafVersion: P2MRLeafHashOnly,
		LeafProof:   forgedLeafProof,
		HashRoot:    hashKPH3.Root,
		HashSig:     forgedHS,
	}
	if err := VerifyP2MRSignature(forgedAddr, msg, forgedSig, P2MRPolicy{}); !errors.Is(err, ErrInvalidHashSignature) {
		t.Fatalf("expected height-3 AuthPath to fail under canonical P2MRWOTSTreeHeight=4, got %v", err)
	}

	// Default canonical P2MRWOTSTreeHeight=4 account passes with P2MRPolicy{}.
	accH4, err := NewP2MRAccount(seed, P2MRWOTSTreeHeight)
	if err != nil {
		t.Fatal(err)
	}
	sigH4, err := accH4.Sign(P2MRLeafHashOnly, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyP2MRSignature(accH4.Address, msg, sigH4, P2MRPolicy{}); err != nil {
		t.Fatalf("expected canonical height-4 account to pass P2MRPolicy, got %v", err)
	}
	// Truncating AuthPath to a forged subtree root (depth 2) MUST be rejected!
	truncProof := *sigH4.HashSig.AuthPath
	truncProof.Siblings = append([]Hash(nil), sigH4.HashSig.AuthPath.Siblings[:2]...)
	truncProof.IsRight = append([]bool(nil), sigH4.HashSig.AuthPath.IsRight[:2]...)
	truncSig := *sigH4.HashSig
	truncSig.AuthPath = &truncProof
	if err := VerifyHashSignature(accH4.HashKey.Root, P2MRWOTSTreeHeight, msg, &truncSig); !errors.Is(err, ErrInvalidHashSignature) {
		t.Fatalf("expected truncated AuthPath to fail under committed height=%d, got %v", P2MRWOTSTreeHeight, err)
	}
}
