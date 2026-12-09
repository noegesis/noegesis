package crypto

import (
	"errors"
	"testing"
)

func TestP2MRDualLeafLatticeHashHybridAndTripwire(t *testing.T) {
	seed := DomainHash("p2mr-test-master", []byte("genesis-user1"))
	acc, err := NewP2MRAccount(seed, 3) // 8 pure-SHA-256 WOTS+ backup slots
	if err != nil {
		t.Fatal(err)
	}

	msg := []byte("Noegesis: transfer 100 NOE under P2MR post-quantum agility")
	normalPolicy := P2MRPolicy{LatticeTripwireTripped: false, WOTSTreeHeight: 3}
	trippedPolicy := P2MRPolicy{LatticeTripwireTripped: true, WOTSTreeHeight: 3}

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
	otherAcc, _ := NewP2MRAccount(DomainHash("other", []byte("bob")), 2)
	if err := VerifyP2MRSignature(otherAcc.Address, msg, sigHash, trippedPolicy); !errors.Is(err, ErrInvalidP2MRProof) {
		t.Fatalf("expected ErrInvalidP2MRProof against wrong account address, got %v", err)
	}

	t.Logf("P2MR POST-QUANTUM AGILITY VERIFIED: Addr=%s | Lattice=3309B (tripwire-guarded) | Pure-SHA256-WOTS+=%dB (immune to tripwire) | Hybrid=BOTH",
		acc.Address, wotsTotalLen*32+int(acc.HashKey.Height)*32)
}

// TestP1_6_WOTSTreeHeightFromPolicyConstantRejectsProverAuthPathLength verifies
// Round-6 P1 #6 (SPEC-003 §1.2): WOTS+ verification MUST derive expectedLeafCount
// from the verifier's P2MR parameter constant (P2MRWOTSTreeHeight / policy.WOTSTreeHeight)
// and NEVER from prover-supplied len(sig.AuthPath.Siblings).
func TestP1_6_WOTSTreeHeightFromPolicyConstantRejectsProverAuthPathLength(t *testing.T) {
	seed := DomainHash("p2mr-p1-6-height", []byte("wots-height-constant"))
	accH3, err := NewP2MRAccount(seed, 3)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("height-constant-binding")
	sigH3, err := accH3.Sign(P2MRLeafHashOnly, msg)
	if err != nil {
		t.Fatal(err)
	}
	// Under default P2MRPolicy{} (WOTSTreeHeight=0 -> canonical P2MRWOTSTreeHeight=4),
	// a prover presenting a 3-sibling AuthPath MUST be rejected even though len(Siblings)==3!
	if err := VerifyP2MRSignature(accH3.Address, msg, sigH3, P2MRPolicy{}); !errors.Is(err, ErrInvalidHashSignature) {
		t.Fatalf("expected height-3 AuthPath to fail under canonical P2MRWOTSTreeHeight=4, got %v", err)
	}
	// Under explicit WOTSTreeHeight=3, it passes.
	if err := VerifyP2MRSignature(accH3.Address, msg, sigH3, P2MRPolicy{WOTSTreeHeight: 3}); err != nil {
		t.Fatalf("expected height-3 AuthPath to pass under WOTSTreeHeight=3, got %v", err)
	}
	// Default canonical P2MRWOTSTreeHeight=4 account passes with zero-value P2MRPolicy{}.
	accH4, err := NewP2MRAccount(seed, P2MRWOTSTreeHeight)
	if err != nil {
		t.Fatal(err)
	}
	sigH4, err := accH4.Sign(P2MRLeafHashOnly, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyP2MRSignature(accH4.Address, msg, sigH4, P2MRPolicy{}); err != nil {
		t.Fatalf("expected canonical height-4 account to pass default P2MRPolicy, got %v", err)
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
