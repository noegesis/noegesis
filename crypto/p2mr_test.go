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
	otherAcc, _ := NewP2MRAccount(DomainHash("other", []byte("bob")), 2)
	if err := VerifyP2MRSignature(otherAcc.Address, msg, sigHash, trippedPolicy); !errors.Is(err, ErrInvalidP2MRProof) {
		t.Fatalf("expected ErrInvalidP2MRProof against wrong account address, got %v", err)
	}

	t.Logf("P2MR POST-QUANTUM AGILITY VERIFIED: Addr=%s | Lattice=3309B (tripwire-guarded) | Pure-SHA256-WOTS+=%dB (immune to tripwire) | Hybrid=BOTH",
		acc.Address, wotsTotalLen*32+int(acc.HashKey.Height)*32)
}
