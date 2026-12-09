package crypto

import (
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

func TestMerkleOddPromotionDefeatsCVE2012_2459(t *testing.T) {
	a := Hash(sha256.Sum256([]byte("tx-a")))
	b := Hash(sha256.Sum256([]byte("tx-b")))
	c := Hash(sha256.Sum256([]byte("tx-c")))

	r3 := ComputeMerkleRoot([]Hash{a, b, c})
	r4dup := ComputeMerkleRoot([]Hash{a, b, c, c})
	if r3 == r4dup {
		t.Fatalf("CVE-2012-2459 regression: ComputeMerkleRoot([a,b,c]) == ComputeMerkleRoot([a,b,c,c]) == %s", r3.Hex())
	}

	// Verify odd-promoted 3-leaf proofs still verify for every leaf index (including promoted leaf 2).
	leaves3 := []Hash{a, b, c}
	for i := range leaves3 {
		p, err := BuildMerkleProof(leaves3, i)
		if err != nil {
			t.Fatalf("BuildMerkleProof(3, %d): %v", i, err)
		}
		if !VerifyMerkleProof(r3, leaves3[i], len(leaves3), p) {
			t.Fatalf("VerifyMerkleProof failed for 3-leaf index %d", i)
		}
	}
}

// TestP1_8_VerifyMerkleProofBindsIndexAndRejectsSpoofedPositions verifies P1 #8:
// VerifyMerkleProof strictly binds proof.Index to the sibling direction path
// (including odd-promoted trailing leaves), rejecting any forged/shifted Index.
func TestP1_8_VerifyMerkleProofBindsIndexAndRejectsSpoofedPositions(t *testing.T) {
	for _, n := range []int{2, 3, 4, 5, 7, 8} {
		leaves := make([]Hash, n)
		for i := range leaves {
			leaves[i] = Hash(sha256.Sum256([]byte{byte(n), byte(i)}))
		}
		root := ComputeMerkleRoot(leaves)
		for i := 0; i < n; i++ {
			p, err := BuildMerkleProof(leaves, i)
			if err != nil {
				t.Fatalf("BuildMerkleProof(%d, %d): %v", n, i, err)
			}
			if !VerifyMerkleProofAt(root, leaves[i], i, n, p) {
				t.Fatalf("honest proof failed for n=%d i=%d", n, i)
			}
			// Negative index MUST fail.
			neg := *p
			neg.Index = -1
			if VerifyMerkleProof(root, leaves[i], n, &neg) {
				t.Fatalf("n=%d i=%d accepted negative proof.Index", n, i)
			}
			// Presenting leaf i's proof under ANY other index j != i MUST fail!
			for j := 0; j < n+2; j++ {
				if j == i {
					continue
				}
				spoof := *p
				spoof.Index = j
				if VerifyMerkleProof(root, leaves[i], n, &spoof) {
					t.Fatalf("n=%d leaf %d proof verified under forged Index=%d!", n, i, j)
				}
				if VerifyMerkleProofAt(root, leaves[i], j, n, p) {
					t.Fatalf("n=%d leaf %d proof accepted by VerifyMerkleProofAt(%d)!", n, i, j)
				}
			}
			// Verifier expectedLeafCount <= 0 MUST ALWAYS fail (zero LeafCount==0 fallback!).
			if VerifyMerkleProofAt(root, leaves[i], i, 0, p) {
				t.Fatalf("expectedLeafCount=0 must be rejected (no fallback) for n=%d i=%d", n, i)
			}
		}
	}
}

// TestP1_7_RFC6962AuditPathRejectsProverLeafCountAndIndexEquivalences verifies
// Round-5 Architect P1 #7:
//   - Under odd-node promotion / RFC 6962, leaf 4 of a 5-leaf tree has a single
//     left sibling (root of leaves 0..3). If a verifier trusted prover-supplied
//     LeafCount, that SAME proof could pass under 3 different (Index, LeafCount)
//     pairs: (4, 5), (2, 3), and (1, 2).
//   - With verifier-committed expectedLeafCount and RFC 6962 audit path, ONLY
//     (expectedIndex=4, expectedLeafCount=5) passes; (2, 3), (1, 2), lying
//     proof.LeafCount, and expectedLeafCount=0 are ALL strictly rejected!
func TestP1_7_RFC6962AuditPathRejectsProverLeafCountAndIndexEquivalences(t *testing.T) {
	leaves := make([]Hash, 5)
	for i := range leaves {
		leaves[i] = Hash(sha256.Sum256([]byte{0x55, byte(i)}))
	}
	root := ComputeMerkleRoot(leaves)
	p4, err := BuildMerkleProof(leaves, 4)
	if err != nil {
		t.Fatalf("BuildMerkleProof(5, 4): %v", err)
	}
	// Legitimate verification against committed leafCount=5 at index=4 MUST pass.
	if !VerifyMerkleProofAt(root, leaves[4], 4, 5, p4) {
		t.Fatal("honest RFC 6962 audit path for (index=4, leafCount=5) failed")
	}
	// Forged Index=2 with prover-claimed LeafCount=3 against verifier's committed leafCount=5 MUST FAIL!
	forged2 := *p4
	forged2.Index = 2
	forged2.LeafCount = 3
	if VerifyMerkleProofAt(root, leaves[4], 2, 5, &forged2) {
		t.Fatal("RFC 6962 audit path accepted forged (index=2, proverLeafCount=3) against committed leafCount=5")
	}
	// Forged Index=1 with prover-claimed LeafCount=2 against verifier's committed leafCount=5 MUST FAIL!
	forged1 := *p4
	forged1.Index = 1
	forged1.LeafCount = 2
	if VerifyMerkleProofAt(root, leaves[4], 1, 5, &forged1) {
		t.Fatal("RFC 6962 audit path accepted forged (index=1, proverLeafCount=2) against committed leafCount=5")
	}
	// Even with correct Index=4, lying prover LeafCount != committed leafCount=5 MUST FAIL!
	lyingCount := *p4
	lyingCount.LeafCount = 7
	if VerifyMerkleProofAt(root, leaves[4], 4, 5, &lyingCount) {
		t.Fatal("RFC 6962 audit path accepted lying prover LeafCount=7 against committed leafCount=5")
	}
	// expectedLeafCount == 0 MUST FAIL (no fallback branch).
	zeroCount := *p4
	zeroCount.LeafCount = 0
	if VerifyMerkleProofAt(root, leaves[4], 4, 0, &zeroCount) {
		t.Fatal("RFC 6962 audit path must reject expectedLeafCount=0")
	}
}

func TestMerkleLeafAndNodeDomainSeparation(t *testing.T) {
	a := Hash(sha256.Sum256([]byte("leaf-a")))
	b := Hash(sha256.Sum256([]byte("leaf-b")))
	c := Hash(sha256.Sum256([]byte("leaf-c")))
	d := Hash(sha256.Sum256([]byte("leaf-d")))

	// 4-leaf root must NEVER equal 2-leaf root over its internal nodes!
	r4 := ComputeMerkleRoot([]Hash{a, b, c, d})
	ab := HashMerkleNode(HashMerkleLeaf(a), HashMerkleLeaf(b))
	cd := HashMerkleNode(HashMerkleLeaf(c), HashMerkleLeaf(d))
	r2Internal := ComputeMerkleRoot([]Hash{ab, cd})
	if r4 == r2Internal {
		t.Fatalf("second-preimage regression: 4-leaf root == 2-internal-node root (%s)", r4.Hex())
	}

	// 3-leaf root [a,b,c] must NEVER equal 2-leaf root [N(L(a),L(b)), c]!
	r3 := ComputeMerkleRoot([]Hash{a, b, c})
	r2Promoted := ComputeMerkleRoot([]Hash{ab, c})
	if r3 == r2Promoted {
		t.Fatalf("second-preimage regression: 3-leaf root == [N(L(a),L(b)), c] root (%s)", r3.Hex())
	}

	// Single-leaf root must wrap leaf (never equal raw leaf hash).
	r1 := ComputeMerkleRoot([]Hash{a})
	if r1 == a {
		t.Fatalf("1-leaf root must be domain-separated from raw leaf hash")
	}
}

func TestAddressBech32mChecksumRejectsTyposAndLegacyHex(t *testing.T) {
	seed := DomainHash("test-bech32m-seed", []byte("alice"))
	kp, err := KeyPairFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	encoded := kp.Address.String()
	if !strings.HasPrefix(encoded, "noe1") || len(encoded) != 62 {
		t.Fatalf("unexpected Bech32m address format: %q (len=%d)", encoded, len(encoded))
	}

	parsed, err := ParseAddress(encoded)
	if err != nil || parsed != kp.Address {
		t.Fatalf("ParseAddress(%q) = (%s, %v), want %s", encoded, parsed.String(), err, kp.Address.String())
	}
	// All-uppercase Bech32m is valid per BIP-350; mixed case must be rejected.
	if pUpper, err := ParseAddress(strings.ToUpper(encoded)); err != nil || pUpper != kp.Address {
		t.Fatalf("uppercase Bech32m should parse cleanly: err=%v", err)
	}
	mixed := "Noe1" + encoded[4:]
	if _, err := ParseAddress(mixed); !errors.Is(err, ErrInvalidAddress) {
		t.Fatalf("mixed-case Bech32m must fail with ErrInvalidAddress, got %v", err)
	}

	// Flipping EVERY single character in data or checksum must be rejected!
	for i := 4; i < len(encoded); i++ {
		mut := []byte(encoded)
		if mut[i] == 'q' {
			mut[i] = 'p'
		} else {
			mut[i] = 'q'
		}
		if _, err := ParseAddress(string(mut)); !errors.Is(err, ErrInvalidAddress) {
			t.Fatalf("single-char typo at pos %d (%q) was accepted: err=%v", i, string(mut), err)
		}
	}

	// Legacy unchecksummed formats and leading/trailing whitespace MUST be rejected (Round-8 P2 #12).
	for _, legacy := range []string{
		"noe1_" + kp.Address.Hex(),
		kp.Address.Hex(),
		"btc1" + encoded[4:],
		kp.Address.Short(),
		" " + encoded,
		encoded + " ",
		"\t" + encoded,
		encoded + "\n",
		" " + encoded + "\r\n",
	} {
		if _, err := ParseAddress(legacy); !errors.Is(err, ErrInvalidAddress) {
			t.Fatalf("legacy/whitespace/non-Bech32m address %q must be rejected, got %v", legacy, err)
		}
	}
}

func TestDomainHashFieldsPreventsVariableLengthCollision(t *testing.T) {
	// Raw DomainHash collides when two variable-length fields shift their boundary.
	raw1 := DomainHash("test/concat", []byte("arxiv"), []byte("2612.0001"))
	raw2 := DomainHash("test/concat", []byte("arxiv2612"), []byte(".0001"))
	if raw1 != raw2 {
		t.Fatalf("expected raw DomainHash boundary collision baseline")
	}

	// DomainHashFields length-prefixes every field, preventing boundary ambiguity.
	safe1 := DomainHashFields("test/concat", []byte("arxiv"), []byte("2612.0001"))
	safe2 := DomainHashFields("test/concat", []byte("arxiv2612"), []byte(".0001"))
	if safe1 == safe2 {
		t.Fatalf("DomainHashFields collided across shifted field boundary: %s", safe1.Hex())
	}
}
