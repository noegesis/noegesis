package crypto

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type spec003VectorFile struct {
	Merkle struct {
		LeavesUTF8      []string `json:"leaves_utf8"`
		EmptyRoot       string   `json:"empty_root"`
		TwoLeafRoot     string   `json:"two_leaf_root"`
		ThreeLeafRoot   string   `json:"three_leaf_root"`
		FourLeafDupRoot string   `json:"four_leaf_dup_root"`
	} `json:"merkle"`
	P2MR struct {
		MasterSeedHex           string `json:"master_seed_hex"`
		HashTreeHeight          uint8  `json:"hash_tree_height"`
		ExpectedMLDSAAddress    string `json:"expected_mldsa_address"`
		ExpectedHashRoot        string `json:"expected_hash_root"`
		ExpectedP2MRAddress     string `json:"expected_p2mr_address"`
		HashOnlySignMsg         string `json:"hash_only_sign_msg"`
		ExpectedHashSigLeafIdx  uint32 `json:"expected_hash_sig_leaf_index"`
	} `json:"p2mr"`
	WireFrameHeader struct {
		MsgTypeHex        string `json:"msg_type_hex"`
		PayloadLenBytes   uint32 `json:"payload_len_bytes"`
		ExpectedHeaderHex string `json:"expected_header_hex"`
	} `json:"wire_frame_header"`
}

func TestSpec003GoldenVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "spec003_golden_vectors.json"))
	if err != nil {
		t.Fatalf("read spec003_golden_vectors.json: %v", err)
	}
	var vf spec003VectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal spec003_golden_vectors.json: %v", err)
	}

	if got := ComputeMerkleRoot(nil).Hex(); got != vf.Merkle.EmptyRoot {
		t.Fatalf("empty merkle root = %s, want %s", got, vf.Merkle.EmptyRoot)
	}
	leaves := make([]Hash, len(vf.Merkle.LeavesUTF8))
	for i, s := range vf.Merkle.LeavesUTF8 {
		leaves[i] = Hash(sha256.Sum256([]byte(s)))
	}
	if got := ComputeMerkleRoot(leaves[:2]).Hex(); got != vf.Merkle.TwoLeafRoot {
		t.Fatalf("2-leaf merkle root = %s, want %s", got, vf.Merkle.TwoLeafRoot)
	}
	if got := ComputeMerkleRoot(leaves[:3]).Hex(); got != vf.Merkle.ThreeLeafRoot {
		t.Fatalf("3-leaf merkle root = %s, want %s", got, vf.Merkle.ThreeLeafRoot)
	}
	dup4 := []Hash{leaves[0], leaves[1], leaves[2], leaves[2]}
	if got := ComputeMerkleRoot(dup4).Hex(); got != vf.Merkle.FourLeafDupRoot {
		t.Fatalf("4-leaf dup merkle root = %s, want %s", got, vf.Merkle.FourLeafDupRoot)
	}
	if vf.Merkle.ThreeLeafRoot == vf.Merkle.FourLeafDupRoot {
		t.Fatalf("SPEC-003 §1.2 violation: 3-leaf root must differ from 4-leaf duplicated-tail root")
	}

	seedBytes, err := hex.DecodeString(vf.P2MR.MasterSeedHex)
	if err != nil || len(seedBytes) != 32 {
		t.Fatalf("decode master_seed_hex: %v", err)
	}
	var seed [32]byte
	copy(seed[:], seedBytes)
	acc, err := NewP2MRAccount(seed, vf.P2MR.HashTreeHeight)
	if err != nil {
		t.Fatalf("NewP2MRAccount: %v", err)
	}
	if got := acc.LatticeKey.Address.String(); got != vf.P2MR.ExpectedMLDSAAddress {
		t.Fatalf("ML-DSA address = %s, want %s", got, vf.P2MR.ExpectedMLDSAAddress)
	}
	if got := acc.HashKey.Root.Hex(); got != vf.P2MR.ExpectedHashRoot {
		t.Fatalf("hash root = %s, want %s", got, vf.P2MR.ExpectedHashRoot)
	}
	if got := acc.Address.String(); got != vf.P2MR.ExpectedP2MRAddress {
		t.Fatalf("P2MR address = %s, want %s", got, vf.P2MR.ExpectedP2MRAddress)
	}

	sig, err := acc.Sign(P2MRLeafHashOnly, []byte(vf.P2MR.HashOnlySignMsg))
	if err != nil {
		t.Fatalf("P2MR Sign HashOnly: %v", err)
	}
	if sig.HashSig == nil || sig.HashSig.LeafIndex != vf.P2MR.ExpectedHashSigLeafIdx {
		t.Fatalf("HashSig LeafIndex mismatch")
	}
	if err := VerifyP2MRSignature(acc.Address, []byte(vf.P2MR.HashOnlySignMsg), sig, P2MRPolicy{LatticeTripwireTripped: true}); err != nil {
		t.Fatalf("VerifyP2MRSignature under tripwire failed: %v", err)
	}

	// Wire frame 5-byte prefix: [be32(payloadLen+1)][msgType]
	msgTypeBytes, err := hex.DecodeString(vf.WireFrameHeader.MsgTypeHex)
	if err != nil || len(msgTypeBytes) != 1 {
		t.Fatalf("decode msg_type_hex: %v", err)
	}
	var hdr [5]byte
	binary.BigEndian.PutUint32(hdr[0:4], vf.WireFrameHeader.PayloadLenBytes+1)
	hdr[4] = msgTypeBytes[0]
	if got := hex.EncodeToString(hdr[:]); got != vf.WireFrameHeader.ExpectedHeaderHex {
		t.Fatalf("wire frame header = %s, want %s", got, vf.WireFrameHeader.ExpectedHeaderHex)
	}
}
