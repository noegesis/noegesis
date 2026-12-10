//go:build ignore

// Standalone, zero-dependency generator & verifier for SPEC-003 / SPEC-006 Wire v11
// normative golden vectors and the canonical genesis.json golden file.
//
// Usage (from repository root):
//
//	go run ./spec/testdata/gen_spec003_v11_vectors.go
//	go run ./spec/testdata/gen_spec003_v11_vectors.go -write-genesis spec/testdata/spec003_v11_genesis_golden.json
package main

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
)

func dh(domain string, parts ...[]byte) []byte {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write([]byte{0})
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func dhf(domain string, fields ...[]byte) []byte {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write([]byte{0})
	for _, f := range fields {
		h.Write(be32(uint32(len(f))))
		h.Write(f)
	}
	return h.Sum(nil)
}

func be32(v uint32) []byte { b := make([]byte, 4); binary.BigEndian.PutUint32(b, v); return b }
func be64(v uint64) []byte { b := make([]byte, 8); binary.BigEndian.PutUint64(b, v); return b }
func rep(b byte, n int) []byte {
	return bytes.Repeat([]byte{b}, n)
}
func lb(b []byte) []byte      { return append(be32(uint32(len(b))), b...) }
func cat(ps ...[]byte) []byte { return bytes.Join(ps, nil) }

func merkleLeaf(x []byte) []byte {
	return dh("noegesis/v0/merkle-leaf", x)
}

// Canonical genesis.json schema (SPEC-003 §3.8.2, Wire v11).
type genesisValidatorTx struct {
	Address     string `json:"address"`
	PubKeyHex   string `json:"pubkey_hex"`
	VotingPower uint64 `json:"voting_power"`
	GentxSigHex string `json:"gentx_sig_hex"`
}

type genesisFileSpecV11 struct {
	SpecVersion          string               `json:"spec_version"`
	Network              string               `json:"network"`
	NetworkID            string               `json:"network_id"`
	ExternalAnchor       string               `json:"external_anchor"`
	GenesisTimeUnix      int64                `json:"genesis_time_unix"`
	ZeroPremine          bool                 `json:"zero_premine"`
	EpochDurationBlocks  uint64               `json:"epoch_duration_blocks"`
	FreeSlotsPerEpoch    int                  `json:"free_slots_per_epoch"`
	PolicyHash           string               `json:"policy_hash"`
	GenesisCommittee     []genesisValidatorTx `json:"genesis_committee"`
	GenesisCommitteeHash string               `json:"genesis_committee_hash"`
	GenesisHash          string               `json:"genesis_hash"`
}

func buildCanonicalGenesisGolden() ([]byte, error) {
	// Deliberately includes '<', '>', and '&' in <headline> to pin Go encoding/json
	// canonical HTML escaping (\u003c, \u003e, \u0026) and single trailing '\n'.
	spec := genesisFileSpecV11{
		SpecVersion:         "noegesis-genesis/v11",
		Network:             "testnet",
		NetworkID:           "noegesis-testnet-1",
		ExternalAnchor:      `btc:880000:0000000000000000000123456789abcdef0123456789abcdef0123456789ab | Genesis <v11> & "Fair" > Launch`,
		GenesisTimeUnix:     1770000000,
		ZeroPremine:         true,
		EpochDurationBlocks: 10,
		FreeSlotsPerEpoch:   8,
		PolicyHash:          "b505c68cd288eb7fef6ef8f4f574c25689c490563ea08e29077a2b9ca7c4dfee",
		GenesisCommittee: []genesisValidatorTx{
			{
				Address:     "noe1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqf4t3r8",
				PubKeyHex:   hex.EncodeToString(rep(0x11, 4)),
				VotingPower: 10000000000,
				GentxSigHex: hex.EncodeToString(rep(0x22, 4)),
			},
		},
		GenesisCommitteeHash: hex.EncodeToString(rep(0x33, 32)),
		GenesisHash:          hex.EncodeToString(rep(0x44, 32)),
	}
	raw, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func main() {
	writeGenesis := flag.String("write-genesis", "", "optional output path for canonical genesis.json encoding golden fixture")
	flag.Parse()

	// 1. WTxID v1 (SPEC-003 §4.5.8 item 1)
	txBytes := func(chEpoch uint64) []byte {
		return cat(
			[]byte{0x01},     // Type = TxTransfer
			rep(0x11, 32),    // Sender
			lb(rep(0x22, 4)), // SenderPubKey
			be64(7),          // Nonce
			be64(1000),       // Fee
			lb(rep(0x33, 4)), // Signature
			rep(0x44, 32),    // To
			be64(500000),     // Amount
			[]byte{0x00},     // Commitment == nil
			[]byte{0x00},     // GenesisTicket == nil
			[]byte{0x00},     // Reveal == nil
			be64(chEpoch),    // ChallengeEpoch
			be32(0),          // ChallengeTier
		)
	}
	wtxClean := dh("noegesis/v1/wtxid", txBytes(0))
	wtxSmuggled := dh("noegesis/v1/wtxid", txBytes(99))
	fmt.Printf("WTxID_v1_clean            = %x\n", wtxClean)
	fmt.Printf("WTxID_v1_smuggled         = %x\n", wtxSmuggled)

	// 2. EvidenceHash v1: ev.Hash() vs Header.EvidenceHash = ComputeMerkleRoot([ev.Hash()]) (SPEC-003 §3.6, §4.5.8)
	evHash := dhf("noegesis/v1/equivocation-evidence",
		rep(0x01, 32), // GenesisHash
		be64(10),      // Height
		be32(2),       // Round
		be32(2),       // RoundB
		[]byte{0x02},  // VoteType = VoteTypeCommit
		rep(0xaa, 32), // BlockHashA
		rep(0xbb, 32), // BlockHashB
		rep(0xcc, 4),  // OffenderPubKey
		rep(0xdd, 32), // VoteA.ValidatorAddr
		rep(0xee, 4),  // VoteA.Signature
		rep(0xdd, 32), // VoteB.ValidatorAddr
		rep(0xff, 4),  // VoteB.Signature
	)
	headerEvidenceHash := merkleLeaf(evHash)
	fmt.Printf("ev.Hash()_v1              = %x\n", evHash)
	fmt.Printf("Header.EvidenceHash_v1    = %x\n", headerEvidenceHash)

	// 3. ExamRoot v1 (SPEC-003 §4.5.8 item 2)
	examHash := func(tokens ...uint32) []byte {
		b := be32(uint32(len(tokens)))
		for _, tok := range tokens {
			b = append(b, be32(tok)...)
		}
		return dh("noegesis/v0/exam", b)
	}
	canaryH := examHash(1, 2)
	fullH := examHash(1, 2, 3, 4)
	examRootV1 := dhf("noegesis/v1/exam-root", be64(1), rep(0x05, 32), canaryH, fullH, []byte("ep1-exam"))
	fmt.Printf("CanaryExamHash            = %x\n", canaryH)
	fmt.Printf("FullExamHash              = %x\n", fullH)
	fmt.Printf("ExamRoot_v1               = %x\n", examRootV1)

	// 4. STS Transcript & HKDF (SPEC-003 §4.2 item 3)
	helloBytes := func(listen string, h uint64, pk, nonce, eph byte, kem []byte) []byte {
		return cat(
			lb([]byte("noegesis-testnet-1")),
			be32(11),
			be32(11),
			lb([]byte("noegesis-node/0.9.1")),
			lb([]byte(listen)),
			rep(0x21, 32),
			rep(0x22, 32),
			be64(h),
			lb(rep(pk, 4)),
			rep(nonce, 32),
			rep(eph, 32),
			lb(kem),
		)
	}
	hi := helloBytes("198.51.100.1:9090", 42, 0x31, 0x41, 0x51, rep(0x61, 4))
	hr := helloBytes("198.51.100.2:9090", 43, 0x32, 0x42, 0x52, nil)
	th := dhf("noegesis/v1/p2p-sts-transcript", hi, hr, rep(0x71, 4))
	ikm := cat(rep(0x81, 32), rep(0x82, 32))
	kI2R, err := hkdf.Key(sha256.New, ikm, th, "noegesis/v1/p2p-aead-i2r", 32)
	if err != nil {
		panic(err)
	}
	kR2I, err := hkdf.Key(sha256.New, ikm, th, "noegesis/v1/p2p-aead-r2i", 32)
	if err != nil {
		panic(err)
	}
	fmt.Printf("STS_TranscriptHash        = %x\n", th)
	fmt.Printf("HKDF_key_I2R              = %x\n", kI2R)
	fmt.Printf("HKDF_key_R2I              = %x\n", kR2I)

	// 5. BOM .noe v2 golden vectors (SPEC-006 §6.1.1)
	prog := cat(be32(4), be32(1), be32(4), be32(0), []byte{0, 0}, be32(1),
		[]byte{0x03}, []byte{0, 0}, []byte{0, 0}, []byte{0, 0}, []byte{0, 0}, rep(0, 4), rep(0, 4), []byte{0})
	noe := func(name []byte) []byte {
		return cat([]byte("NOEBRAIN"), be32(2), lb(name), lb(prog), be32(1), be32(1), be32(4), []byte{1}, be32(4), rep(0, 16))
	}
	acc := noe([]byte("foo"))
	rej := noe([]byte("\xEF\xBB\xBFfoo"))
	accSum := sha256.Sum256(acc)
	rejSum := sha256.Sum256(rej)
	fmt.Printf("BOM_accept_sha256 (%dB)  = %x\n", len(acc), accSum)
	fmt.Printf("BOM_reject_sha256 (%dB)  = %x\n", len(rej), rejSum)

	// 6. Canonical genesis.json golden encoding (SPEC-003 §3.8.2, R5)
	genRaw, err := buildCanonicalGenesisGolden()
	if err != nil {
		panic(err)
	}
	genSum := sha256.Sum256(genRaw)
	fmt.Printf("GenesisJSON_golden (%dB) = %x\n", len(genRaw), genSum)
	if *writeGenesis != "" {
		if err := os.WriteFile(*writeGenesis, genRaw, 0o644); err != nil {
			panic(err)
		}
		fmt.Printf("Wrote canonical genesis golden to %s\n", *writeGenesis)
	}
}
