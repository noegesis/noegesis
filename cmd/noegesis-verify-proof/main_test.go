package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/node"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
	"github.com/noegesis/noegesis/sim"
)

func TestVerifyProof_ValidAndTamperedQC(t *testing.T) {
	dir := t.TempDir()

	// Build 3-validator genesis committee and genesis.json.
	valKPs := make([]*ncrypto.KeyPair, 3)
	entries := make([]node.ValidatorPubEntry, 3)
	for i := range valKPs {
		var seed [32]byte
		seed[0] = byte(i + 1)
		kp, err := ncrypto.KeyPairFromSeed(seed)
		if err != nil {
			t.Fatal(err)
		}
		valKPs[i] = kp
		entries[i] = node.FormatValidatorPubEntry(kp, 100*protocol.NoetsPerNOE)
	}
	spec, err := node.BuildFairLaunchGenesisWithCommittee(node.NetworkTestnet, "btc:950000:verify-proof-test", 1700000000, entries)
	if err != nil {
		t.Fatal(err)
	}
	genPath := filepath.Join(dir, "genesis.json")
	genRaw, _ := json.MarshalIndent(spec, "", "  ")
	if err := os.WriteFile(genPath, genRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	genHash, err := parseHashHex(spec.GenesisHash, "genesis")
	if err != nil {
		t.Fatal(err)
	}

	// Build a real .noe brain + signed CommitTx + signed RevealTx.
	brain := sim.NewGenesisUniformBrain()
	brainRaw, err := miner.EncodeBrain(brain)
	if err != nil {
		t.Fatal(err)
	}
	brainPath := filepath.Join(dir, "model.noe")
	if err := os.WriteFile(brainPath, brainRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	brainSum := sha256.Sum256(brainRaw)

	var minerSeed [32]byte
	minerSeed[0] = 99
	minerKP, err := ncrypto.KeyPairFromSeed(minerSeed)
	if err != nil {
		t.Fatal(err)
	}
	nonce := [ncrypto.NonceSize]byte{1, 2, 3, 4}
	commitHash := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  minerKP.Address,
		Tier:       1,
		Epoch:      1,
		ArchHash:   brain.ArchHash(),
		WeightRoot: brain.WeightRoot(),
		Nonce:      nonce,
	})
	sc, err := ncrypto.SignCommitment(minerKP, 1, 1, 100*protocol.NoetsPerNOE, commitHash)
	if err != nil {
		t.Fatal(err)
	}
	commitTx, err := ledger.NewCommitTx(minerKP, sc, 1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	revSub, err := protocol.SignReveal(minerKP, 1, 1, brain, nonce, 5545177, 5545177, ncrypto.Hash{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	revealTx, err := ledger.NewRevealTx(minerKP, revSub, 1000, 1)
	if err != nil {
		t.Fatal(err)
	}
	commitRaw, err := p2p.EncodeTx(commitTx)
	if err != nil {
		t.Fatal(err)
	}
	revealRaw, err := p2p.EncodeTx(revealTx)
	if err != nil {
		t.Fatal(err)
	}

	// Build finalized BlockHeader (with non-zero Round=2 to also verify round handling!) and 3/3 ML-DSA-65 QC.
	hdr := ledger.BlockHeader{
		Height:             10,
		Epoch:              1,
		TimestampUnix:      1700000100,
		BaselineArchHash:   brain.ArchHash(),
		BaselineWeightRoot: brain.WeightRoot(),
		Round:              2,
		Proposer:           valKPs[0].Address,
	}
	votes := make([]qcVoteJSON, 0, len(valKPs))
	for _, vkp := range valKPs {
		v, err := ledger.SignCommitVote(vkp, genHash, hdr)
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, qcVoteJSON{
			ValidatorAddr: v.ValidatorAddr.String(),
			SignatureHex:  hex.EncodeToString(v.Signature),
		})
	}

	pf := proofFile{
		VerificationStatus:   "header_hash_verified_qc_unverified",
		Network:              "testnet",
		NetworkID:            spec.NetworkID,
		GenesisHash:          spec.GenesisHash,
		Height:               10,
		Epoch:                1,
		Generation:           1,
		BrainName:            brain.Name,
		ArchHash:             brain.ArchHash().Hex(),
		WeightRoot:           brain.WeightRoot().Hex(),
		ModelNOESHA256:       hex.EncodeToString(brainSum[:]),
		CommitTxID:           commitTx.ID().Hex(),
		CommitTxBase64:       base64.StdEncoding.EncodeToString(commitRaw),
		RevealTxID:           revealTx.ID().Hex(),
		RevealTxBase64:       base64.StdEncoding.EncodeToString(revealRaw),
		FinalizedBlockHeight: hdr.Height,
		FinalizedBlockHash:   hdr.Hash().Hex(),
		FinalizedHeaderHex:   hex.EncodeToString(hdr.Encode()),
		FinalizedQC: &qcJSON{
			Height:    hdr.Height,
			Round:     hdr.Round,
			BlockHash: hdr.Hash().Hex(),
			Votes:     votes,
		},
	}
	proofPath := filepath.Join(dir, "noegesis_proof.json")
	pfRaw, _ := json.MarshalIndent(pf, "", "  ")
	if err := os.WriteFile(proofPath, pfRaw, 0o644); err != nil {
		t.Fatal(err)
	}

	// Happy path: positional proof path BEFORE -genesis-file flag (exact CLI syntax requested).
	var out, errBuf bytes.Buffer
	code := run([]string{proofPath, "-genesis-file", genPath, "-json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d; stderr=%s", code, errBuf.String())
	}
	var rep verifyReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if !rep.OK || !rep.GenesisVerified || !rep.HeaderVerified || !rep.BrainVerified ||
		!rep.CommitTxVerified || !rep.RevealTxVerified || !rep.BindingVerified || !rep.QCVerified {
		t.Fatalf("expected all verification booleans true, got %+v", rep)
	}

	// Adversarial test 1: flip a bit in a QC vote signature -> MUST FAIL.
	badPF := pf
	badVotes := append([]qcVoteJSON(nil), votes...)
	sigBytes, _ := hex.DecodeString(badVotes[0].SignatureHex)
	sigBytes[0] ^= 0xFF
	badVotes[0].SignatureHex = hex.EncodeToString(sigBytes)
	// Keep only 2 votes (one tampered -> remaining 1/3 < 2/3 quorum)
	badPF.FinalizedQC = &qcJSON{
		Height:    hdr.Height,
		Round:     hdr.Round,
		BlockHash: hdr.Hash().Hex(),
		Votes:     badVotes[:2],
	}
	badPath := filepath.Join(dir, "bad_qc_proof.json")
	badRaw, _ := json.MarshalIndent(badPF, "", "  ")
	_ = os.WriteFile(badPath, badRaw, 0o644)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{badPath, "-genesis-file", genPath}, &out, &errBuf); code == 0 {
		t.Fatalf("expected tampered QC to fail verification, but got exit 0")
	}
	if !strings.Contains(errBuf.String(), "quorum verification failed") {
		t.Fatalf("expected quorum verification error, got: %s", errBuf.String())
	}

	// Adversarial test 2: missing committee when QC present -> MUST FAIL.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{proofPath}, &out, &errBuf); code == 0 {
		t.Fatalf("expected missing committee to fail verification, got exit 0")
	}
}
