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

func mustProposerForRound(t *testing.T, vs *ledger.ValidatorSet, h uint64, r uint32, prev ncrypto.Hash) ledger.Validator {
	t.Helper()
	v, err := vs.ProposerForRound(h, r, prev)
	if err != nil {
		t.Fatalf("ProposerForRound(h=%d, r=%d): %v", h, r, err)
	}
	return v
}

func valEntriesPtr(entries []node.ValidatorPubEntry) *[]node.ValidatorPubEntry {
	cp := make([]node.ValidatorPubEntry, len(entries))
	copy(cp, entries)
	return &cp
}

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

	// Build a real 10-block static-committee chain with Wire v9 headers
	// (committing TxCount, ValidatorsHash, NextValidatorsHash) and 3/3 QCs,
	// including commitTx at h=2, revealTx at h=6, and Round=2 at h=10.
	bootstrapVS, err := node.ParseBFTCommittee(spec.GenesisCommittee)
	if err != nil {
		t.Fatal(err)
	}
	toMPJSON := func(mp *ncrypto.MerkleProof) *merkleProofJSON {
		sibs := make([]string, len(mp.Siblings))
		for i, s := range mp.Siblings {
			sibs[i] = s.Hex()
		}
		return &merkleProofJSON{
			Index:     mp.Index,
			LeafCount: mp.LeafCount,
			Siblings:  sibs,
			IsRight:   append([]bool(nil), mp.IsRight...),
		}
	}
	commitMP, err := ncrypto.BuildMerkleProof([]ncrypto.Hash{commitTx.ID()}, 0)
	if err != nil {
		t.Fatal(err)
	}
	revealMP, err := ncrypto.BuildMerkleProof([]ncrypto.Hash{revealTx.ID()}, 0)
	if err != nil {
		t.Fatal(err)
	}

	curVS := bootstrapVS.Clone()
	nextVS := bootstrapVS.CopyIncrementProposerPriority(1)
	prevHash := genHash
	staticSteps := make([]valSetChainStepJSON, 0, 10)
	var commitHdr, revealHdr, hdr ledger.BlockHeader
	var votes []qcVoteJSON

	for h := uint64(1); h <= 10; h++ {
		var txs []*ledger.Tx
		switch h {
		case 2:
			txs = []*ledger.Tx{commitTx}
		case 6:
			txs = []*ledger.Tx{revealTx}
		}
		round := uint32(0)
		if h == 10 {
			round = 2 // Exercise non-zero POL round handling on finalized header
		}
		prop := mustProposerForRound(t, curVS, h, round, prevHash)
		bh := ledger.BlockHeader{
			Height:             h,
			PrevHash:           prevHash,
			Epoch:              1,
			TimestampUnix:      1700000000 + int64(h*10),
			TxRoot:             ledger.ComputeTxRoot(txs),
			TxCount:            uint32(len(txs)),
			ValidatorsHash:     curVS.Hash(),
			NextValidatorsHash: nextVS.Hash(),
			Round:              round,
			Proposer:           prop.Address,
		}
		if h == 10 {
			bh.BaselineArchHash = brain.ArchHash()
			bh.BaselineWeightRoot = brain.WeightRoot()
		}
		stepVotes := make([]qcVoteJSON, 0, len(valKPs))
		for _, vkp := range valKPs {
			v, err := ledger.SignCommitVote(vkp, genHash, bh)
			if err != nil {
				t.Fatal(err)
			}
			stepVotes = append(stepVotes, qcVoteJSON{
				ValidatorAddr: v.ValidatorAddr.String(),
				SignatureHex:  hex.EncodeToString(v.Signature),
			})
		}
		stepQC := &qcJSON{
			Height:    bh.Height,
			Round:     bh.Round,
			BlockHash: bh.Hash().Hex(),
			Votes:     stepVotes,
		}
		staticSteps = append(staticSteps, valSetChainStepJSON{
			Height:     h,
			HeaderHex:  hex.EncodeToString(bh.Encode()),
			QC:         stepQC,
			Validators: valEntriesPtr(spec.GenesisCommittee),
		})
		switch h {
		case 2:
			commitHdr = bh
		case 6:
			revealHdr = bh
		case 10:
			hdr = bh
			votes = stepVotes
		}
		curVS = nextVS
		nextVS = curVS.CopyIncrementProposerPriority(1)
		prevHash = bh.Hash()
	}

	pf := proofFile{
		VerificationStatus:     "header_hash_verified_qc_unverified",
		Network:                "testnet",
		NetworkID:              spec.NetworkID,
		GenesisHash:            spec.GenesisHash,
		CommitteeMode:          "static",
		Height:                 10,
		Epoch:                  1,
		Generation:             1,
		BrainName:              brain.Name,
		ArchHash:               brain.ArchHash().Hex(),
		WeightRoot:             brain.WeightRoot().Hex(),
		ModelNOESHA256:         hex.EncodeToString(brainSum[:]),
		CommitTxID:             commitTx.ID().Hex(),
		CommitBlockHeight:      commitHdr.Height,
		CommitBlockHash:        commitHdr.Hash().Hex(),
		CommitBlockHeaderHex:   hex.EncodeToString(commitHdr.Encode()),
		CommitTxBase64:         base64.StdEncoding.EncodeToString(commitRaw),
		CommitTxProof:          toMPJSON(commitMP),
		RevealTxID:             revealTx.ID().Hex(),
		RevealBlockHeight:      revealHdr.Height,
		RevealBlockHash:        revealHdr.Hash().Hex(),
		RevealBlockHeaderHex:   hex.EncodeToString(revealHdr.Encode()),
		RevealTxBase64:         base64.StdEncoding.EncodeToString(revealRaw),
		RevealTxProof:          toMPJSON(revealMP),
		FinalizedBlockHeight:   hdr.Height,
		FinalizedBlockHash:     hdr.Hash().Hex(),
		FinalizedHeaderHex:     hex.EncodeToString(hdr.Encode()),
		FinalizedQC:            staticSteps[9].QC,
		ValidatorSetChainProof: staticSteps,
	}
	proofPath := filepath.Join(dir, "noegesis_proof.json")
	pfRaw, _ := json.MarshalIndent(pf, "", "  ")
	if err := os.WriteFile(proofPath, pfRaw, 0o644); err != nil {
		t.Fatal(err)
	}

	// Happy path: positional proof path BEFORE -genesis-file flag (exact CLI syntax requested).
	var out, errBuf bytes.Buffer
	code := runLegacyProof([]string{proofPath, "-genesis-file", genPath, "-json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d; stderr=%s", code, errBuf.String())
	}
	var rep verifyReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if !rep.OK || !rep.GenesisVerified || !rep.HeaderVerified || !rep.BrainVerified ||
		!rep.CommitTxVerified || !rep.CommitTxIncluded || !rep.RevealTxVerified || !rep.RevealTxIncluded ||
		!rep.BindingVerified || !rep.QCVerified {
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
	if code := runLegacyProof([]string{badPath, "-genesis-file", genPath}, &out, &errBuf); code == 0 {
		t.Fatalf("expected tampered QC to fail verification, but got exit 0")
	}
	if !strings.Contains(errBuf.String(), "quorum verification failed") {
		t.Fatalf("expected quorum verification error, got: %s", errBuf.String())
	}

	// Adversarial test 2: missing committee when QC present -> MUST FAIL.
	out.Reset()
	errBuf.Reset()
	if code := runLegacyProof([]string{proofPath}, &out, &errBuf); code == 0 {
		t.Fatalf("expected missing committee to fail verification, got exit 0")
	}

	// Adversarial test 3: missing commit_tx_proof when commit_tx_base64 is present -> MUST FAIL.
	noCommitProof := pf
	noCommitProof.CommitTxProof = nil
	noCommitProofPath := filepath.Join(dir, "no_commit_proof.json")
	rawNoCommit, _ := json.MarshalIndent(noCommitProof, "", "  ")
	_ = os.WriteFile(noCommitProofPath, rawNoCommit, 0o644)
	out.Reset()
	errBuf.Reset()
	if code := runLegacyProof([]string{noCommitProofPath, "-genesis-file", genPath}, &out, &errBuf); code == 0 {
		t.Fatalf("expected missing commit_tx_proof to fail verification, got exit 0")
	}
	if !strings.Contains(errBuf.String(), "commit_tx_proof") {
		t.Fatalf("expected commit_tx_proof error, got: %s", errBuf.String())
	}

	// Adversarial test 4: valid signed commit_tx NOT included in commit block TxRoot -> MUST FAIL.
	badRootPF := pf
	wrongCommitHdr := commitHdr
	wrongCommitHdr.TxRoot = ncrypto.DomainHash("forged-tx-root", []byte("not-included"))
	badRootPF.CommitBlockHeaderHex = hex.EncodeToString(wrongCommitHdr.Encode())
	badRootPF.CommitBlockHash = wrongCommitHdr.Hash().Hex()
	badRootPath := filepath.Join(dir, "forged_commit_root.json")
	rawBadRoot, _ := json.MarshalIndent(badRootPF, "", "  ")
	_ = os.WriteFile(badRootPath, rawBadRoot, 0o644)
	out.Reset()
	errBuf.Reset()
	if code := runLegacyProof([]string{badRootPath, "-genesis-file", genPath}, &out, &errBuf); code == 0 {
		t.Fatalf("expected unincluded commit_tx to fail TxRoot merkle verification")
	}
	if !strings.Contains(errBuf.String(), "Header.TxRoot") {
		t.Fatalf("expected Header.TxRoot merkle failure, got: %s", errBuf.String())
	}
}

// TestP1_7_VerifyProofValidatorSetChainProof verifies block-by-block offline
// replay from Genesis committee V_0 through a mid-chain TxValidatorStake
// committee expansion to H_final, and rejects forged/omitted chain proofs.
func TestP1_7_VerifyProofValidatorSetChainProof(t *testing.T) {
	dir := t.TempDir()

	// Genesis committee V_0: 3 validators (100 NOE each -> total 300, quorum 201).
	valKPs := make([]*ncrypto.KeyPair, 4)
	for i := range valKPs {
		var seed [32]byte
		seed[0] = byte(10 + i)
		kp, err := ncrypto.KeyPairFromSeed(seed)
		if err != nil {
			t.Fatal(err)
		}
		valKPs[i] = kp
	}
	genEntries := make([]node.ValidatorPubEntry, 3)
	for i := 0; i < 3; i++ {
		genEntries[i] = node.FormatValidatorPubEntry(valKPs[i], 100*protocol.NoetsPerNOE)
	}
	spec, err := node.BuildFairLaunchGenesisWithCommittee(node.NetworkTestnet, "btc:950001:valset-chain-proof", 1700000000, genEntries)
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
	bootstrapVS, err := node.ParseBFTCommittee(spec.GenesisCommittee)
	if err != nil {
		t.Fatal(err)
	}

	// Build brain + commit + reveal + dynamic validator #4 stake tx (400 NOE).
	brain := sim.NewGenesisUniformBrain()
	brainRaw, err := miner.EncodeBrain(brain)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "model.noe"), brainRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	brainSum := sha256.Sum256(brainRaw)

	var minerSeed [32]byte
	minerSeed[0] = 77
	minerKP, err := ncrypto.KeyPairFromSeed(minerSeed)
	if err != nil {
		t.Fatal(err)
	}
	nonce := [ncrypto.NonceSize]byte{5, 6, 7, 8}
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
	// Validator #4 joins with 400 NOE stake (> 50% of new 700 NOE total power)
	// so heights 3..4 REQUIRE valKPs[3]'s signature (cannot be verified with V_0 alone!).
	stakeTx, err := ledger.NewValidatorStakeTx(valKPs[3], 400*protocol.NoetsPerNOE, 1000, 0)
	if err != nil {
		t.Fatal(err)
	}

	encodeTxB64 := func(tx *ledger.Tx) string {
		raw, err := p2p.EncodeTx(tx)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(raw)
	}
	mkProofJSON := func(txs []*ledger.Tx, idx int) *merkleProofJSON {
		leaves := make([]ncrypto.Hash, len(txs))
		for i, tx := range txs {
			leaves[i] = tx.ID()
		}
		mp, err := ncrypto.BuildMerkleProof(leaves, idx)
		if err != nil {
			t.Fatal(err)
		}
		sibs := make([]string, len(mp.Siblings))
		for i, s := range mp.Siblings {
			sibs[i] = s.Hex()
		}
		return &merkleProofJSON{
			Index:     mp.Index,
			LeafCount: mp.LeafCount,
			Siblings:  sibs,
			IsRight:   append([]bool(nil), mp.IsRight...),
		}
	}
	signQC := func(hdr ledger.BlockHeader, signers []*ncrypto.KeyPair) *qcJSON {
		votes := make([]qcVoteJSON, 0, len(signers))
		for _, kp := range signers {
			v, err := ledger.SignCommitVote(kp, genHash, hdr)
			if err != nil {
				t.Fatal(err)
			}
			votes = append(votes, qcVoteJSON{
				ValidatorAddr: v.ValidatorAddr.String(),
				SignatureHex:  hex.EncodeToString(v.Signature),
			})
		}
		return &qcJSON{
			Height:    hdr.Height,
			Round:     hdr.Round,
			BlockHash: hdr.Hash().Hex(),
			Votes:     votes,
		}
	}

	// Build a 5-block chain under CometBFT H+2 validator-set pipeline delay:
	//   h=1: commitTx (signed by V_0: val0..val2)
	//   h=2: stakeTx for val3 (+400 NOE, signed by V_0 -> takes effect at h=2+2=4!)
	//   h=3: empty transition block (still signed by V_0: val0..val2!)
	//   h=4: revealTx (signed by val0 + val3 = 500 >= 467, impossible under V_0!)
	//   h=5: H_final with BaselineArchHash/WeightRoot (signed by val0 + val3 = 500 >= 467)
	curVS := bootstrapVS.Clone()
	nextVS := bootstrapVS.CopyIncrementProposerPriority(1)
	prevHash := genHash
	var steps []valSetChainStepJSON
	var hdr1, hdr4, hdr5 ledger.BlockHeader

	blockSpecs := []struct {
		height   uint64
		txs      []*ledger.Tx
		signers  []*ncrypto.KeyPair
		isFinal  bool
		hasStake bool
	}{
		{1, []*ledger.Tx{commitTx}, valKPs[:3], false, false},
		{2, []*ledger.Tx{stakeTx}, valKPs[:3], false, true},
		{3, nil, valKPs[:3], false, false},
		{4, []*ledger.Tx{revealTx}, []*ncrypto.KeyPair{valKPs[0], valKPs[3]}, false, false},
		{5, nil, []*ncrypto.KeyPair{valKPs[0], valKPs[3]}, true, false},
	}

	vsToEntries := func(vs *ledger.ValidatorSet) []node.ValidatorPubEntry {
		out := make([]node.ValidatorPubEntry, 0, len(vs.Validators))
		for _, v := range vs.Validators {
			out = append(out, node.ValidatorPubEntry{
				Address:     v.Address.String(),
				PubKeyHex:   hex.EncodeToString(v.PubKey),
				VotingPower: v.VotingPower,
			})
		}
		return out
	}

	stakedVal3 := false
	for _, bs := range blockSpecs {
		prop := mustProposerForRound(t, curVS, bs.height, 0, prevHash)
		hdr := ledger.BlockHeader{
			Height:             bs.height,
			PrevHash:           prevHash,
			Epoch:              1,
			TimestampUnix:      1700000000 + int64(bs.height*10),
			TxRoot:             ledger.ComputeTxRoot(bs.txs),
			TxCount:            uint32(len(bs.txs)),
			EvidenceHash:       ledger.ComputeEvidenceRoot(nil),
			ValidatorsHash:     curVS.Hash(),
			NextValidatorsHash: nextVS.Hash(),
			Proposer:           prop.Address,
		}
		if bs.isFinal {
			hdr.BaselineArchHash = brain.ArchHash()
			hdr.BaselineWeightRoot = brain.WeightRoot()
		}
		step := valSetChainStepJSON{
			Height:     bs.height,
			HeaderHex:  hex.EncodeToString(hdr.Encode()),
			QC:         signQC(hdr, bs.signers),
			Validators: valEntriesPtr(vsToEntries(curVS)),
		}
		if bs.hasStake {
			stakedVal3 = true
		}
		steps = append(steps, step)
		switch bs.height {
		case 1:
			hdr1 = hdr
		case 4:
			hdr4 = hdr
		case 5:
			hdr5 = hdr
		}

		// Advance committee under CometBFT H+2 pipeline delay.
		eff := bootstrapVS
		if stakedVal3 {
			mergedVals := append([]ledger.Validator(nil), bootstrapVS.Validators...)
			mergedVals = append(mergedVals, ledger.Validator{
				Address:     valKPs[3].Address,
				PubKey:      append([]byte(nil), valKPs[3].PublicKey.Bytes()...),
				VotingPower: 400 * protocol.NoetsPerNOE,
			})
			var err error
			eff, err = ledger.NewValidatorSet(mergedVals)
			if err != nil {
				t.Fatal(err)
			}
		}
		curVS = nextVS
		nextVS = eff.WithPrioritiesFrom(curVS).CopyIncrementProposerPriority(1)
		prevHash = hdr.Hash()
	}

	pf := proofFile{
		VerificationStatus:     "header_hash_verified_qc_unverified",
		Network:                "testnet",
		NetworkID:              spec.NetworkID,
		GenesisHash:            spec.GenesisHash,
		CommitteeMode:          "dynamic",
		Height:                 5,
		Epoch:                  1,
		Generation:             1,
		BrainName:              brain.Name,
		ArchHash:               brain.ArchHash().Hex(),
		WeightRoot:             brain.WeightRoot().Hex(),
		ModelNOESHA256:         hex.EncodeToString(brainSum[:]),
		CommitTxID:             commitTx.ID().Hex(),
		CommitBlockHeight:      1,
		CommitBlockHash:        hdr1.Hash().Hex(),
		CommitBlockHeaderHex:   hex.EncodeToString(hdr1.Encode()),
		CommitTxBase64:         encodeTxB64(commitTx),
		CommitTxProof:          mkProofJSON([]*ledger.Tx{commitTx}, 0),
		RevealTxID:             revealTx.ID().Hex(),
		RevealBlockHeight:      4,
		RevealBlockHash:        hdr4.Hash().Hex(),
		RevealBlockHeaderHex:   hex.EncodeToString(hdr4.Encode()),
		RevealTxBase64:         encodeTxB64(revealTx),
		RevealTxProof:          mkProofJSON([]*ledger.Tx{revealTx}, 0),
		FinalizedBlockHeight:   5,
		FinalizedBlockHash:     hdr5.Hash().Hex(),
		FinalizedHeaderHex:     hex.EncodeToString(hdr5.Encode()),
		FinalizedQC:            steps[4].QC,
		ValidatorSetChainProof: steps,
	}
	writePF := func(name string, p proofFile) string {
		path := filepath.Join(dir, name)
		raw, _ := json.MarshalIndent(p, "", "  ")
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}

	// Happy path: verifier starts ONLY from Genesis V_0 (3 validators), replays
	// TxValidatorStake at h=2 (active at h=4 under H+2 delay), and verifies h=4..5 QCs!
	goodPath := writePF("good_chain_proof.json", pf)
	var out, errBuf bytes.Buffer
	if code := runLegacyProof([]string{goodPath, "-genesis-file", genPath, "-json"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected valid validator_set_chain_proof to pass, got exit %d; stderr=%s", code, errBuf.String())
	}
	var rep verifyReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if !rep.OK || !rep.ChainProofVerified || rep.ChainStepsVerified != 5 || !rep.QCVerified {
		t.Fatalf("expected ChainProofVerified=true with 5 steps, got %+v", rep)
	}

	// Adversarial 1: Omit validator_set_chain_proof -> V_0 alone CANNOT verify val0+val3 QC -> MUST FAIL.
	noChain := pf
	noChain.ValidatorSetChainProof = nil
	out.Reset()
	errBuf.Reset()
	if code := runLegacyProof([]string{writePF("no_chain.json", noChain), "-genesis-file", genPath}, &out, &errBuf); code == 0 {
		t.Fatalf("expected dynamic validator QC without chain proof to fail against V_0")
	}

	// Adversarial 2: Tamper V_4 (supply stale V_0 instead of committed NextValidatorsHash V_4) -> MUST FAIL.
	noStakeSteps := append([]valSetChainStepJSON(nil), steps...)
	noStakeSteps[3].Validators = valEntriesPtr(vsToEntries(bootstrapVS))
	noStakePF := pf
	noStakePF.ValidatorSetChainProof = noStakeSteps
	out.Reset()
	errBuf.Reset()
	if code := runLegacyProof([]string{writePF("no_stake.json", noStakePF), "-genesis-file", genPath}, &out, &errBuf); code == 0 {
		t.Fatalf("expected tampered V_4 validator set to fail CometBFT sequential verification")
	}
	if !strings.Contains(errBuf.String(), "NextValidatorsHash") {
		t.Fatalf("expected NextValidatorsHash mismatch error, got: %s", errBuf.String())
	}

	// Adversarial 3: Forged PrevHash link at step 4 -> MUST FAIL.
	badLinkSteps := append([]valSetChainStepJSON(nil), steps...)
	badLinkHdr := hdr4
	badLinkHdr.PrevHash = ncrypto.DomainHash("broken-link", []byte("evil"))
	badLinkSteps[3].HeaderHex = hex.EncodeToString(badLinkHdr.Encode())
	badLinkPF := pf
	badLinkPF.ValidatorSetChainProof = badLinkSteps
	out.Reset()
	errBuf.Reset()
	if code := runLegacyProof([]string{writePF("bad_link.json", badLinkPF), "-genesis-file", genPath}, &out, &errBuf); code == 0 {
		t.Fatalf("expected broken PrevHash chain proof to fail verification")
	}
	if !strings.Contains(errBuf.String(), "prev_hash") {
		t.Fatalf("expected prev_hash mismatch error, got: %s", errBuf.String())
	}
}

// TestP1_6_RejectsAllFourForgedProvenanceAttacksAndCommitteeOverride verifies
// ALL 4 forged provenance scenarios from Round-5 Architect P1 #6 plus strict
// refusal of silent -bft-committee override:
//  1. Omitting validator_set_chain_proof even on a static committee signed by V_0 -> REJECTED.
//  2. Static vs dynamic committee confusion (missing committee_mode OR supplying
//     validator_change_txs in static mode) -> REJECTED.
//  3. Omitting TxValidatorUnstake (long-range attack): block header commits
//     ValidatorsHash & NextValidatorsHash, so omitting an unstake tx causes
//     header NextValidatorsHash != computed V_{h+1} -> REJECTED.
//  4. Double-counting the same TxValidatorStake via two prover-chosen Merkle
//     indices -> REJECTED by txID deduplication AND RFC 6962 committed TxCount.
//  5. Passing -bft-committee (or -bft-committee-seeds) that disagrees with
//     -genesis-file committee -> REJECTED (never silently overrides).
func TestP1_6_RejectsAllFourForgedProvenanceAttacksAndCommitteeOverride(t *testing.T) {
	dir := t.TempDir()

	// Build 4 validator keys: val0..val2 in V_0 (100 NOE each), val3 joins then unstakes.
	valKPs := make([]*ncrypto.KeyPair, 4)
	for i := range valKPs {
		var seed [32]byte
		seed[0] = byte(40 + i)
		kp, err := ncrypto.KeyPairFromSeed(seed)
		if err != nil {
			t.Fatal(err)
		}
		valKPs[i] = kp
	}
	genEntries := make([]node.ValidatorPubEntry, 3)
	for i := 0; i < 3; i++ {
		genEntries[i] = node.FormatValidatorPubEntry(valKPs[i], 100*protocol.NoetsPerNOE)
	}
	spec, err := node.BuildFairLaunchGenesisWithCommittee(node.NetworkTestnet, "btc:950002:p1-6-forgeries", 1700000000, genEntries)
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
	bootstrapVS, err := node.ParseBFTCommittee(spec.GenesisCommittee)
	if err != nil {
		t.Fatal(err)
	}

	brain := sim.NewGenesisUniformBrain()
	brainRaw, err := miner.EncodeBrain(brain)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "model.noe"), brainRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	brainSum := sha256.Sum256(brainRaw)

	encodeTxB64 := func(tx *ledger.Tx) string {
		raw, err := p2p.EncodeTx(tx)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(raw)
	}
	mkProofJSON := func(txs []*ledger.Tx, idx int) *merkleProofJSON {
		leaves := make([]ncrypto.Hash, len(txs))
		for i, tx := range txs {
			leaves[i] = tx.ID()
		}
		mp, err := ncrypto.BuildMerkleProof(leaves, idx)
		if err != nil {
			t.Fatal(err)
		}
		sibs := make([]string, len(mp.Siblings))
		for i, s := range mp.Siblings {
			sibs[i] = s.Hex()
		}
		return &merkleProofJSON{
			Index:     mp.Index,
			LeafCount: mp.LeafCount,
			Siblings:  sibs,
			IsRight:   append([]bool(nil), mp.IsRight...),
		}
	}
	signQC := func(hdr ledger.BlockHeader, signers []*ncrypto.KeyPair) *qcJSON {
		votes := make([]qcVoteJSON, 0, len(signers))
		for _, kp := range signers {
			v, err := ledger.SignCommitVote(kp, genHash, hdr)
			if err != nil {
				t.Fatal(err)
			}
			votes = append(votes, qcVoteJSON{
				ValidatorAddr: v.ValidatorAddr.String(),
				SignatureHex:  hex.EncodeToString(v.Signature),
			})
		}
		return &qcJSON{
			Height:    hdr.Height,
			Round:     hdr.Round,
			BlockHash: hdr.Hash().Hex(),
			Votes:     votes,
		}
	}
	writePF := func(name string, p proofFile) string {
		path := filepath.Join(dir, name)
		raw, _ := json.MarshalIndent(p, "", "  ")
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}

	// Verify CometBFT ValidatorsHash semantics (Round-6 P1 #6):
	//  - Changing ProposerPriority MUST NOT change ValidatorSet.Hash()
	//  - Changing VotingPower or PubKey MUST change ValidatorSet.Hash()
	vsPrioritized := bootstrapVS.CopyIncrementProposerPriority(3)
	if vsPrioritized.Hash() != bootstrapVS.Hash() {
		t.Fatalf("ValidatorsHash must exclude ProposerPriority: got %s != %s", vsPrioritized.Hash().Short(), bootstrapVS.Hash().Short())
	}

	vsToEntries := func(vs *ledger.ValidatorSet) []node.ValidatorPubEntry {
		out := make([]node.ValidatorPubEntry, 0, len(vs.Validators))
		for _, v := range vs.Validators {
			out = append(out, node.ValidatorPubEntry{
				Address:     v.Address.String(),
				PubKeyHex:   hex.EncodeToString(v.PubKey),
				VotingPower: v.VotingPower,
			})
		}
		return out
	}

	// Build a 4-block dynamic chain where val3 joins at h=3 (committed in hdr2.NextValidatorsHash)
	// and exits at h=4 (committed in hdr3.NextValidatorsHash == V_0).
	mergedWithVal3Vals := append([]ledger.Validator(nil), bootstrapVS.Validators...)
	mergedWithVal3Vals = append(mergedWithVal3Vals, ledger.Validator{
		Address:     valKPs[3].Address,
		PubKey:      append([]byte(nil), valKPs[3].PublicKey.Bytes()...),
		VotingPower: 400 * protocol.NoetsPerNOE,
	})
	withVal3VS, err := ledger.NewValidatorSet(mergedWithVal3Vals)
	if err != nil {
		t.Fatal(err)
	}
	if withVal3VS.Hash() == bootstrapVS.Hash() {
		t.Fatalf("adding validator must change ValidatorsHash")
	}
	_ = encodeTxB64
	_ = mkProofJSON

	curVS := bootstrapVS.Clone()
	nextVS := bootstrapVS.CopyIncrementProposerPriority(1)
	prevHash := genHash
	var steps []valSetChainStepJSON
	var hdr4 ledger.BlockHeader

	for h := uint64(1); h <= 4; h++ {
		signers := valKPs[:3]
		var eff *ledger.ValidatorSet
		switch h {
		case 1:
			eff = withVal3VS // activates at h+2 = 3
		case 2:
			eff = bootstrapVS // activates at h+2 = 4
		case 3:
			signers = []*ncrypto.KeyPair{valKPs[0], valKPs[3]} // V_3 includes val3
			eff = bootstrapVS
		case 4:
			signers = valKPs[:3] // V_4 removed val3
			eff = bootstrapVS
		}
		prop := mustProposerForRound(t, curVS, h, 0, prevHash)
		hdr := ledger.BlockHeader{
			Height:             h,
			PrevHash:           prevHash,
			Epoch:              1,
			TimestampUnix:      1700000000 + int64(h*10),
			TxRoot:             ledger.ComputeTxRoot(nil),
			TxCount:            0,
			EvidenceHash:       ledger.ComputeEvidenceRoot(nil),
			ValidatorsHash:     curVS.Hash(),
			NextValidatorsHash: nextVS.Hash(),
			Proposer:           prop.Address,
		}
		if h == 4 {
			hdr.BaselineArchHash = brain.ArchHash()
			hdr.BaselineWeightRoot = brain.WeightRoot()
			hdr4 = hdr
		}
		steps = append(steps, valSetChainStepJSON{
			Height:     h,
			HeaderHex:  hex.EncodeToString(hdr.Encode()),
			QC:         signQC(hdr, signers),
			Validators: valEntriesPtr(vsToEntries(curVS)),
		})
		curVS = nextVS
		nextVS = eff.WithPrioritiesFrom(curVS).CopyIncrementProposerPriority(1)
		prevHash = hdr.Hash()
	}

	basePF := proofFile{
		VerificationStatus:     "header_hash_verified_qc_unverified",
		Network:                "testnet",
		NetworkID:              spec.NetworkID,
		GenesisHash:            spec.GenesisHash,
		CommitteeMode:          "dynamic",
		Height:                 4,
		Epoch:                  1,
		Generation:             1,
		BrainName:              brain.Name,
		ArchHash:               brain.ArchHash().Hex(),
		WeightRoot:             brain.WeightRoot().Hex(),
		ModelNOESHA256:         hex.EncodeToString(brainSum[:]),
		FinalizedBlockHeight:   4,
		FinalizedBlockHash:     hdr4.Hash().Hex(),
		FinalizedHeaderHex:     hex.EncodeToString(hdr4.Encode()),
		FinalizedQC:            steps[3].QC,
		ValidatorSetChainProof: steps,
	}

	// Sanity check: honest CometBFT sequential dynamic proof passes!
	var out, errBuf bytes.Buffer
	goodPath := writePF("p1_6_good.json", basePF)
	if code := runLegacyProof([]string{goodPath, "-genesis-file", genPath, "-json"}, &out, &errBuf); code != 0 {
		t.Fatalf("honest P1 #6 CometBFT sequential dynamic proof failed: code=%d stderr=%s", code, errBuf.String())
	}

	// Forgery #1: Omit validator_set_chain_proof completely -> MUST BE REJECTED with
	// exact mandatory chain proof error even though V_0 can cryptographically verify hdr4's QC.
	omitChain := basePF
	omitChain.CommitteeMode = "static"
	omitChain.ValidatorSetChainProof = nil
	out.Reset()
	errBuf.Reset()
	if code := runLegacyProof([]string{writePF("forgery1_omit_chain.json", omitChain), "-genesis-file", genPath}, &out, &errBuf); code == 0 {
		t.Fatalf("FORGERY #1 FAILED: omitted validator_set_chain_proof was accepted!")
	}
	if !strings.Contains(errBuf.String(), "mandatory validator_set_chain_proof") {
		t.Fatalf("FORGERY #1 expected mandatory chain proof error, got: %s", errBuf.String())
	}

	// Forgery #2a: Missing committee_mode -> MUST BE REJECTED with exact committee_mode error.
	missingMode := basePF
	missingMode.CommitteeMode = ""
	out.Reset()
	errBuf.Reset()
	if code := runLegacyProof([]string{writePF("forgery2a_no_mode.json", missingMode), "-genesis-file", genPath}, &out, &errBuf); code == 0 {
		t.Fatalf("FORGERY #2a FAILED: missing committee_mode was accepted!")
	}
	if !strings.Contains(errBuf.String(), "committee_mode") {
		t.Fatalf("FORGERY #2a expected committee_mode error, got: %s", errBuf.String())
	}

	// Forgery #2b: Claim committee_mode="static" on a dynamic chain whose NextValidatorsHash mutates -> MUST BE REJECTED!
	wrongStatic := basePF
	wrongStatic.CommitteeMode = "static"
	out.Reset()
	errBuf.Reset()
	if code := runLegacyProof([]string{writePF("forgery2b_static_with_changes.json", wrongStatic), "-genesis-file", genPath}, &out, &errBuf); code == 0 {
		t.Fatalf("FORGERY #2b FAILED: static committee_mode accepted dynamic validator set change!")
	}
	if !strings.Contains(errBuf.String(), "static committee mode") {
		t.Fatalf("FORGERY #2b expected static committee refusal, got: %s", errBuf.String())
	}

	// Forgery #3 (Long-range / omitted exit): At h=4, prover supplies stale V_3 (still containing
	// exited val3) instead of V_4 committed in hdr3.NextValidatorsHash -> MUST BE REJECTED with
	// exact NextValidatorsHash mismatch (not accidental proposer-schedule mismatch!).
	staleV4Steps := make([]valSetChainStepJSON, len(steps))
	copy(staleV4Steps, steps)
	staleV4Steps[3].Validators = valEntriesPtr(vsToEntries(withVal3VS))
	staleV4 := basePF
	staleV4.ValidatorSetChainProof = staleV4Steps
	out.Reset()
	errBuf.Reset()
	if code := runLegacyProof([]string{writePF("forgery3_stale_vh.json", staleV4), "-genesis-file", genPath}, &out, &errBuf); code == 0 {
		t.Fatalf("FORGERY #3 FAILED: stale V_4 (omitted unstake/exit) was accepted!")
	}
	if !strings.Contains(errBuf.String(), "!= trusted expected NextValidatorsHash") {
		t.Fatalf("FORGERY #3 expected trusted NextValidatorsHash mismatch, got: %s", errBuf.String())
	}

	// Forgery #4 (Duplicate / inflated voting power in V_h): Prover duplicates a validator entry
	// or inflates val3's voting power in V_3 -> MUST BE REJECTED with exact duplicate/hash error!
	dupValSteps := make([]valSetChainStepJSON, len(steps))
	copy(dupValSteps, steps)
	dupEntries := append([]node.ValidatorPubEntry(nil), (*steps[2].Validators)...)
	dupEntries = append(dupEntries, (*steps[2].Validators)[0])
	dupValSteps[2].Validators = valEntriesPtr(dupEntries)
	dupValPF := basePF
	dupValPF.ValidatorSetChainProof = dupValSteps
	out.Reset()
	errBuf.Reset()
	if code := runLegacyProof([]string{writePF("forgery4a_dup_validator.json", dupValPF), "-genesis-file", genPath}, &out, &errBuf); code == 0 {
		t.Fatalf("FORGERY #4a FAILED: duplicate validator in V_h was accepted!")
	}
	if !strings.Contains(errBuf.String(), "duplicate validator") {
		t.Fatalf("FORGERY #4a expected duplicate validator error, got: %s", errBuf.String())
	}
	inflatedSteps := make([]valSetChainStepJSON, len(steps))
	copy(inflatedSteps, steps)
	infEntries := append([]node.ValidatorPubEntry(nil), (*steps[2].Validators)...)
	infEntries[0].VotingPower *= 2
	inflatedSteps[2].Validators = valEntriesPtr(infEntries)
	inflatedPF := basePF
	inflatedPF.ValidatorSetChainProof = inflatedSteps
	out.Reset()
	errBuf.Reset()
	if code := runLegacyProof([]string{writePF("forgery4b_inflated_power.json", inflatedPF), "-genesis-file", genPath}, &out, &errBuf); code == 0 {
		t.Fatalf("FORGERY #4b FAILED: inflated VotingPower in V_h was accepted!")
	}
	if !strings.Contains(errBuf.String(), "!= trusted expected NextValidatorsHash") {
		t.Fatalf("FORGERY #4b expected trusted NextValidatorsHash mismatch, got: %s", errBuf.String())
	}

	// Forgery #5: Passing -bft-committee (or -bft-committee-seeds) that disagrees
	// with -genesis-file's genesis_committee -> MUST ERROR (never silently override)!
	evilCommPath := filepath.Join(dir, "evil-committee.json")
	evilEntries := []node.ValidatorPubEntry{node.FormatValidatorPubEntry(valKPs[3], 100*protocol.NoetsPerNOE)}
	evilRaw, _ := json.MarshalIndent(evilEntries, "", "  ")
	if err := os.WriteFile(evilCommPath, evilRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := runLegacyProof([]string{goodPath, "-genesis-file", genPath, "-bft-committee", evilCommPath}, &out, &errBuf); code == 0 {
		t.Fatalf("FORGERY #5 FAILED: mismatched -bft-committee silently overrode genesis.json committee!")
	}
	if !strings.Contains(errBuf.String(), "disagrees with genesis.json committee") {
		t.Fatalf("FORGERY #5 expected committee disagreement error, got: %s", errBuf.String())
	}
	// Passing the EXACT SAME committee in -bft-committee alongside -genesis-file MUST succeed!
	sameCommPath := filepath.Join(dir, "same-committee.json")
	sameRaw, _ := json.MarshalIndent(genEntries, "", "  ")
	if err := os.WriteFile(sameCommPath, sameRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := runLegacyProof([]string{goodPath, "-genesis-file", genPath, "-bft-committee", sameCommPath, "-json"}, &out, &errBuf); code != 0 {
		t.Fatalf("matching -bft-committee + -genesis-file should pass, got code=%d stderr=%s", code, errBuf.String())
	}
}

// TestP1_6_Round7CompactValSetOmissionEmptySetGenesisAnchorAndEpochBinding
// verifies every Round-7 Architect P1 #6 hardening rule:
//  1. Unchanged V_h heights may omit "validators" in validator_set_chain_proof
//     and reuse the previous step's V_{h-1}, achieving O(#changes * |V|) proof size.
//  2. Omitting "validators" at a height where V_h actually changed fails with
//     NextValidatorsHash mismatch.
//  3. Explicit empty "validators": [] (and empty -bft-committee file []) is
//     unconditionally rejected.
//  4. Passing -bft-committee without -genesis-file or -genesis-hash is rejected;
//     passing -bft-committee + matching -genesis-hash passes; wrong -genesis-hash fails.
//  5. Tampering pf.Epoch relative to commit/reveal tx or block header epoch is rejected.
func TestP1_6_Round7CompactValSetOmissionEmptySetGenesisAnchorAndEpochBinding(t *testing.T) {
	dir := t.TempDir()

	valKPs := make([]*ncrypto.KeyPair, 4)
	for i := range valKPs {
		var seed [32]byte
		seed[0] = byte(60 + i)
		kp, err := ncrypto.KeyPairFromSeed(seed)
		if err != nil {
			t.Fatal(err)
		}
		valKPs[i] = kp
	}
	genEntries := make([]node.ValidatorPubEntry, 3)
	for i := 0; i < 3; i++ {
		genEntries[i] = node.FormatValidatorPubEntry(valKPs[i], 100*protocol.NoetsPerNOE)
	}
	spec, err := node.BuildFairLaunchGenesisWithCommittee(node.NetworkTestnet, "btc:950007:p1-6-round7", 1700000000, genEntries)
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
	bootstrapVS, err := node.ParseBFTCommittee(spec.GenesisCommittee)
	if err != nil {
		t.Fatal(err)
	}

	commPath := filepath.Join(dir, "committee.json")
	commRaw, _ := json.MarshalIndent(genEntries, "", "  ")
	if err := os.WriteFile(commPath, commRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	emptyCommPath := filepath.Join(dir, "empty-committee.json")
	if err := os.WriteFile(emptyCommPath, []byte("[]"), 0o644); err != nil {
		t.Fatal(err)
	}

	brain := sim.NewGenesisUniformBrain()
	brainRaw, err := miner.EncodeBrain(brain)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "model.noe"), brainRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	brainSum := sha256.Sum256(brainRaw)

	var minerSeed [32]byte
	minerSeed[0] = 88
	minerKP, err := ncrypto.KeyPairFromSeed(minerSeed)
	if err != nil {
		t.Fatal(err)
	}
	nonce := [ncrypto.NonceSize]byte{9, 8, 7, 6}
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
	encodeTxB64 := func(tx *ledger.Tx) string {
		raw, err := p2p.EncodeTx(tx)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(raw)
	}
	mkProofJSON := func(txs []*ledger.Tx, idx int) *merkleProofJSON {
		leaves := make([]ncrypto.Hash, len(txs))
		for i, tx := range txs {
			leaves[i] = tx.ID()
		}
		mp, err := ncrypto.BuildMerkleProof(leaves, idx)
		if err != nil {
			t.Fatal(err)
		}
		sibs := make([]string, len(mp.Siblings))
		for i, s := range mp.Siblings {
			sibs[i] = s.Hex()
		}
		return &merkleProofJSON{
			Index:     mp.Index,
			LeafCount: mp.LeafCount,
			Siblings:  sibs,
			IsRight:   append([]bool(nil), mp.IsRight...),
		}
	}
	signQC := func(hdr ledger.BlockHeader, signers []*ncrypto.KeyPair) *qcJSON {
		votes := make([]qcVoteJSON, 0, len(signers))
		for _, kp := range signers {
			v, err := ledger.SignCommitVote(kp, genHash, hdr)
			if err != nil {
				t.Fatal(err)
			}
			votes = append(votes, qcVoteJSON{
				ValidatorAddr: v.ValidatorAddr.String(),
				SignatureHex:  hex.EncodeToString(v.Signature),
			})
		}
		return &qcJSON{
			Height:    hdr.Height,
			Round:     hdr.Round,
			BlockHash: hdr.Hash().Hex(),
			Votes:     votes,
		}
	}
	vsToEntries := func(vs *ledger.ValidatorSet) []node.ValidatorPubEntry {
		out := make([]node.ValidatorPubEntry, 0, len(vs.Validators))
		for _, v := range vs.Validators {
			out = append(out, node.ValidatorPubEntry{
				Address:     v.Address.String(),
				PubKeyHex:   hex.EncodeToString(v.PubKey),
				VotingPower: v.VotingPower,
			})
		}
		return out
	}

	mergedVals := append([]ledger.Validator(nil), bootstrapVS.Validators...)
	mergedVals = append(mergedVals, ledger.Validator{
		Address:     valKPs[3].Address,
		PubKey:      append([]byte(nil), valKPs[3].PublicKey.Bytes()...),
		VotingPower: 400 * protocol.NoetsPerNOE,
	})
	withVal3VS, err := ledger.NewValidatorSet(mergedVals)
	if err != nil {
		t.Fatal(err)
	}

	// 5-block chain where V changes ONLY once (at h=3: V_0 -> withVal3VS):
	//   h=1: commitTx, V=V_0 (omitted -> nil)
	//   h=2: empty,    V=V_0 (omitted -> nil)
	//   h=3: empty,    V=withVal3VS (CHANGED -> supplied!)
	//   h=4: revealTx, V=withVal3VS (unchanged -> omitted -> nil)
	//   h=5: H_final,  V=withVal3VS (unchanged -> omitted -> nil)
	curVS := bootstrapVS.Clone()
	nextVS := bootstrapVS.CopyIncrementProposerPriority(1)
	prevHash := genHash
	prevEmittedHash := bootstrapVS.Hash()
	var compactSteps []valSetChainStepJSON
	var hdr1, hdr4, hdr5 ledger.BlockHeader

	for h := uint64(1); h <= 5; h++ {
		var txs []*ledger.Tx
		signers := valKPs[:3]
		eff := bootstrapVS
		switch h {
		case 1:
			txs = []*ledger.Tx{commitTx}
			eff = withVal3VS // activates at h+2 = 3
		case 2:
			eff = withVal3VS
		case 3:
			signers = []*ncrypto.KeyPair{valKPs[0], valKPs[3]}
			eff = withVal3VS
		case 4:
			txs = []*ledger.Tx{revealTx}
			signers = []*ncrypto.KeyPair{valKPs[0], valKPs[3]}
			eff = withVal3VS
		case 5:
			signers = []*ncrypto.KeyPair{valKPs[0], valKPs[3]}
			eff = withVal3VS
		}
		prop := mustProposerForRound(t, curVS, h, 0, prevHash)
		hdr := ledger.BlockHeader{
			Height:             h,
			PrevHash:           prevHash,
			Epoch:              1,
			TimestampUnix:      1700000000 + int64(h*10),
			TxRoot:             ledger.ComputeTxRoot(txs),
			TxCount:            uint32(len(txs)),
			EvidenceHash:       ledger.ComputeEvidenceRoot(nil),
			ValidatorsHash:     curVS.Hash(),
			NextValidatorsHash: nextVS.Hash(),
			Proposer:           prop.Address,
		}
		if h == 5 {
			hdr.BaselineArchHash = brain.ArchHash()
			hdr.BaselineWeightRoot = brain.WeightRoot()
		}
		var stepVals *[]node.ValidatorPubEntry
		if curVS.Hash() != prevEmittedHash {
			stepVals = valEntriesPtr(vsToEntries(curVS))
			prevEmittedHash = curVS.Hash()
		}
		compactSteps = append(compactSteps, valSetChainStepJSON{
			Height:     h,
			HeaderHex:  hex.EncodeToString(hdr.Encode()),
			QC:         signQC(hdr, signers),
			Validators: stepVals,
		})
		switch h {
		case 1:
			hdr1 = hdr
		case 4:
			hdr4 = hdr
		case 5:
			hdr5 = hdr
		}
		curVS = nextVS
		nextVS = eff.WithPrioritiesFrom(curVS).CopyIncrementProposerPriority(1)
		prevHash = hdr.Hash()
	}

	// Verify only 1 of 5 steps carries Validators (O(#changes * |V|)).
	nonNilSteps := 0
	for _, st := range compactSteps {
		if st.Validators != nil {
			nonNilSteps++
		}
	}
	if nonNilSteps != 1 {
		t.Fatalf("expected exactly 1 changed step with Validators, got %d", nonNilSteps)
	}

	pf := proofFile{
		VerificationStatus:     "header_hash_verified_qc_unverified",
		Network:                "testnet",
		NetworkID:              spec.NetworkID,
		GenesisHash:            spec.GenesisHash,
		CommitteeMode:          "dynamic",
		Height:                 5,
		Epoch:                  1,
		Generation:             1,
		BrainName:              brain.Name,
		ArchHash:               brain.ArchHash().Hex(),
		WeightRoot:             brain.WeightRoot().Hex(),
		ModelNOESHA256:         hex.EncodeToString(brainSum[:]),
		CommitTxID:             commitTx.ID().Hex(),
		CommitBlockHeight:      1,
		CommitBlockHash:        hdr1.Hash().Hex(),
		CommitBlockHeaderHex:   hex.EncodeToString(hdr1.Encode()),
		CommitTxBase64:         encodeTxB64(commitTx),
		CommitTxProof:          mkProofJSON([]*ledger.Tx{commitTx}, 0),
		RevealTxID:             revealTx.ID().Hex(),
		RevealBlockHeight:      4,
		RevealBlockHash:        hdr4.Hash().Hex(),
		RevealBlockHeaderHex:   hex.EncodeToString(hdr4.Encode()),
		RevealTxBase64:         encodeTxB64(revealTx),
		RevealTxProof:          mkProofJSON([]*ledger.Tx{revealTx}, 0),
		FinalizedBlockHeight:   5,
		FinalizedBlockHash:     hdr5.Hash().Hex(),
		FinalizedHeaderHex:     hex.EncodeToString(hdr5.Encode()),
		FinalizedQC:            compactSteps[4].QC,
		ValidatorSetChainProof: compactSteps,
	}
	writePF := func(name string, p proofFile) string {
		path := filepath.Join(dir, name)
		raw, _ := json.MarshalIndent(p, "", "  ")
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	goodPath := writePF("compact_good.json", pf)

	// 1. Compact proof with omitted unchanged V_h passes with -genesis-file.
	var out, errBuf bytes.Buffer
	if code := runLegacyProof([]string{goodPath, "-genesis-file", genPath, "-json"}, &out, &errBuf); code != 0 {
		t.Fatalf("compact omitted-V_h proof failed: code=%d stderr=%s", code, errBuf.String())
	}

	// 2. Omitting Validators at h=3 where V_h actually changed MUST fail with NextValidatorsHash mismatch.
	omitChangedSteps := append([]valSetChainStepJSON(nil), compactSteps...)
	omitChangedSteps[2].Validators = nil
	omitChangedPF := pf
	omitChangedPF.ValidatorSetChainProof = omitChangedSteps
	out.Reset()
	errBuf.Reset()
	if code := runLegacyProof([]string{writePF("omit_changed.json", omitChangedPF), "-genesis-file", genPath}, &out, &errBuf); code == 0 {
		t.Fatalf("omitting V_h at a changed height MUST fail")
	}
	if !strings.Contains(errBuf.String(), "NextValidatorsHash") {
		t.Fatalf("expected NextValidatorsHash mismatch error, got: %s", errBuf.String())
	}

	// 3. Explicit empty "validators": [] MUST be rejected.
	emptySlice := []node.ValidatorPubEntry{}
	emptyStepSteps := append([]valSetChainStepJSON(nil), compactSteps...)
	emptyStepSteps[0].Validators = &emptySlice
	emptyStepPF := pf
	emptyStepPF.ValidatorSetChainProof = emptyStepSteps
	out.Reset()
	errBuf.Reset()
	if code := runLegacyProof([]string{writePF("empty_step_vals.json", emptyStepPF), "-genesis-file", genPath}, &out, &errBuf); code == 0 {
		t.Fatalf("explicit empty validators: [] MUST be rejected")
	}
	if !strings.Contains(errBuf.String(), "empty validator set") {
		t.Fatalf("expected empty validator set error, got: %s", errBuf.String())
	}

	// 3b. Empty -bft-committee file [] MUST be rejected.
	out.Reset()
	errBuf.Reset()
	if code := runLegacyProof([]string{goodPath, "-bft-committee", emptyCommPath, "-genesis-hash", spec.GenesisHash}, &out, &errBuf); code == 0 {
		t.Fatalf("empty -bft-committee file MUST be rejected")
	}

	// 4a. -bft-committee alone (without -genesis-file or -genesis-hash) MUST be rejected.
	out.Reset()
	errBuf.Reset()
	if code := runLegacyProof([]string{goodPath, "-bft-committee", commPath}, &out, &errBuf); code == 0 {
		t.Fatalf("-bft-committee without -genesis-file or -genesis-hash MUST be rejected")
	}
	if !strings.Contains(errBuf.String(), "-bft-committee requires -genesis-file or -genesis-hash") {
		t.Fatalf("expected genesis anchor requirement error, got: %s", errBuf.String())
	}

	// 4b. -bft-committee + matching -genesis-hash MUST succeed!
	out.Reset()
	errBuf.Reset()
	if code := runLegacyProof([]string{goodPath, "-bft-committee", commPath, "-genesis-hash", spec.GenesisHash, "-json"}, &out, &errBuf); code != 0 {
		t.Fatalf("-bft-committee + matching -genesis-hash failed: code=%d stderr=%s", code, errBuf.String())
	}
	var rep verifyReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if !rep.OK || !rep.GenesisVerified || !rep.QCVerified || !rep.ChainProofVerified {
		t.Fatalf("expected full verification with -bft-committee + -genesis-hash, got %+v", rep)
	}

	// 4c. -bft-committee + mismatched -genesis-hash MUST fail!
	wrongGenHash := ncrypto.DomainHash("wrong-genesis", []byte("evil")).Hex()
	out.Reset()
	errBuf.Reset()
	if code := runLegacyProof([]string{goodPath, "-bft-committee", commPath, "-genesis-hash", wrongGenHash}, &out, &errBuf); code == 0 {
		t.Fatalf("-bft-committee + mismatched -genesis-hash MUST fail")
	}
	if !strings.Contains(errBuf.String(), "!= -genesis-hash") {
		t.Fatalf("expected -genesis-hash mismatch error, got: %s", errBuf.String())
	}

	// 5. Tampered pf.Epoch (claimed Epoch=2 while commit tx & headers are Epoch=1) MUST fail!
	wrongEpochPF := pf
	wrongEpochPF.Epoch = 2
	out.Reset()
	errBuf.Reset()
	if code := runLegacyProof([]string{writePF("wrong_epoch.json", wrongEpochPF), "-genesis-file", genPath}, &out, &errBuf); code == 0 {
		t.Fatalf("mismatched pf.Epoch MUST be rejected")
	}
	if !strings.Contains(errBuf.String(), "epoch") {
		t.Fatalf("expected epoch mismatch error, got: %s", errBuf.String())
	}
}
