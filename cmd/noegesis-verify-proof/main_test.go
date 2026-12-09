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

	// Build containing commit/reveal headers + Merkle proofs for commitTx and revealTx.
	commitHdr := ledger.BlockHeader{
		Height:        2,
		Epoch:         1,
		TimestampUnix: 1700000020,
		TxRoot:        ledger.ComputeTxRoot([]*ledger.Tx{commitTx}),
		Proposer:      valKPs[0].Address,
	}
	commitMP, err := ncrypto.BuildMerkleProof([]ncrypto.Hash{commitTx.ID()}, 0)
	if err != nil {
		t.Fatal(err)
	}
	revealHdr := ledger.BlockHeader{
		Height:        6,
		Epoch:         1,
		TimestampUnix: 1700000060,
		TxRoot:        ledger.ComputeTxRoot([]*ledger.Tx{revealTx}),
		Proposer:      valKPs[1].Address,
	}
	revealMP, err := ncrypto.BuildMerkleProof([]ncrypto.Hash{revealTx.ID()}, 0)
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
		CommitBlockHeight:    commitHdr.Height,
		CommitBlockHash:      commitHdr.Hash().Hex(),
		CommitBlockHeaderHex: hex.EncodeToString(commitHdr.Encode()),
		CommitTxBase64:       base64.StdEncoding.EncodeToString(commitRaw),
		CommitTxProof:        toMPJSON(commitMP),
		RevealTxID:           revealTx.ID().Hex(),
		RevealBlockHeight:    revealHdr.Height,
		RevealBlockHash:      revealHdr.Hash().Hex(),
		RevealBlockHeaderHex: hex.EncodeToString(revealHdr.Encode()),
		RevealTxBase64:       base64.StdEncoding.EncodeToString(revealRaw),
		RevealTxProof:        toMPJSON(revealMP),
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

	// Adversarial test 3: missing commit_tx_proof when commit_tx_base64 is present -> MUST FAIL.
	noCommitProof := pf
	noCommitProof.CommitTxProof = nil
	noCommitProofPath := filepath.Join(dir, "no_commit_proof.json")
	rawNoCommit, _ := json.MarshalIndent(noCommitProof, "", "  ")
	_ = os.WriteFile(noCommitProofPath, rawNoCommit, 0o644)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{noCommitProofPath, "-genesis-file", genPath}, &out, &errBuf); code == 0 {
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
	if code := run([]string{badRootPath, "-genesis-file", genPath}, &out, &errBuf); code == 0 {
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

	stakedVal3 := false
	for _, bs := range blockSpecs {
		prop := curVS.ProposerForRound(bs.height, 0, prevHash)
		hdr := ledger.BlockHeader{
			Height:        bs.height,
			PrevHash:      prevHash,
			Epoch:         1,
			TimestampUnix: 1700000000 + int64(bs.height*10),
			TxRoot:        ledger.ComputeTxRoot(bs.txs),
			Proposer:      prop.Address,
		}
		if bs.isFinal {
			hdr.BaselineArchHash = brain.ArchHash()
			hdr.BaselineWeightRoot = brain.WeightRoot()
		}
		step := valSetChainStepJSON{
			Height:    bs.height,
			HeaderHex: hex.EncodeToString(hdr.Encode()),
			QC:        signQC(hdr, bs.signers),
		}
		if bs.hasStake {
			step.ValidatorChangeTxs = []txInclusionJSON{{
				TxBase64: encodeTxB64(stakeTx),
				TxProof:  mkProofJSON(bs.txs, 0),
			}}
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
	if code := run([]string{goodPath, "-genesis-file", genPath, "-json"}, &out, &errBuf); code != 0 {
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
	if code := run([]string{writePF("no_chain.json", noChain), "-genesis-file", genPath}, &out, &errBuf); code == 0 {
		t.Fatalf("expected dynamic validator QC without chain proof to fail against V_0")
	}

	// Adversarial 2: Omit TxValidatorStake from step 2 -> h=4 QC fails -> MUST FAIL.
	noStakeSteps := append([]valSetChainStepJSON(nil), steps...)
	noStakeSteps[1].ValidatorChangeTxs = nil
	noStakePF := pf
	noStakePF.ValidatorSetChainProof = noStakeSteps
	out.Reset()
	errBuf.Reset()
	if code := run([]string{writePF("no_stake.json", noStakePF), "-genesis-file", genPath}, &out, &errBuf); code == 0 {
		t.Fatalf("expected omitted TxValidatorStake transition to fail verification")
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
	if code := run([]string{writePF("bad_link.json", badLinkPF), "-genesis-file", genPath}, &out, &errBuf); code == 0 {
		t.Fatalf("expected broken PrevHash chain proof to fail verification")
	}
	if !strings.Contains(errBuf.String(), "prev_hash") {
		t.Fatalf("expected prev_hash mismatch error, got: %s", errBuf.String())
	}
}
