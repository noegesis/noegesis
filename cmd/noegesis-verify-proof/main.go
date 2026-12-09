// Command noegesis-verify-proof performs standalone offline cryptographic
// verification of a Noegesis HuggingFace export bundle (`noegesis_proof.json`
// + `model.noe`) per SPEC-003 §5.3:
//   1. Decodes canonical BlockHeader from finalized_header_hex and verifies
//      BlockHash, Height, BaselineArchHash, and BaselineWeightRoot.
//   2. Verifies model.noe SHA-256, ArchHash, and WeightRoot (when present).
//   3. Decodes commit_tx_base64 and reveal_tx_base64 and verifies ML-DSA-65
//      transaction signatures and pre-cutoff blind commitment binding.
//   4. Verifies finalized_qc ML-DSA-65 votes (>=2/3+ quorum power) against a
//      caller-trusted validator committee (-genesis-file, -bft-committee, or
//      devnet -bft-committee-seeds).
package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/node"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
)

type qcVoteJSON struct {
	ValidatorAddr string `json:"validator_addr"`
	SignatureHex  string `json:"signature_hex"`
}

type qcJSON struct {
	Height    uint64       `json:"height"`
	Round     uint32       `json:"round"`
	BlockHash string       `json:"block_hash"`
	Votes     []qcVoteJSON `json:"votes"`
}

type proofFile struct {
	VerificationStatus   string  `json:"verification_status"`
	Network              string  `json:"network"`
	NetworkID            string  `json:"network_id"`
	GenesisHash          string  `json:"genesis_hash"`
	PolicyHash           string  `json:"policy_hash"`
	Height               uint64  `json:"height"`
	Epoch                uint64  `json:"epoch"`
	Generation           int     `json:"generation"`
	BrainName            string  `json:"brain_name"`
	ArchHash             string  `json:"arch_hash"`
	WeightRoot           string  `json:"weight_root"`
	ModelNOESHA256       string  `json:"model_noe_sha256"`
	CommitTxID           string  `json:"commit_tx_id"`
	CommitTxBase64       string  `json:"commit_tx_base64"`
	RevealTxID           string  `json:"reveal_tx_id"`
	RevealTxBase64       string  `json:"reveal_tx_base64"`
	FinalizedBlockHeight uint64  `json:"finalized_block_height"`
	FinalizedBlockHash   string  `json:"finalized_block_hash"`
	FinalizedHeaderHex   string  `json:"finalized_header_hex"`
	FinalizedQC          *qcJSON `json:"finalized_qc"`
}

type verifyReport struct {
	OK                bool   `json:"ok"`
	ProofPath         string `json:"proof_path"`
	Network           string `json:"network"`
	NetworkID         string `json:"network_id"`
	GenesisHash       string `json:"genesis_hash"`
	GenesisVerified   bool   `json:"genesis_verified"`
	HeaderVerified    bool   `json:"header_verified"`
	BrainVerified     bool   `json:"brain_verified"`
	CommitTxVerified  bool   `json:"commit_tx_verified"`
	RevealTxVerified  bool   `json:"reveal_tx_verified"`
	BindingVerified   bool   `json:"commitment_binding_verified"`
	QCVerified        bool   `json:"qc_verified"`
	QCVoteCount       int    `json:"qc_vote_count"`
	CommitteeSource   string `json:"committee_source"`
	FinalizedHeight   uint64 `json:"finalized_block_height"`
	FinalizedHash     string `json:"finalized_block_hash"`
	ArchHash          string `json:"arch_hash"`
	WeightRoot        string `json:"weight_root"`
}

func decodeBlockHeaderHex(h string) (ledger.BlockHeader, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(h))
	if err != nil {
		return ledger.BlockHeader{}, fmt.Errorf("decode finalized_header_hex: %w", err)
	}
	if len(raw) != 216 && len(raw) != 221 && len(raw) != 248 && len(raw) != 253 {
		return ledger.BlockHeader{}, fmt.Errorf("unexpected canonical BlockHeader length %d (expected 216/221/248/253)", len(raw))
	}
	var hdr ledger.BlockHeader
	hdr.Height = binary.BigEndian.Uint64(raw[0:8])
	copy(hdr.PrevHash[:], raw[8:40])
	hdr.Epoch = binary.BigEndian.Uint64(raw[40:48])
	hdr.TimestampUnix = int64(binary.BigEndian.Uint64(raw[48:56]))
	copy(hdr.TxRoot[:], raw[56:88])
	copy(hdr.StateRoot[:], raw[88:120])
	copy(hdr.BaselineArchHash[:], raw[120:152])
	copy(hdr.BaselineWeightRoot[:], raw[152:184])
	copy(hdr.Proposer[:], raw[184:216])

	rest := raw[216:]
	if len(rest) == 32 || len(rest) == 37 {
		copy(hdr.ExamRoot[:], rest[0:32])
		if hdr.ExamRoot.IsZero() {
			return ledger.BlockHeader{}, errors.New("non-canonical header: explicit zero ExamRoot")
		}
		rest = rest[32:]
	}
	if len(rest) == 5 {
		if rest[0] != 0xFF {
			return ledger.BlockHeader{}, fmt.Errorf("non-canonical header round marker 0x%02x (expected 0xFF)", rest[0])
		}
		hdr.Round = binary.BigEndian.Uint32(rest[1:5])
		if hdr.Round == 0 {
			return ledger.BlockHeader{}, errors.New("non-canonical header: explicit zero Round")
		}
		rest = rest[5:]
	}
	if len(rest) != 0 {
		return ledger.BlockHeader{}, fmt.Errorf("unexpected trailing %d bytes in finalized_header_hex", len(rest))
	}
	return hdr, nil
}

func parseHashHex(s, label string) (ncrypto.Hash, error) {
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 32 {
		return ncrypto.Hash{}, fmt.Errorf("invalid 32-byte hex %s", label)
	}
	var out ncrypto.Hash
	copy(out[:], b)
	return out, nil
}

// reorderFlagsFirst allows callers to invoke either:
//   noegesis-verify-proof noegesis_proof.json -genesis-file genesis.json
// or:
//   noegesis-verify-proof -genesis-file genesis.json noegesis_proof.json
func reorderFlagsFirst(args []string) []string {
	valueFlags := map[string]bool{
		"-proof":               true,
		"--proof":              true,
		"-genesis-file":        true,
		"--genesis-file":       true,
		"-bft-committee":       true,
		"--bft-committee":      true,
		"-bft-committee-seeds": true,
		"--bft-committee-seeds": true,
		"-brain":               true,
		"--brain":              true,
	}
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && valueFlags[a] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			positional = append(positional, a)
		}
	}
	return append(flags, positional...)
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("noegesis-verify-proof", flag.ContinueOnError)
	fs.SetOutput(stderr)
	proofFlag := fs.String("proof", "", "Path to noegesis_proof.json (can also be passed as positional arg)")
	genesisFile := fs.String("genesis-file", "", "Trusted genesis.json path (verifies GenesisHash and embedded BFT committee)")
	committeeFile := fs.String("bft-committee", "", "Trusted public-key-only bft-committee.json (devnet or external committee)")
	committeeSeedsCSV := fs.String("bft-committee-seeds", "", "Local devnet/demo committee seed labels (comma-separated; NEVER use for production trust)")
	brainPath := fs.String("brain", "", "Optional model.noe path (auto-detected next to noegesis_proof.json if present)")
	allowNoQC := fs.Bool("allow-no-qc", false, "Allow verifying non-BFT exports where finalized_qc is null (header/txs only)")
	jsonOut := fs.Bool("json", false, "Emit machine-readable JSON verification report")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	proofPath := strings.TrimSpace(*proofFlag)
	if proofPath == "" && fs.NArg() > 0 {
		proofPath = strings.TrimSpace(fs.Arg(0))
	}
	if proofPath == "" {
		fmt.Fprintln(stderr, "usage: noegesis-verify-proof <noegesis_proof.json> [-genesis-file genesis.json | -bft-committee committee.json | -bft-committee-seeds s1,s2] [-brain model.noe] [-allow-no-qc] [-json]")
		return 2
	}

	rawProof, err := os.ReadFile(proofPath)
	if err != nil {
		fmt.Fprintf(stderr, "VERIFY FAILED: read proof %s: %v\n", proofPath, err)
		return 1
	}
	var pf proofFile
	if err := json.Unmarshal(rawProof, &pf); err != nil {
		fmt.Fprintf(stderr, "VERIFY FAILED: parse proof JSON: %v\n", err)
		return 1
	}
	if pf.VerificationStatus == "unverified_local_export" || pf.FinalizedHeaderHex == "" {
		fmt.Fprintln(stderr, "VERIFY FAILED: proof is an unverified local export (missing finalized_header_hex)")
		return 1
	}

	genesisHash, err := parseHashHex(pf.GenesisHash, "genesis_hash")
	if err != nil {
		fmt.Fprintf(stderr, "VERIFY FAILED: %v\n", err)
		return 1
	}
	archHash, err := parseHashHex(pf.ArchHash, "arch_hash")
	if err != nil {
		fmt.Fprintf(stderr, "VERIFY FAILED: %v\n", err)
		return 1
	}
	weightRoot, err := parseHashHex(pf.WeightRoot, "weight_root")
	if err != nil {
		fmt.Fprintf(stderr, "VERIFY FAILED: %v\n", err)
		return 1
	}
	expectedBlockHash, err := parseHashHex(pf.FinalizedBlockHash, "finalized_block_hash")
	if err != nil {
		fmt.Fprintf(stderr, "VERIFY FAILED: %v\n", err)
		return 1
	}

	// 1. Verify canonical BlockHeader hash, height, and baseline brain roots.
	hdr, err := decodeBlockHeaderHex(pf.FinalizedHeaderHex)
	if err != nil {
		fmt.Fprintf(stderr, "VERIFY FAILED: %v\n", err)
		return 1
	}
	if hdr.Hash() != expectedBlockHash {
		fmt.Fprintf(stderr, "VERIFY FAILED: header hash %s != finalized_block_hash %s\n", hdr.Hash().Hex(), expectedBlockHash.Hex())
		return 1
	}
	if hdr.Height != pf.FinalizedBlockHeight {
		fmt.Fprintf(stderr, "VERIFY FAILED: header height %d != finalized_block_height %d\n", hdr.Height, pf.FinalizedBlockHeight)
		return 1
	}
	if hdr.BaselineArchHash != archHash {
		fmt.Fprintf(stderr, "VERIFY FAILED: header BaselineArchHash %s != proof arch_hash %s\n", hdr.BaselineArchHash.Hex(), archHash.Hex())
		return 1
	}
	if hdr.BaselineWeightRoot != weightRoot {
		fmt.Fprintf(stderr, "VERIFY FAILED: header BaselineWeightRoot %s != proof weight_root %s\n", hdr.BaselineWeightRoot.Hex(), weightRoot.Hex())
		return 1
	}

	report := verifyReport{
		ProofPath:       proofPath,
		Network:         pf.Network,
		NetworkID:       pf.NetworkID,
		GenesisHash:     pf.GenesisHash,
		HeaderVerified:  true,
		FinalizedHeight: hdr.Height,
		FinalizedHash:   hdr.Hash().Hex(),
		ArchHash:        archHash.Hex(),
		WeightRoot:      weightRoot.Hex(),
	}

	// 2. Verify model.noe file (explicit -brain or sibling model.noe) if present.
	bp := strings.TrimSpace(*brainPath)
	if bp == "" {
		sibling := filepath.Join(filepath.Dir(proofPath), "model.noe")
		if _, serr := os.Stat(sibling); serr == nil {
			bp = sibling
		}
	}
	if bp != "" {
		rawBrain, err := os.ReadFile(bp)
		if err != nil {
			fmt.Fprintf(stderr, "VERIFY FAILED: read brain %s: %v\n", bp, err)
			return 1
		}
		if pf.ModelNOESHA256 != "" {
			sum := sha256.Sum256(rawBrain)
			if hex.EncodeToString(sum[:]) != strings.ToLower(strings.TrimSpace(pf.ModelNOESHA256)) {
				fmt.Fprintf(stderr, "VERIFY FAILED: model.noe SHA-256 mismatch\n")
				return 1
			}
		}
		brain, err := miner.DecodeBrain(rawBrain)
		if err != nil {
			fmt.Fprintf(stderr, "VERIFY FAILED: decode %s: %v\n", bp, err)
			return 1
		}
		if brain.ArchHash() != archHash || brain.WeightRoot() != weightRoot {
			fmt.Fprintf(stderr, "VERIFY FAILED: %s hashes do not match proof/header\n", bp)
			return 1
		}
		report.BrainVerified = true
	}

	// 3. Verify ML-DSA-65 signatures on commit_tx and reveal_tx (when bundled).
	var commitTx, revealTx *ledger.Tx
	if strings.TrimSpace(pf.CommitTxBase64) != "" {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pf.CommitTxBase64))
		if err != nil {
			fmt.Fprintf(stderr, "VERIFY FAILED: decode commit_tx_base64: %v\n", err)
			return 1
		}
		tx, err := p2p.DecodeTx(raw)
		if err != nil {
			fmt.Fprintf(stderr, "VERIFY FAILED: decode commit tx: %v\n", err)
			return 1
		}
		if err := ledger.VerifyTx(tx); err != nil {
			fmt.Fprintf(stderr, "VERIFY FAILED: commit tx ML-DSA-65 signature invalid: %v\n", err)
			return 1
		}
		if pf.CommitTxID != "" && tx.ID().Hex() != pf.CommitTxID {
			fmt.Fprintf(stderr, "VERIFY FAILED: commit tx ID %s != proof commit_tx_id %s\n", tx.ID().Hex(), pf.CommitTxID)
			return 1
		}
		if tx.Commitment == nil {
			fmt.Fprintf(stderr, "VERIFY FAILED: commit tx missing commitment payload\n")
			return 1
		}
		commitTx = tx
		report.CommitTxVerified = true
	}
	if strings.TrimSpace(pf.RevealTxBase64) != "" {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pf.RevealTxBase64))
		if err != nil {
			fmt.Fprintf(stderr, "VERIFY FAILED: decode reveal_tx_base64: %v\n", err)
			return 1
		}
		tx, err := p2p.DecodeTx(raw)
		if err != nil {
			fmt.Fprintf(stderr, "VERIFY FAILED: decode reveal tx: %v\n", err)
			return 1
		}
		if err := ledger.VerifyTx(tx); err != nil {
			fmt.Fprintf(stderr, "VERIFY FAILED: reveal tx ML-DSA-65 signature invalid: %v\n", err)
			return 1
		}
		if pf.RevealTxID != "" && tx.ID().Hex() != pf.RevealTxID {
			fmt.Fprintf(stderr, "VERIFY FAILED: reveal tx ID %s != proof reveal_tx_id %s\n", tx.ID().Hex(), pf.RevealTxID)
			return 1
		}
		if tx.Reveal == nil || tx.Reveal.Brain == nil {
			fmt.Fprintf(stderr, "VERIFY FAILED: reveal tx missing brain payload\n")
			return 1
		}
		if tx.Reveal.Brain.ArchHash() != archHash || tx.Reveal.Brain.WeightRoot() != weightRoot {
			fmt.Fprintf(stderr, "VERIFY FAILED: reveal tx brain hashes != finalized header baseline\n")
			return 1
		}
		revealTx = tx
		report.RevealTxVerified = true
	}
	if commitTx != nil && revealTx != nil {
		if commitTx.Sender != revealTx.Sender {
			fmt.Fprintf(stderr, "VERIFY FAILED: commit tx sender != reveal tx sender\n")
			return 1
		}
		expectedCommit := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
			MinerAddr:  revealTx.Sender,
			Tier:       commitTx.Commitment.Tier,
			Epoch:      commitTx.Commitment.Epoch,
			ArchHash:   archHash,
			WeightRoot: weightRoot,
			Nonce:      revealTx.Reveal.Nonce,
		})
		if commitTx.Commitment.Commitment != expectedCommit {
			fmt.Fprintf(stderr, "VERIFY FAILED: reveal tx does not match pre-cutoff commit tx hash\n")
			return 1
		}
		report.BindingVerified = true
	}

	// 4. Load trusted genesis & validator committee.
	var vs *ledger.ValidatorSet
	if strings.TrimSpace(*genesisFile) != "" {
		spec, err := node.LoadGenesisFile(strings.TrimSpace(*genesisFile))
		if err != nil {
			fmt.Fprintf(stderr, "VERIFY FAILED: load genesis-file: %v\n", err)
			return 1
		}
		if spec.GenesisHash != pf.GenesisHash {
			fmt.Fprintf(stderr, "VERIFY FAILED: proof genesis_hash %s != trusted genesis.json %s\n", pf.GenesisHash, spec.GenesisHash)
			return 1
		}
		report.GenesisVerified = true
		if len(spec.GenesisCommittee) > 0 {
			parsedVS, err := node.ParseBFTCommittee(spec.GenesisCommittee)
			if err != nil {
				fmt.Fprintf(stderr, "VERIFY FAILED: parse genesis committee: %v\n", err)
				return 1
			}
			vs = parsedVS
			report.CommitteeSource = "genesis_file"
		}
	}
	if strings.TrimSpace(*committeeFile) != "" {
		parsedVS, err := node.LoadBFTCommitteeFile(strings.TrimSpace(*committeeFile))
		if err != nil {
			fmt.Fprintf(stderr, "VERIFY FAILED: load bft-committee: %v\n", err)
			return 1
		}
		vs = parsedVS
		report.CommitteeSource = "bft_committee_file"
	} else if strings.TrimSpace(*committeeSeedsCSV) != "" {
		var seeds []string
		for _, s := range strings.Split(*committeeSeedsCSV, ",") {
			if s = strings.TrimSpace(s); s != "" {
				seeds = append(seeds, s)
			}
		}
		parsedVS, err := node.BuildBFTCommitteeFromSeeds(seeds, 100*protocol.NoetsPerNOE)
		if err != nil {
			fmt.Fprintf(stderr, "VERIFY FAILED: derive committee from seeds: %v\n", err)
			return 1
		}
		vs = parsedVS
		report.CommitteeSource = "demo_committee_seeds"
	}

	// 5. Verify BFT QuorumCertificate (ML-DSA-65 >=2/3+ votes).
	if pf.FinalizedQC == nil {
		if !*allowNoQC {
			fmt.Fprintln(stderr, "VERIFY FAILED: finalized_qc is null (pass -allow-no-qc only for non-BFT/devnet exports without BFT consensus)")
			return 1
		}
		report.CommitteeSource = "none (-allow-no-qc)"
	} else {
		if vs == nil {
			fmt.Fprintln(stderr, "VERIFY FAILED: proof contains finalized_qc but no trusted validator committee was provided (pass -genesis-file <genesis.json>, -bft-committee <committee.json>, or devnet -bft-committee-seeds <csv>)")
			return 1
		}
		qcBlockHash, err := parseHashHex(pf.FinalizedQC.BlockHash, "finalized_qc.block_hash")
		if err != nil {
			fmt.Fprintf(stderr, "VERIFY FAILED: %v\n", err)
			return 1
		}
		votes := make([]ledger.CommitVote, 0, len(pf.FinalizedQC.Votes))
		for i, v := range pf.FinalizedQC.Votes {
			addr, err := ncrypto.ParseAddress(v.ValidatorAddr)
			if err != nil {
				fmt.Fprintf(stderr, "VERIFY FAILED: finalized_qc.votes[%d] invalid validator_addr %q: %v\n", i, v.ValidatorAddr, err)
				return 1
			}
			sig, err := hex.DecodeString(strings.TrimSpace(v.SignatureHex))
			if err != nil {
				fmt.Fprintf(stderr, "VERIFY FAILED: finalized_qc.votes[%d] invalid signature_hex: %v\n", i, err)
				return 1
			}
			votes = append(votes, ledger.CommitVote{
				ValidatorAddr: addr,
				Signature:     sig,
			})
		}
		qc := &ledger.QuorumCertificate{
			Height:    pf.FinalizedQC.Height,
			Round:     pf.FinalizedQC.Round,
			BlockHash: qcBlockHash,
			Votes:     votes,
		}
		if err := ledger.VerifyQuorumCertificate(vs, genesisHash, hdr, qc); err != nil {
			fmt.Fprintf(stderr, "VERIFY FAILED: finalized_qc ML-DSA-65 quorum verification failed: %v\n", err)
			return 1
		}
		report.QCVerified = true
		report.QCVoteCount = len(votes)
	}

	report.OK = true
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
		return 0
	}

	fmt.Fprintf(stdout, "PROOF VERIFIED (%s | %s)\n", report.Network, report.NetworkID)
	fmt.Fprintf(stdout, "  GenesisHash : %s (genesis_file_checked=%v)\n", report.GenesisHash, report.GenesisVerified)
	fmt.Fprintf(stdout, "  Header      : VERIFIED (height=#%d, hash=%s)\n", report.FinalizedHeight, report.FinalizedHash[:16]+"...")
	fmt.Fprintf(stdout, "  Brain (.noe): verified=%v (ArchHash=%s, WeightRoot=%s)\n", report.BrainVerified, report.ArchHash[:16]+"...", report.WeightRoot[:16]+"...")
	fmt.Fprintf(stdout, "  Commit/Rev  : commit_sig=%v, reveal_sig=%v, pre_cutoff_binding=%v\n",
		report.CommitTxVerified, report.RevealTxVerified, report.BindingVerified)
	if report.QCVerified {
		fmt.Fprintf(stdout, "  BFT QC      : VERIFIED (ML-DSA-65 quorum, votes=%d, committee=%s)\n", report.QCVoteCount, report.CommitteeSource)
	} else {
		fmt.Fprintf(stdout, "  BFT QC      : NOT PRESENT (%s)\n", report.CommitteeSource)
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
