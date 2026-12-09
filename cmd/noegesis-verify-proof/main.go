// Command noegesis-verify-proof performs standalone offline cryptographic
// verification of a Noegesis HuggingFace export bundle (`noegesis_proof.json`
// + `model.noe`) per SPEC-003 §5.3:
//  1. Decodes canonical BlockHeader from finalized_header_hex and verifies
//     BlockHash, Height, BaselineArchHash, and BaselineWeightRoot.
//  2. Verifies model.noe SHA-256, ArchHash, and WeightRoot (when present).
//  3. Decodes commit_tx_base64 and reveal_tx_base64, verifies ML-DSA-65
//     transaction signatures, pre-cutoff blind commitment binding, and
//     index-bound TxRoot Merkle inclusion proofs against their block headers.
//  4. When validator_set_chain_proof is present, verifies every block header
//     and BFT QC sequentially from Genesis committee V_0 through H_final,
//     applying Merkle-proven TxValidatorStake / TxValidatorUnstake /
//     TxEquivocationEvidence transitions to derive V_{H_final} and confirming
//     commit, reveal, and finalized block hashes are anchored in the chain.
//  5. Verifies finalized_qc ML-DSA-65 votes (>=2/3+ quorum power) against the
//     derived (or caller-trusted) validator committee (-genesis-file,
//     -bft-committee, or devnet -bft-committee-seeds).
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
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

type merkleProofJSON struct {
	Index     int      `json:"index"`
	LeafCount int      `json:"leaf_count"`
	Siblings  []string `json:"siblings"`
	IsRight   []bool   `json:"is_right"`
}

type txInclusionJSON struct {
	TxBase64 string           `json:"tx_base64"`
	TxProof  *merkleProofJSON `json:"tx_proof"`
}

type valSetChainStepJSON struct {
	Height             uint64            `json:"height"`
	HeaderHex          string            `json:"header_hex"`
	QC                 *qcJSON           `json:"qc"`
	ValidatorChangeTxs []txInclusionJSON `json:"validator_change_txs,omitempty"`
}

type proofFile struct {
	VerificationStatus     string                `json:"verification_status"`
	Network                string                `json:"network"`
	NetworkID              string                `json:"network_id"`
	GenesisHash            string                `json:"genesis_hash"`
	PolicyHash             string                `json:"policy_hash"`
	CommitteeMode          string                `json:"committee_mode"`
	Height                 uint64                `json:"height"`
	Epoch                  uint64                `json:"epoch"`
	Generation             int                   `json:"generation"`
	BrainName              string                `json:"brain_name"`
	ArchHash               string                `json:"arch_hash"`
	WeightRoot             string                `json:"weight_root"`
	ModelNOESHA256         string                `json:"model_noe_sha256"`
	CommitTxID             string                `json:"commit_tx_id"`
	CommitBlockHeight      uint64                `json:"commit_block_height"`
	CommitBlockHash        string                `json:"commit_block_hash"`
	CommitBlockHeaderHex   string                `json:"commit_block_header_hex"`
	CommitTxBase64         string                `json:"commit_tx_base64"`
	CommitTxProof          *merkleProofJSON      `json:"commit_tx_proof"`
	RevealTxID             string                `json:"reveal_tx_id"`
	RevealBlockHeight      uint64                `json:"reveal_block_height"`
	RevealBlockHash        string                `json:"reveal_block_hash"`
	RevealBlockHeaderHex   string                `json:"reveal_block_header_hex"`
	RevealTxBase64         string                `json:"reveal_tx_base64"`
	RevealTxProof          *merkleProofJSON      `json:"reveal_tx_proof"`
	FinalizedBlockHeight   uint64                `json:"finalized_block_height"`
	FinalizedBlockHash     string                `json:"finalized_block_hash"`
	FinalizedHeaderHex     string                `json:"finalized_header_hex"`
	FinalizedQC            *qcJSON               `json:"finalized_qc"`
	ValidatorSetChainProof []valSetChainStepJSON `json:"validator_set_chain_proof"`
}

type verifyReport struct {
	OK                 bool   `json:"ok"`
	ProofPath          string `json:"proof_path"`
	Network            string `json:"network"`
	NetworkID          string `json:"network_id"`
	GenesisHash        string `json:"genesis_hash"`
	GenesisVerified    bool   `json:"genesis_verified"`
	HeaderVerified     bool   `json:"header_verified"`
	BrainVerified      bool   `json:"brain_verified"`
	CommitTxVerified   bool   `json:"commit_tx_verified"`
	CommitTxIncluded   bool   `json:"commit_tx_included"`
	RevealTxVerified   bool   `json:"reveal_tx_verified"`
	RevealTxIncluded   bool   `json:"reveal_tx_included"`
	BindingVerified    bool   `json:"commitment_binding_verified"`
	ChainProofVerified bool   `json:"chain_proof_verified"`
	ChainStepsVerified int    `json:"chain_steps_verified"`
	QCVerified         bool   `json:"qc_verified"`
	QCVoteCount        int    `json:"qc_vote_count"`
	CommitteeMode      string `json:"committee_mode"`
	CommitteeSource    string `json:"committee_source"`
	FinalizedHeight    uint64 `json:"finalized_block_height"`
	FinalizedHash      string `json:"finalized_block_hash"`
	ArchHash           string `json:"arch_hash"`
	WeightRoot         string `json:"weight_root"`
}

func decodeBlockHeaderHex(h string) (ledger.BlockHeader, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(h))
	if err != nil {
		return ledger.BlockHeader{}, fmt.Errorf("decode block header hex: %w", err)
	}
	return ledger.DecodeBlockHeader(raw)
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

func parseMerkleProof(p *merkleProofJSON, label string) (*ncrypto.MerkleProof, error) {
	if p == nil {
		return nil, fmt.Errorf("missing %s", label)
	}
	if p.Index < 0 {
		return nil, fmt.Errorf("%s invalid negative index %d", label, p.Index)
	}
	if len(p.IsRight) != 0 && len(p.Siblings) != len(p.IsRight) {
		return nil, fmt.Errorf("%s siblings/is_right length mismatch (%d != %d)", label, len(p.Siblings), len(p.IsRight))
	}
	sibs := make([]ncrypto.Hash, len(p.Siblings))
	for i, s := range p.Siblings {
		h, err := parseHashHex(s, fmt.Sprintf("%s.siblings[%d]", label, i))
		if err != nil {
			return nil, err
		}
		sibs[i] = h
	}
	return &ncrypto.MerkleProof{
		Index:     p.Index,
		LeafCount: p.LeafCount,
		Siblings:  sibs,
		IsRight:   append([]bool(nil), p.IsRight...),
	}, nil
}

func parseQC(q *qcJSON, label string) (*ledger.QuorumCertificate, error) {
	if q == nil {
		return nil, fmt.Errorf("missing %s", label)
	}
	qcBlockHash, err := parseHashHex(q.BlockHash, label+".block_hash")
	if err != nil {
		return nil, err
	}
	votes := make([]ledger.CommitVote, 0, len(q.Votes))
	for i, v := range q.Votes {
		addr, err := ncrypto.ParseAddress(v.ValidatorAddr)
		if err != nil {
			return nil, fmt.Errorf("%s.votes[%d] invalid validator_addr %q: %w", label, i, v.ValidatorAddr, err)
		}
		sig, err := hex.DecodeString(strings.TrimSpace(v.SignatureHex))
		if err != nil {
			return nil, fmt.Errorf("%s.votes[%d] invalid signature_hex: %w", label, i, err)
		}
		votes = append(votes, ledger.CommitVote{
			ValidatorAddr: addr,
			Signature:     sig,
		})
	}
	return &ledger.QuorumCertificate{
		Height:    q.Height,
		Round:     q.Round,
		BlockHash: qcBlockHash,
		Votes:     votes,
	}, nil
}

func lookupValidatorPubKey(vs *ledger.ValidatorSet, addr ncrypto.Address) ([]byte, bool) {
	if vs == nil {
		return nil, false
	}
	for _, v := range vs.Validators {
		if v.Address == addr {
			return v.PubKey, true
		}
	}
	return nil, false
}

// verifyValidatorSetChainProof replays block headers, CometBFT light-client
// validator-set hashes (ValidatorsHash, NextValidatorsHash), BFT QCs, and
// RFC 6962 Merkle-proven validator-set change transactions (TxValidatorStake,
// TxValidatorUnstake, TxEquivocationEvidence) from Genesis committee V_0
// through H_final, returning the verified governing ValidatorSet at H_final.
func verifyValidatorSetChainProof(
	bootstrapVS *ledger.ValidatorSet,
	committeeMode string,
	genesisHash ncrypto.Hash,
	steps []valSetChainStepJSON,
	finalizedHdr ledger.BlockHeader,
	hasCommit bool,
	commitHeight uint64,
	commitBlockHash ncrypto.Hash,
	hasReveal bool,
	revealHeight uint64,
	revealBlockHash ncrypto.Hash,
) (*ledger.ValidatorSet, error) {
	if bootstrapVS == nil {
		return nil, errors.New("missing trusted genesis validator committee for validator_set_chain_proof")
	}
	if committeeMode != "static" && committeeMode != "dynamic" {
		return nil, fmt.Errorf("invalid or missing committee_mode %q (expected \"static\" or \"dynamic\")", committeeMode)
	}
	if uint64(len(steps)) != finalizedHdr.Height {
		return nil, fmt.Errorf("validator_set_chain_proof length %d != finalized_block_height %d", len(steps), finalizedHdr.Height)
	}
	if finalizedHdr.Height == 0 {
		return bootstrapVS.Clone(), nil
	}

	curVS := bootstrapVS.Clone()
	nextVS := bootstrapVS.CopyIncrementProposerPriority(1)
	prevHash := genesisHash
	validatorStakes := make(map[ncrypto.Address]uint64)
	validatorPubKeys := make(map[ncrypto.Address][]byte)
	valSetHistory := make(map[uint64]*ledger.ValidatorSet, len(steps))
	seenTxIDs := make(map[ncrypto.Hash]bool)
	commitAnchored := !hasCommit
	revealAnchored := !hasReveal

	for i, step := range steps {
		wantHeight := uint64(i + 1)
		if step.Height != wantHeight {
			return nil, fmt.Errorf("validator_set_chain_proof[%d] height %d != expected %d", i, step.Height, wantHeight)
		}
		stepHdr, err := decodeBlockHeaderHex(step.HeaderHex)
		if err != nil {
			return nil, fmt.Errorf("validator_set_chain_proof[%d] header: %w", i, err)
		}
		if stepHdr.Height != wantHeight {
			return nil, fmt.Errorf("validator_set_chain_proof[%d] header height %d != %d", i, stepHdr.Height, wantHeight)
		}
		if stepHdr.PrevHash != prevHash {
			return nil, fmt.Errorf("validator_set_chain_proof[%d] prev_hash %s != parent %s", i, stepHdr.PrevHash.Short(), prevHash.Short())
		}
		// CometBFT light-client invariant (P1 #6): every block header commits
		// ValidatorsHash == V_h.Hash() AND NextValidatorsHash == V_{h+1}.Hash(),
		// defeating omitted TxValidatorUnstake / TxEquivocationEvidence attacks!
		if stepHdr.ValidatorsHash != curVS.Hash() {
			return nil, fmt.Errorf("validator_set_chain_proof[%d] header ValidatorsHash %s != expected V_%d %s", i, stepHdr.ValidatorsHash.Short(), wantHeight, curVS.Hash().Short())
		}
		if stepHdr.NextValidatorsHash != nextVS.Hash() {
			return nil, fmt.Errorf("validator_set_chain_proof[%d] header NextValidatorsHash %s != expected V_%d %s (omitted validator change or forged transition)", i, stepHdr.NextValidatorsHash.Short(), wantHeight+1, nextVS.Hash().Short())
		}
		expectedProp := curVS.ProposerForRound(wantHeight, stepHdr.Round, prevHash)
		if stepHdr.Proposer != expectedProp.Address {
			return nil, fmt.Errorf("validator_set_chain_proof[%d] proposer %s != scheduled %s", i, stepHdr.Proposer.Short(), expectedProp.Address.Short())
		}
		stepQC, err := parseQC(step.QC, fmt.Sprintf("validator_set_chain_proof[%d].qc", i))
		if err != nil {
			return nil, err
		}
		if err := ledger.VerifyQuorumCertificate(curVS, genesisHash, stepHdr, stepQC); err != nil {
			return nil, fmt.Errorf("validator_set_chain_proof[%d] QC verification failed: %w", i, err)
		}

		valSetHistory[wantHeight] = curVS
		stepHash := stepHdr.Hash()
		if hasCommit && wantHeight == commitHeight {
			if stepHash != commitBlockHash {
				return nil, fmt.Errorf("commit_block_hash %s != verified chain block #%d hash %s", commitBlockHash.Short(), wantHeight, stepHash.Short())
			}
			commitAnchored = true
		}
		if hasReveal && wantHeight == revealHeight {
			if stepHash != revealBlockHash {
				return nil, fmt.Errorf("reveal_block_hash %s != verified chain block #%d hash %s", revealBlockHash.Short(), wantHeight, stepHash.Short())
			}
			revealAnchored = true
		}

		if committeeMode == "static" {
			if len(step.ValidatorChangeTxs) > 0 {
				return nil, fmt.Errorf("validator_set_chain_proof[%d] static committee mode forbids validator_change_txs", i)
			}
			curVS = nextVS
			nextVS = curVS.CopyIncrementProposerPriority(1)
			prevHash = stepHash
			continue
		}

		seenIdx := make(map[int]bool, len(step.ValidatorChangeTxs))
		for j, vtx := range step.ValidatorChangeTxs {
			rawTx, err := base64.StdEncoding.DecodeString(strings.TrimSpace(vtx.TxBase64))
			if err != nil {
				return nil, fmt.Errorf("validator_set_chain_proof[%d].validator_change_txs[%d] base64: %w", i, j, err)
			}
			tx, err := p2p.DecodeTx(rawTx)
			if err != nil {
				return nil, fmt.Errorf("validator_set_chain_proof[%d].validator_change_txs[%d] decode: %w", i, j, err)
			}
			if err := ledger.VerifyTx(tx); err != nil {
				return nil, fmt.Errorf("validator_set_chain_proof[%d].validator_change_txs[%d] signature: %w", i, j, err)
			}
			txID := tx.ID()
			if seenTxIDs[txID] {
				return nil, fmt.Errorf("validator_set_chain_proof[%d] duplicate validator_change_tx txID %s", i, txID.Short())
			}
			seenTxIDs[txID] = true
			mp, err := parseMerkleProof(vtx.TxProof, fmt.Sprintf("validator_set_chain_proof[%d].validator_change_txs[%d].tx_proof", i, j))
			if err != nil {
				return nil, err
			}
			if seenIdx[mp.Index] {
				return nil, fmt.Errorf("validator_set_chain_proof[%d] duplicate validator_change_tx merkle index %d", i, mp.Index)
			}
			seenIdx[mp.Index] = true
			if !ncrypto.VerifyMerkleProofAt(stepHdr.TxRoot, txID, mp.Index, int(stepHdr.TxCount), mp) {
				return nil, fmt.Errorf("validator_set_chain_proof[%d].validator_change_txs[%d] RFC 6962 TxRoot merkle inclusion proof failed (committed tx_count=%d)", i, j, stepHdr.TxCount)
			}

			switch tx.Type {
			case ledger.TxValidatorStake:
				newStake := validatorStakes[tx.Sender] + tx.Amount
				if newStake < tx.Amount || newStake < ledger.MinValidatorStakeNoets {
					return nil, fmt.Errorf("validator_set_chain_proof[%d] invalid stake amount %d", i, tx.Amount)
				}
				validatorStakes[tx.Sender] = newStake
				validatorPubKeys[tx.Sender] = append([]byte(nil), tx.SenderPubKey...)
			case ledger.TxValidatorUnstake:
				curStake := validatorStakes[tx.Sender]
				if curStake < tx.Amount {
					return nil, fmt.Errorf("validator_set_chain_proof[%d] unstake %d exceeds tracked stake %d", i, tx.Amount, curStake)
				}
				rem := curStake - tx.Amount
				if rem > 0 && rem < ledger.MinValidatorStakeNoets {
					return nil, fmt.Errorf("validator_set_chain_proof[%d] remaining stake %d < min %d", i, rem, ledger.MinValidatorStakeNoets)
				}
				if rem == 0 {
					delete(validatorStakes, tx.Sender)
					delete(validatorPubKeys, tx.Sender)
				} else {
					validatorStakes[tx.Sender] = rem
				}
			case ledger.TxEquivocationEvidence:
				ev := tx.Evidence
				if ev == nil || ev.Height == 0 || ev.Height > wantHeight || ev.GenesisHash != genesisHash {
					return nil, fmt.Errorf("validator_set_chain_proof[%d] invalid equivocation evidence bounds/genesis", i)
				}
				offender := ev.VoteA.ValidatorAddr
				if tx.Sender == offender {
					return nil, fmt.Errorf("validator_set_chain_proof[%d] self-reported equivocation forbidden", i)
				}
				vsAtEv := valSetHistory[ev.Height]
				pk, ok := lookupValidatorPubKey(vsAtEv, offender)
				if !ok || !bytes.Equal(pk, ev.OffenderPubKey) {
					return nil, fmt.Errorf("validator_set_chain_proof[%d] equivocation offender %s not in committee at height %d", i, offender.Short(), ev.Height)
				}
				delete(validatorStakes, offender)
				delete(validatorPubKeys, offender)
			default:
				return nil, fmt.Errorf("validator_set_chain_proof[%d] unexpected tx type %s in validator_change_txs", i, tx.Type)
			}
		}

		// Mirror ledger.Chain.effectiveValidators + advanceValidatorsForNextHeight
		// under CometBFT H+2 validator-set pipeline delay (SPEC-003 §4.5.1 #4).
		var eff *ledger.ValidatorSet
		if len(validatorStakes) == 0 {
			eff = bootstrapVS
		} else {
			merged := make(map[ncrypto.Address]ledger.Validator, len(bootstrapVS.Validators)+len(validatorStakes))
			for _, bv := range bootstrapVS.Validators {
				merged[bv.Address] = ledger.Validator{
					Address:     bv.Address,
					PubKey:      append([]byte(nil), bv.PubKey...),
					VotingPower: bv.VotingPower,
				}
			}
			for _, addr := range ncrypto.SortedAddressKeys(validatorStakes) {
				stake := validatorStakes[addr]
				if stake == 0 {
					continue
				}
				merged[addr] = ledger.Validator{
					Address:     addr,
					PubKey:      append([]byte(nil), validatorPubKeys[addr]...),
					VotingPower: stake,
				}
			}
			vals := make([]ledger.Validator, 0, len(merged))
			for _, addr := range ncrypto.SortedAddressKeys(merged) {
				vals = append(vals, merged[addr])
			}
			eff, err = ledger.NewValidatorSet(vals)
			if err != nil {
				return nil, fmt.Errorf("validator_set_chain_proof[%d] rebuild validator set: %w", i, err)
			}
		}
		curVS = nextVS
		nextVS = eff.WithPrioritiesFrom(curVS).CopyIncrementProposerPriority(1)
		prevHash = stepHash
	}

	if prevHash != finalizedHdr.Hash() {
		return nil, fmt.Errorf("validator_set_chain_proof final hash %s != finalized_block_hash %s", prevHash.Short(), finalizedHdr.Hash().Short())
	}
	if !commitAnchored {
		return nil, fmt.Errorf("commit_block_height %d not anchored in validator_set_chain_proof (1..%d)", commitHeight, finalizedHdr.Height)
	}
	if !revealAnchored {
		return nil, fmt.Errorf("reveal_block_height %d not anchored in validator_set_chain_proof (1..%d)", revealHeight, finalizedHdr.Height)
	}
	return valSetHistory[finalizedHdr.Height], nil
}

// reorderFlagsFirst allows callers to invoke either:
//
//	noegesis-verify-proof noegesis_proof.json -genesis-file genesis.json
//
// or:
//
//	noegesis-verify-proof -genesis-file genesis.json noegesis_proof.json
func reorderFlagsFirst(args []string) []string {
	valueFlags := map[string]bool{
		"-proof":                true,
		"--proof":               true,
		"-genesis-file":         true,
		"--genesis-file":        true,
		"-bft-committee":        true,
		"--bft-committee":       true,
		"-bft-committee-seeds":  true,
		"--bft-committee-seeds": true,
		"-brain":                true,
		"--brain":               true,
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

	// 3. Verify ML-DSA-65 signatures and index-bound TxRoot Merkle inclusion
	// proofs on commit_tx and reveal_tx (when bundled).
	var (
		commitTx, revealTx               *ledger.Tx
		commitBlkHeight, revealBlkHeight uint64
		commitBlkHash, revealBlkHash     ncrypto.Hash
	)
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

		if strings.TrimSpace(pf.CommitBlockHeaderHex) == "" || pf.CommitTxProof == nil {
			fmt.Fprintf(stderr, "VERIFY FAILED: commit_tx_base64 requires commit_block_header_hex and commit_tx_proof (SPEC-003 §5.3)\n")
			return 1
		}
		commitHdr, err := decodeBlockHeaderHex(pf.CommitBlockHeaderHex)
		if err != nil {
			fmt.Fprintf(stderr, "VERIFY FAILED: commit_block_header_hex: %v\n", err)
			return 1
		}
		if pf.CommitBlockHeight == 0 || commitHdr.Height != pf.CommitBlockHeight {
			fmt.Fprintf(stderr, "VERIFY FAILED: commit block header height %d != commit_block_height %d\n", commitHdr.Height, pf.CommitBlockHeight)
			return 1
		}
		wantCommitBlkHash, err := parseHashHex(pf.CommitBlockHash, "commit_block_hash")
		if err != nil {
			fmt.Fprintf(stderr, "VERIFY FAILED: %v\n", err)
			return 1
		}
		if commitHdr.Hash() != wantCommitBlkHash {
			fmt.Fprintf(stderr, "VERIFY FAILED: commit block header hash %s != commit_block_hash %s\n", commitHdr.Hash().Hex(), wantCommitBlkHash.Hex())
			return 1
		}
		commitMP, err := parseMerkleProof(pf.CommitTxProof, "commit_tx_proof")
		if err != nil {
			fmt.Fprintf(stderr, "VERIFY FAILED: %v\n", err)
			return 1
		}
		if !ncrypto.VerifyMerkleProofAt(commitHdr.TxRoot, commitTx.ID(), commitMP.Index, int(commitHdr.TxCount), commitMP) {
			fmt.Fprintf(stderr, "VERIFY FAILED: commit_tx_proof does not verify against commit block Header.TxRoot (tx_count=%d)\n", commitHdr.TxCount)
			return 1
		}
		commitBlkHeight = commitHdr.Height
		commitBlkHash = commitHdr.Hash()
		report.CommitTxIncluded = true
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

		if strings.TrimSpace(pf.RevealBlockHeaderHex) == "" || pf.RevealTxProof == nil {
			fmt.Fprintf(stderr, "VERIFY FAILED: reveal_tx_base64 requires reveal_block_header_hex and reveal_tx_proof (SPEC-003 §5.3)\n")
			return 1
		}
		revealHdr, err := decodeBlockHeaderHex(pf.RevealBlockHeaderHex)
		if err != nil {
			fmt.Fprintf(stderr, "VERIFY FAILED: reveal_block_header_hex: %v\n", err)
			return 1
		}
		if pf.RevealBlockHeight == 0 || revealHdr.Height != pf.RevealBlockHeight {
			fmt.Fprintf(stderr, "VERIFY FAILED: reveal block header height %d != reveal_block_height %d\n", revealHdr.Height, pf.RevealBlockHeight)
			return 1
		}
		wantRevealBlkHash, err := parseHashHex(pf.RevealBlockHash, "reveal_block_hash")
		if err != nil {
			fmt.Fprintf(stderr, "VERIFY FAILED: %v\n", err)
			return 1
		}
		if revealHdr.Hash() != wantRevealBlkHash {
			fmt.Fprintf(stderr, "VERIFY FAILED: reveal block header hash %s != reveal_block_hash %s\n", revealHdr.Hash().Hex(), wantRevealBlkHash.Hex())
			return 1
		}
		revealMP, err := parseMerkleProof(pf.RevealTxProof, "reveal_tx_proof")
		if err != nil {
			fmt.Fprintf(stderr, "VERIFY FAILED: %v\n", err)
			return 1
		}
		if !ncrypto.VerifyMerkleProofAt(revealHdr.TxRoot, revealTx.ID(), revealMP.Index, int(revealHdr.TxCount), revealMP) {
			fmt.Fprintf(stderr, "VERIFY FAILED: reveal_tx_proof does not verify against reveal block Header.TxRoot (tx_count=%d)\n", revealHdr.TxCount)
			return 1
		}
		revealBlkHeight = revealHdr.Height
		revealBlkHash = revealHdr.Hash()
		report.RevealTxIncluded = true
	}
	if commitTx != nil && revealTx != nil {
		if commitBlkHeight >= revealBlkHeight || revealBlkHeight > hdr.Height {
			fmt.Fprintf(stderr, "VERIFY FAILED: invalid commit/reveal/finalized block ordering (%d / %d / %d)\n", commitBlkHeight, revealBlkHeight, hdr.Height)
			return 1
		}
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

	// 4. Load trusted genesis & validator committee. If BOTH -genesis-file (with
	//    GenesisCommittee) AND -bft-committee / -bft-committee-seeds are supplied,
	//    any disagreement MUST error immediately (never silently override, P1 #6).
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
		if vs != nil && parsedVS.Hash() != vs.Hash() {
			fmt.Fprintf(stderr, "VERIFY FAILED: -bft-committee (%s) disagrees with genesis.json committee (%s); refusing silent override\n", parsedVS.Hash().Short(), vs.Hash().Short())
			return 1
		}
		if vs == nil {
			vs = parsedVS
			report.CommitteeSource = "bft_committee_file"
		}
	}
	if strings.TrimSpace(*committeeSeedsCSV) != "" {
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
		if vs != nil && parsedVS.Hash() != vs.Hash() {
			fmt.Fprintf(stderr, "VERIFY FAILED: -bft-committee-seeds (%s) disagrees with configured committee (%s); refusing silent override\n", parsedVS.Hash().Short(), vs.Hash().Short())
			return 1
		}
		if vs == nil {
			vs = parsedVS
			report.CommitteeSource = "demo_committee_seeds"
		}
	}

	// 5. Verify MANDATORY validator-set transition chain (CometBFT light client)
	//    and finalized BFT QC.
	if pf.FinalizedQC == nil {
		if len(pf.ValidatorSetChainProof) > 0 {
			fmt.Fprintln(stderr, "VERIFY FAILED: validator_set_chain_proof present but finalized_qc is null")
			return 1
		}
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
		mode := strings.TrimSpace(pf.CommitteeMode)
		if mode != "static" && mode != "dynamic" {
			fmt.Fprintf(stderr, "VERIFY FAILED: finalized_qc requires explicit committee_mode (\"static\" or \"dynamic\"), got %q\n", pf.CommitteeMode)
			return 1
		}
		report.CommitteeMode = mode
		vsAtFinal := vs
		if hdr.Height > 0 {
			if len(pf.ValidatorSetChainProof) == 0 {
				fmt.Fprintf(stderr, "VERIFY FAILED: finalized_qc at height #%d requires mandatory validator_set_chain_proof covering heights 1..%d (SPEC-003 §5.3)\n", hdr.Height, hdr.Height)
				return 1
			}
			derivedVS, err := verifyValidatorSetChainProof(
				vs,
				mode,
				genesisHash,
				pf.ValidatorSetChainProof,
				hdr,
				commitTx != nil,
				commitBlkHeight,
				commitBlkHash,
				revealTx != nil,
				revealBlkHeight,
				revealBlkHash,
			)
			if err != nil {
				fmt.Fprintf(stderr, "VERIFY FAILED: %v\n", err)
				return 1
			}
			vsAtFinal = derivedVS
			report.ChainProofVerified = true
			report.ChainStepsVerified = len(pf.ValidatorSetChainProof)
		}
		qc, err := parseQC(pf.FinalizedQC, "finalized_qc")
		if err != nil {
			fmt.Fprintf(stderr, "VERIFY FAILED: %v\n", err)
			return 1
		}
		if err := ledger.VerifyQuorumCertificate(vsAtFinal, genesisHash, hdr, qc); err != nil {
			fmt.Fprintf(stderr, "VERIFY FAILED: finalized_qc ML-DSA-65 quorum verification failed: %v\n", err)
			return 1
		}
		report.QCVerified = true
		report.QCVoteCount = len(qc.Votes)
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
	fmt.Fprintf(stdout, "  Commit/Rev  : commit_sig=%v (txroot=%v), reveal_sig=%v (txroot=%v), pre_cutoff_binding=%v\n",
		report.CommitTxVerified, report.CommitTxIncluded, report.RevealTxVerified, report.RevealTxIncluded, report.BindingVerified)
	if report.ChainProofVerified {
		fmt.Fprintf(stdout, "  Chain Proof : VERIFIED (heights 1..#%d, genesis-to-final validator set transitions)\n", report.ChainStepsVerified)
	}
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
