// Command noegesis-verify-proof verifies Wire v11 proofs against local trust anchors.
package main

import (
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/node"
)

type qcVoteJSON = node.ProofVote
type qcJSON = node.ProofQC
type merkleProofJSON = node.ProofMerkle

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

// reorderFlagsFirst allows callers to invoke either:
//
//	noegesis-verify-proof noegesis_proof.json -genesis-file genesis.json
//
// or:
//
//	noegesis-verify-proof -genesis-file genesis.json noegesis_proof.json
func reorderFlagsFirst(args []string) []string {
	valueFlags := map[string]bool{
		"-trusted-checkpoint-height":  true,
		"--trusted-checkpoint-height": true,
		"-trusted-checkpoint-hash":    true,
		"--trusted-checkpoint-hash":   true,
		"-trusting-period-sec":        true,
		"--trusting-period-sec":       true,
		"-network-id":                 true,
		"--network-id":                true,
		"-proof":                      true,
		"--proof":                     true,
		"-genesis-file":               true,
		"--genesis-file":              true,
		"-genesis-hash":               true,
		"--genesis-hash":              true,
		"-bft-committee":              true,
		"--bft-committee":             true,
		"-bft-committee-seeds":        true,
		"--bft-committee-seeds":       true,
		"-brain":                      true,
		"--brain":                     true,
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
	if len(args) > 0 && args[0] == "--wire-v11" {
		args = args[1:]
	}
	return runV11(args, stdout, stderr)
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
