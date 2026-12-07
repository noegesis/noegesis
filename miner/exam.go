// Package miner implements off-chain tooling for Noegesis miners and exam
// assemblers. Following Axiom 3 ("Unconstrained Training, Bit-Exact Verification"),
// off-chain training may freely use float64 optimization before quantizing the
// resulting executable brain into a canonical pure-integer SPEC-001 package.
package miner

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

const (
	// ByteVocabSize is the universal byte-level vocabulary (0..255).
	ByteVocabSize uint32 = 256
)

var (
	ErrCorpusTooSmall = errors.New("miner: corpus too small for requested exam length")
)

// ExamFromBytes converts a raw byte stream into a deterministic byte-level SPEC-001 Exam.
func ExamFromBytes(name string, data []byte) (*evalvm.Exam, error) {
	if len(data) < 2 {
		return nil, fmt.Errorf("%w: got %d bytes", ErrCorpusTooSmall, len(data))
	}
	tokens := make([]uint32, len(data))
	for i, b := range data {
		tokens[i] = uint32(b)
	}
	return &evalvm.Exam{
		Name:   name,
		Tokens: tokens,
	}, nil
}

// BuildPostCutoffExam deterministically extracts a Canary slice and a Full evaluation
// exam from a post-cutoff reality byte stream using futureBlockHash as unpredictable
// selection entropy (Axiom 2: Arrow of Time).
func BuildPostCutoffExam(
	name string,
	futureBlockHash ncrypto.Hash,
	corpus []byte,
	canaryTokens int,
	fullTokens int,
) (canary *evalvm.Exam, full *evalvm.Exam, err error) {
	if canaryTokens < 2 || fullTokens < canaryTokens {
		return nil, nil, fmt.Errorf("%w: invalid slice sizes canary=%d full=%d", ErrCorpusTooSmall, canaryTokens, fullTokens)
	}
	if len(corpus) < fullTokens {
		return nil, nil, fmt.Errorf("%w: corpus has %d bytes, need at least %d", ErrCorpusTooSmall, len(corpus), fullTokens)
	}

	// Derive deterministic starting offsets from futureBlockHash
	seedFull := ncrypto.DomainHash("noegesis/v0/exam-offset-full", futureBlockHash[:], []byte(name))
	seedCanary := ncrypto.DomainHash("noegesis/v0/exam-offset-canary", futureBlockHash[:], []byte(name))

	maxFullStart := uint64(len(corpus) - fullTokens)
	fullStart := uint64(0)
	if maxFullStart > 0 {
		fullStart = binary.BigEndian.Uint64(seedFull[0:8]) % (maxFullStart + 1)
	}
	fullSlice := corpus[fullStart : fullStart+uint64(fullTokens)]

	// Canary is a deterministic sub-window inside fullSlice
	maxCanaryStart := uint64(len(fullSlice) - canaryTokens)
	canaryStart := uint64(0)
	if maxCanaryStart > 0 {
		canaryStart = binary.BigEndian.Uint64(seedCanary[0:8]) % (maxCanaryStart + 1)
	}
	canarySlice := fullSlice[canaryStart : canaryStart+uint64(canaryTokens)]

	canary, err = ExamFromBytes(name+"-canary", canarySlice)
	if err != nil {
		return nil, nil, err
	}
	full, err = ExamFromBytes(name+"-full", fullSlice)
	if err != nil {
		return nil, nil, err
	}
	return canary, full, nil
}

// LoadFilesBytes reads and concatenates real files from disk with canonical newline separators.
func LoadFilesBytes(paths []string) ([]byte, error) {
	var out []byte
	for i, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("miner: read %s: %w", p, err)
		}
		if i > 0 {
			out = append(out, '\n')
		}
		out = append(out, b...)
	}
	return out, nil
}
