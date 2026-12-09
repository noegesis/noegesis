package ledger

import (
	"encoding/binary"
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/protocol"
)

// MaxBlockExamBytes caps the combined byte size (4 bytes per uint32 token) of
// CanaryTokens + FullTokens embedded in the H_exam+1 block body (Phase A2 / SPEC-003 §4.4).
const MaxBlockExamBytes = 256 * 1024

// BlockExamPayload carries the canonical Canary & Full exam token streams inside
// the block at height H_exam+1 (Phase A2 interim rule; superseded in Phase B by
// SPEC-004 on-chain TxExamData derivation). Consensus verifies that
// CanonicalExamRoot(epoch, blockhash(H_exam)) == Header.ExamRoot with zero I/O.
type BlockExamPayload struct {
	Name         string
	CanaryTokens []uint32
	FullTokens   []uint32
}

// Validate enforces structural and size bounds on an embedded block exam payload.
func (p *BlockExamPayload) Validate() error {
	if p == nil || len(p.CanaryTokens) < 2 || len(p.FullTokens) < 2 {
		return ErrExamPayloadInvalid
	}
	totalBytes := uint64(len(p.CanaryTokens)+len(p.FullTokens)) * 4
	if totalBytes > MaxBlockExamBytes {
		return ErrExamPayloadInvalid
	}
	return nil
}

// CanaryExam constructs the evalvm.Exam for Canary Screening.
func (p *BlockExamPayload) CanaryExam() *evalvm.Exam {
	name := p.Name
	if name == "" {
		name = "block-exam"
	}
	toks := make([]uint32, len(p.CanaryTokens))
	copy(toks, p.CanaryTokens)
	return &evalvm.Exam{Name: name + "-canary", Tokens: toks}
}

// FullExam constructs the evalvm.Exam for full deterministic evaluation.
func (p *BlockExamPayload) FullExam() *evalvm.Exam {
	name := p.Name
	if name == "" {
		name = "block-exam"
	}
	toks := make([]uint32, len(p.FullTokens))
	copy(toks, p.FullTokens)
	return &evalvm.Exam{Name: name, Tokens: toks}
}

// CanonicalExamRoot computes the deterministic 32-byte consensus ExamRoot from
// (epoch, futureBlockHash = blockhash(H_exam), canary.Hash(), full.Hash()).
func (p *BlockExamPayload) CanonicalExamRoot(epoch uint64, futureBlockHash ncrypto.Hash) ncrypto.Hash {
	return protocol.ComputeCanonicalExamRoot(epoch, futureBlockHash, p.CanaryExam().Hash(), p.FullExam().Hash())
}

// ExamPayloadFromExams packages Canary and Full evalvm.Exams into a BlockExamPayload.
func ExamPayloadFromExams(name string, canary, full *evalvm.Exam) *BlockExamPayload {
	if canary == nil || full == nil {
		return nil
	}
	ct := make([]uint32, len(canary.Tokens))
	copy(ct, canary.Tokens)
	ft := make([]uint32, len(full.Tokens))
	copy(ft, full.Tokens)
	if name == "" {
		name = full.Name
	}
	return &BlockExamPayload{
		Name:         name,
		CanaryTokens: ct,
		FullTokens:   ft,
	}
}

// ValidateBlockTimestamp enforces consensus timestamp monotonicity without wall
// clock or an arbitrary forward-step cap (Wire v8: CometBFT PBTS in p2p/ bounds
// fresh proposal timestamps while deleting the legacy 7200s cap allows >2h
// outage recovery, SPEC-003 §3.5):
//   - When parentTs == 0 (block #1 after genesis): blockTs MUST be > 0.
//   - When parentTs > 0 (height >= 2): blockTs MUST be strictly > parentTs.
func ValidateBlockTimestamp(parentTs, blockTs int64) error {
	if parentTs == 0 {
		if blockTs <= 0 {
			return ErrInvalidTimestamp
		}
		return nil
	}
	if blockTs <= parentTs {
		return ErrInvalidTimestamp
	}
	return nil
}

// EpochSchedule maps Fast Layer block heights onto the seven Slow Layer epoch
// stages (WHITEPAPER.md section 4).
//
// For epoch e >= 1 starting at H_start = (e-1)*Duration + 1:
//   - [H_start, H_commit]       : Stage 1 Commit window
//   - (H_commit, H_exam]        : Stage 2 Future Reality confirmation delay k (exam seeded by blockhash(H_exam))
//   - (H_exam, H_reveal]        : Stage 3 Reveal window (Stages 4 & 5 run deterministically at H_reveal)
//   - (H_reveal, H_final]       : Stage 6 Bisection Challenge window (Stage 7 Ratchet & Mint runs at H_final)
type EpochSchedule struct {
	CommitBlocks      uint64
	FutureDelayBlocks uint64 // k > 0 confirmation delay after H_commit
	RevealBlocks      uint64
	ChallengeBlocks   uint64

	// Phase A9 (E6): Consensus-enforced minimum elapsed seconds between epoch
	// phase boundaries (derived strictly from BlockHeader.TimestampUnix, zero wall clock).
	MinCommitDurationSec    int64
	MinExamDurationSec      int64
	MinRevealDurationSec    int64
	MinChallengeDurationSec int64
}

// DefaultTestnetSchedule returns a compact 10-block epoch clock for rapid local verification.
func DefaultTestnetSchedule() EpochSchedule {
	return EpochSchedule{
		CommitBlocks:            3, // H_start..H_start+2
		FutureDelayBlocks:       2, // H_exam = H_commit + 2
		RevealBlocks:            3, // H_reveal = H_exam + 3
		ChallengeBlocks:         2, // H_final = H_reveal + 2
		MinCommitDurationSec:    2, // >= 1s/block across H_start..H_commit
		MinExamDurationSec:      2, // >= 1s/block across H_commit..H_exam
		MinRevealDurationSec:    3, // >= 1s/block across H_exam..H_reveal
		MinChallengeDurationSec: 2, // >= 1s/block across H_reveal..H_final
	}
}

// DefaultMainnetSchedule returns a 7-day (10,080-block @ 60s/block) production
// epoch clock matching WHITEPAPER.md (4d Commit, 1d Future Reality delay,
// 1d Reveal & DAS, 1d Bisection Challenge), with 50% minimum phase durations
// enforced in consensus (Phase A9 / E6 / SPEC-003 §3.5).
func DefaultMainnetSchedule() EpochSchedule {
	return EpochSchedule{
		CommitBlocks:            5_760,   // 4 days
		FutureDelayBlocks:       1_440,   // 1 day post-cutoff confirmation delay
		RevealBlocks:            1_440,   // 1 day reveal & DAS audit window
		ChallengeBlocks:         1_440,   // 1 day interactive bisection challenge window
		MinCommitDurationSec:    172_800, // 2 days minimum Commit duration
		MinExamDurationSec:      43_200,  // 12 hours minimum post-cutoff Future Reality window
		MinRevealDurationSec:    43_200,  // 12 hours minimum Reveal window
		MinChallengeDurationSec: 43_200,  // 12 hours minimum Challenge window
	}
}

// Validate checks that every epoch phase has positive block duration,
// non-negative time minimums, and at least one timestamp step for Commit when
// MinCommitDurationSec > 0.
func (s EpochSchedule) Validate() error {
	if s.CommitBlocks == 0 || s.FutureDelayBlocks == 0 || s.RevealBlocks == 0 || s.ChallengeBlocks == 0 {
		return ErrInvalidEpochSchedule
	}
	if s.MinCommitDurationSec < 0 || s.MinExamDurationSec < 0 || s.MinRevealDurationSec < 0 || s.MinChallengeDurationSec < 0 {
		return ErrInvalidEpochSchedule
	}
	if s.MinCommitDurationSec > 0 && s.CommitBlocks < 2 {
		return ErrInvalidEpochSchedule
	}
	return nil
}

// EpochDuration returns the total number of fast-layer blocks in one epoch.
func (s EpochSchedule) EpochDuration() uint64 {
	return s.CommitBlocks + s.FutureDelayBlocks + s.RevealBlocks + s.ChallengeBlocks
}

// ToPhaseDurations converts this EpochSchedule into the canonical protocol.PhaseDurations
// committed inside NichePolicy.PolicyHash (SPEC-003 §3.8).
func (s EpochSchedule) ToPhaseDurations() protocol.PhaseDurations {
	return protocol.PhaseDurations{
		CommitBlocks:            s.CommitBlocks,
		FutureDelayBlocks:       s.FutureDelayBlocks,
		RevealBlocks:            s.RevealBlocks,
		ChallengeBlocks:         s.ChallengeBlocks,
		MinCommitDurationSec:    s.MinCommitDurationSec,
		MinExamDurationSec:      s.MinExamDurationSec,
		MinRevealDurationSec:    s.MinRevealDurationSec,
		MinChallengeDurationSec: s.MinChallengeDurationSec,
	}
}

// Bounds returns exact consensus heights (H_start, H_commit, H_exam, H_reveal, H_final) for epoch >= 1.
func (s EpochSchedule) Bounds(epoch uint64) (hStart, hCommit, hExam, hReveal, hFinal uint64) {
	dur := s.EpochDuration()
	hStart = (epoch-1)*dur + 1
	hCommit = hStart + s.CommitBlocks - 1
	hExam = hCommit + s.FutureDelayBlocks
	hReveal = hExam + s.RevealBlocks
	hFinal = hReveal + s.ChallengeBlocks
	return
}

// BlockHeader commits to chain history, fast-layer transactions (TxRoot +
// exact TxCount for RFC 6962 Merkle proofs), post-quantum state root, CometBFT
// light-client validator-set hashes (ValidatorsHash = V_H.Hash() and
// NextValidatorsHash = V_{H+1}.Hash()), the active global open-source
// intelligence baseline, the canonical 32-byte ExamRoot locked at H_exam, and
// the BFT consensus round (0 = primary proposer; >0 = view-change backup).
type BlockHeader struct {
	Height             uint64
	PrevHash           ncrypto.Hash
	Epoch              uint64
	TimestampUnix      int64
	TxRoot             ncrypto.Hash
	TxCount            uint32
	EvidenceHash       ncrypto.Hash // ComputeEvidenceRoot(Block.Evidence) (Wire v9, SPEC-003 §5.3)
	StateRoot          ncrypto.Hash
	ValidatorsHash     ncrypto.Hash // Active committee V_H.Hash() (zero in non-BFT mode)
	NextValidatorsHash ncrypto.Hash // Next-block committee V_{H+1}.Hash() (zero in non-BFT mode)
	BaselineArchHash   ncrypto.Hash
	BaselineWeightRoot ncrypto.Hash
	ExamRoot           ncrypto.Hash // Zero during [0, H_exam]; canonical ExamRoot during [H_exam+1, H_final]
	Round              uint32       // 0 = primary scheduled proposer; >0 = view-change backup round
	Proposer           ncrypto.Address
}

// Encode serializes the Wire v9 BlockHeader into its canonical byte
// representation (SPEC-003 §5.3). ExamRoot (32 B) is appended when non-zero,
// and Round (0xFF || be32(Round), 5 B) is appended when > 0, giving exact
// canonical lengths 316, 321, 348, or 353 bytes.
func (h BlockHeader) Encode() []byte {
	buf := make([]byte, 0, 316+32+5)
	buf = binary.BigEndian.AppendUint64(buf, h.Height)
	buf = append(buf, h.PrevHash[:]...)
	buf = binary.BigEndian.AppendUint64(buf, h.Epoch)
	buf = binary.BigEndian.AppendUint64(buf, uint64(h.TimestampUnix))
	buf = append(buf, h.TxRoot[:]...)
	buf = binary.BigEndian.AppendUint32(buf, h.TxCount)
	buf = append(buf, h.EvidenceHash[:]...)
	buf = append(buf, h.StateRoot[:]...)
	buf = append(buf, h.ValidatorsHash[:]...)
	buf = append(buf, h.NextValidatorsHash[:]...)
	buf = append(buf, h.BaselineArchHash[:]...)
	buf = append(buf, h.BaselineWeightRoot[:]...)
	buf = append(buf, h.Proposer[:]...)
	if !h.ExamRoot.IsZero() {
		buf = append(buf, h.ExamRoot[:]...)
	}
	if h.Round > 0 {
		buf = append(buf, 0xFF)
		buf = binary.BigEndian.AppendUint32(buf, h.Round)
	}
	return buf
}

// DecodeBlockHeader decodes and strictly validates a canonical Wire v9
// BlockHeader byte slice produced by BlockHeader.Encode() (SPEC-003 §5.3).
func DecodeBlockHeader(raw []byte) (BlockHeader, error) {
	if len(raw) != 316 && len(raw) != 321 && len(raw) != 348 && len(raw) != 353 {
		return BlockHeader{}, fmt.Errorf("%w: unexpected canonical BlockHeader length %d (expected 316/321/348/353)", ErrInvalidBlock, len(raw))
	}
	var hdr BlockHeader
	hdr.Height = binary.BigEndian.Uint64(raw[0:8])
	copy(hdr.PrevHash[:], raw[8:40])
	hdr.Epoch = binary.BigEndian.Uint64(raw[40:48])
	hdr.TimestampUnix = int64(binary.BigEndian.Uint64(raw[48:56]))
	copy(hdr.TxRoot[:], raw[56:88])
	hdr.TxCount = binary.BigEndian.Uint32(raw[88:92])
	copy(hdr.EvidenceHash[:], raw[92:124])
	copy(hdr.StateRoot[:], raw[124:156])
	copy(hdr.ValidatorsHash[:], raw[156:188])
	copy(hdr.NextValidatorsHash[:], raw[188:220])
	copy(hdr.BaselineArchHash[:], raw[220:252])
	copy(hdr.BaselineWeightRoot[:], raw[252:284])
	copy(hdr.Proposer[:], raw[284:316])

	rest := raw[316:]
	if len(rest) == 32 || len(rest) == 37 {
		copy(hdr.ExamRoot[:], rest[0:32])
		if hdr.ExamRoot.IsZero() {
			return BlockHeader{}, fmt.Errorf("%w: non-canonical explicit zero ExamRoot", ErrInvalidBlock)
		}
		rest = rest[32:]
	}
	if len(rest) == 5 {
		if rest[0] != 0xFF {
			return BlockHeader{}, fmt.Errorf("%w: non-canonical round marker 0x%02x (expected 0xFF)", ErrInvalidBlock, rest[0])
		}
		hdr.Round = binary.BigEndian.Uint32(rest[1:5])
		if hdr.Round == 0 {
			return BlockHeader{}, fmt.Errorf("%w: non-canonical explicit zero Round", ErrInvalidBlock)
		}
		rest = rest[5:]
	}
	if len(rest) != 0 {
		return BlockHeader{}, fmt.Errorf("%w: unexpected trailing %d bytes in BlockHeader", ErrInvalidBlock, len(rest))
	}
	return hdr, nil
}

// Hash computes SHA256("noegesis/v0/block-header" || 0x00 || canonical_header).
func (h BlockHeader) Hash() ncrypto.Hash {
	return ncrypto.DomainHash(DomainBlockHeader, h.Encode())
}

// Block is a signed Fast Layer block anchoring transactions, independent
// CometBFT equivocation evidence, state transitions, and an optional 2/3+
// post-quantum BFT QuorumCertificate for committee finality.
type Block struct {
	Header         BlockHeader
	Txs            []*Tx
	Evidence       []*EquivocationEvidence // Independent CometBFT evidence list committed by Header.EvidenceHash
	ExamPayload    *BlockExamPayload       // Non-nil ONLY at height H_exam+1; hashed into Header.ExamRoot
	ProposerPubKey []byte
	ProposerSig    []byte
	QC             *QuorumCertificate
}

// Clone returns a deep copy of BlockExamPayload.
func (p *BlockExamPayload) Clone() *BlockExamPayload {
	if p == nil {
		return nil
	}
	cp := &BlockExamPayload{Name: p.Name}
	if p.CanaryTokens != nil {
		cp.CanaryTokens = append([]uint32(nil), p.CanaryTokens...)
	}
	if p.FullTokens != nil {
		cp.FullTokens = append([]uint32(nil), p.FullTokens...)
	}
	return cp
}

// Clone returns a deep copy of Block (including Txs, ExamPayload, keys/sigs, and QC)
// so external callers cannot mutate finalized chain blocks (Consensus Invariant #5).
func (b *Block) Clone() *Block {
	if b == nil {
		return nil
	}
	cp := *b
	if b.Txs != nil {
		cp.Txs = make([]*Tx, len(b.Txs))
		for i, tx := range b.Txs {
			cp.Txs[i] = tx.Clone()
		}
	}
	if b.Evidence != nil {
		cp.Evidence = make([]*EquivocationEvidence, len(b.Evidence))
		for i, ev := range b.Evidence {
			cp.Evidence[i] = ev.Clone()
		}
	}
	cp.ExamPayload = b.ExamPayload.Clone()
	if b.ProposerPubKey != nil {
		cp.ProposerPubKey = append([]byte(nil), b.ProposerPubKey...)
	}
	if b.ProposerSig != nil {
		cp.ProposerSig = append([]byte(nil), b.ProposerSig...)
	}
	if b.QC != nil {
		qc := *b.QC
		if b.QC.Votes != nil {
			qc.Votes = make([]CommitVote, len(b.QC.Votes))
			for i, v := range b.QC.Votes {
				vc := v
				if v.Signature != nil {
					vc.Signature = append([]byte(nil), v.Signature...)
				}
				qc.Votes[i] = vc
			}
		}
		cp.QC = &qc
	}
	return &cp
}

// Hash returns the canonical block hash (the header digest).
func (b *Block) Hash() ncrypto.Hash {
	return b.Header.Hash()
}

// ComputeTxRoot computes the binary SHA-256 Merkle root of block transactions.
func ComputeTxRoot(txs []*Tx) ncrypto.Hash {
	if len(txs) == 0 {
		return ncrypto.ComputeMerkleRoot(nil)
	}
	leaves := make([]ncrypto.Hash, len(txs))
	for i, tx := range txs {
		leaves[i] = tx.ID()
	}
	return ncrypto.ComputeMerkleRoot(leaves)
}
