package ledger

import (
	"encoding/binary"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

// MaxBlockTimestampStepSeconds caps how far a block's TimestampUnix may advance
// beyond its parent's TimestampUnix (2 hours), preventing single-block clock-jump
// attacks without using wall-clock time.Now() inside consensus (Phase A3 / SPEC-003 §3.5).
const MaxBlockTimestampStepSeconds int64 = 7_200

// ValidateBlockTimestamp enforces consensus timestamp rules without wall clock:
//   - When parentTs == 0 (block #1 after genesis): blockTs MUST be > 0.
//   - When parentTs > 0 (height >= 2): parentTs < blockTs <= parentTs + MaxBlockTimestampStepSeconds.
func ValidateBlockTimestamp(parentTs, blockTs int64) error {
	if parentTs == 0 {
		if blockTs <= 0 {
			return ErrInvalidTimestamp
		}
		return nil
	}
	if blockTs <= parentTs || blockTs > parentTs+MaxBlockTimestampStepSeconds {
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
}

// DefaultTestnetSchedule returns a compact 10-block epoch clock for rapid local verification.
func DefaultTestnetSchedule() EpochSchedule {
	return EpochSchedule{
		CommitBlocks:      3, // H_start..H_start+2
		FutureDelayBlocks: 2, // H_exam = H_commit + 2
		RevealBlocks:      3, // H_reveal = H_exam + 3
		ChallengeBlocks:   2, // H_final = H_reveal + 2
	}
}

// DefaultMainnetSchedule returns a 7-day (10,080-block @ 60s/block) production
// epoch clock matching WHITEPAPER.md (4d Commit, 1d Future Reality delay,
// 1d Reveal & DAS, 1d Bisection Challenge).
func DefaultMainnetSchedule() EpochSchedule {
	return EpochSchedule{
		CommitBlocks:      5_760, // 4 days
		FutureDelayBlocks: 1_440, // 1 day post-cutoff confirmation delay
		RevealBlocks:      1_440, // 1 day reveal & DAS audit window
		ChallengeBlocks:   1_440, // 1 day interactive bisection challenge window
	}
}

// Validate checks that every epoch phase has positive block duration.
func (s EpochSchedule) Validate() error {
	if s.CommitBlocks == 0 || s.FutureDelayBlocks == 0 || s.RevealBlocks == 0 || s.ChallengeBlocks == 0 {
		return ErrInvalidEpochSchedule
	}
	return nil
}

// EpochDuration returns the total number of fast-layer blocks in one epoch.
func (s EpochSchedule) EpochDuration() uint64 {
	return s.CommitBlocks + s.FutureDelayBlocks + s.RevealBlocks + s.ChallengeBlocks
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

// BlockHeader commits to chain history, fast-layer transactions, post-quantum
// state root, the active global open-source intelligence baseline, the canonical
// 32-byte ExamRoot locked at H_exam, and the BFT consensus round (0 = primary
// proposer; >0 = view-change backup proposer).
type BlockHeader struct {
	Height             uint64
	PrevHash           ncrypto.Hash
	Epoch              uint64
	TimestampUnix      int64
	TxRoot             ncrypto.Hash
	StateRoot          ncrypto.Hash
	BaselineArchHash   ncrypto.Hash
	BaselineWeightRoot ncrypto.Hash
	ExamRoot           ncrypto.Hash // Zero during [0, H_exam]; canonical ExamRoot during [H_exam+1, H_final]
	Round              uint32       // 0 = primary scheduled proposer; >0 = view-change backup round
	Proposer           ncrypto.Address
}

// Encode serializes the BlockHeader into its canonical byte representation.
// ExamRoot (32 B) is appended when non-zero, and Round (0xFF || be32(Round), 5 B)
// is appended when > 0, keeping Genesis (Height 0) and Round-0 headers bit-identical
// while ensuring unambiguous prefix-free encoding across all four combinations.
func (h BlockHeader) Encode() []byte {
	buf := make([]byte, 0, 8+32+8+8+32+32+32+32+32+32+5)
	buf = binary.BigEndian.AppendUint64(buf, h.Height)
	buf = append(buf, h.PrevHash[:]...)
	buf = binary.BigEndian.AppendUint64(buf, h.Epoch)
	buf = binary.BigEndian.AppendUint64(buf, uint64(h.TimestampUnix))
	buf = append(buf, h.TxRoot[:]...)
	buf = append(buf, h.StateRoot[:]...)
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

// Hash computes SHA256("noegesis/v0/block-header" || 0x00 || canonical_header).
func (h BlockHeader) Hash() ncrypto.Hash {
	return ncrypto.DomainHash(DomainBlockHeader, h.Encode())
}

// Block is a signed Fast Layer block anchoring transactions, state transitions,
// and an optional 2/3+ post-quantum BFT QuorumCertificate for committee finality.
type Block struct {
	Header         BlockHeader
	Txs            []*Tx
	ProposerPubKey []byte
	ProposerSig    []byte
	QC             *QuorumCertificate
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
