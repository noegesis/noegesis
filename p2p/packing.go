package p2p

import (
	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

const proposalVoteBytes = ncrypto.SignatureSize + 128

// ProposalBlockLimit reserves the larger envelope (a signed proposal with
// POL) and a full committee of votes, following CometBFT MaxDataBytes.
// Both QC and POL use CommitVote. A 32-byte address costs at most 64 gob
// data bytes. The other 64 cover field tags, lengths and the terminator.
// The fixed envelope includes the frame tag, keys, signature and 1 KiB for
// metadata, plus 4 KiB of conservative framing/metadata safety slack (gob type
// IDs themselves are fixed deterministically in p2p/wire.go init()).
func ProposalBlockLimit(validators int) int {
	const envelope = 1 + ncrypto.PublicKeySize + ncrypto.SignatureSize + 1024
	const usable = MaxFrameBytes - envelope - 4096
	if validators < 0 || validators > usable/proposalVoteBytes {
		return 0
	}
	return usable - validators*proposalVoteBytes
}

// CheckProducedBlockSize gates the unsigned-by-committee body, then checks
// the actual sync record too when a local signer already attached a QC.
func CheckProducedBlockSize(blk *ledger.Block, validators int) error {
	if blk == nil || blk.QC == nil {
		_, err := checkBlockLimit(blk, ProposalBlockLimit(validators))
		return err
	}
	body := *blk
	body.QC = nil
	if _, err := checkBlockLimit(&body, ProposalBlockLimit(validators)); err != nil {
		return err
	}
	_, err := CheckEncodedBlockSize(blk)
	return err
}

// WirePackingPolicy prices each signed transaction as a standalone wire
// message. Its gob schema is shared inside a block, so this is conservative.
type WirePackingPolicy struct{}

func (WirePackingPolicy) TxBytes(tx *ledger.Tx) (int, error) {
	raw, err := EncodeTx(tx)
	return len(raw), err
}

func (WirePackingPolicy) TxBudget(validators int, exam *ledger.BlockExamPayload, evidence []*ledger.EquivocationEvidence) (int, error) {
	// Measure the actual exam and candidate evidence. The header's final roots,
	// counters and tx slice length can grow after selection. Reserve 1 KiB.
	raw, err := EncodeBlock(&ledger.Block{ExamPayload: exam, Evidence: evidence,
		ProposerPubKey: make([]byte, ncrypto.PublicKeySize), ProposerSig: make([]byte, ncrypto.SignatureSize)})
	if err != nil {
		return 0, err
	}
	return max(0, ProposalBlockLimit(validators)-len(raw)-1024), nil
}
