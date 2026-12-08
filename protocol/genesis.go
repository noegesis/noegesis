package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

const (
	DomainGenesisTicket = "noegesis/v0/genesis-pow-ticket"

	// GenesisBootstrapThresholdNoets is the circulating supply threshold below
	// which the protocol allows zero-premine micro-PoW tickets in place of NOE
	// bonds. Once initial NOE has been minted into circulation, micro-PoW
	// tickets permanently retire and standard NOE staking takes over.
	GenesisBootstrapThresholdNoets uint64 = 1_000 * NoetsPerNOE
)

var (
	ErrBootstrapClosed       = errors.New("protocol: genesis bootstrap window closed (use NOE bond)")
	ErrInvalidGenesisTicket  = errors.New("protocol: invalid genesis micro-PoW anti-spam ticket")
	ErrGenesisTicketMismatch = errors.New("protocol: genesis ticket does not match commitment payload")
)

// GenesisTicket is a lightweight CPU-solvable SHA-256 anti-Sybil ticket that
// allows User #1 to submit a blind commitment at Epoch 1 when total circulating
// NOE supply is strictly 0 (zero premine, zero founder allocation, fair launch).
type GenesisTicket struct {
	MinerAddr  ncrypto.Address
	Epoch      uint64
	Tier       uint32
	CommitHash ncrypto.Hash
	PowNonce   uint64
}

// Hash computes the domain-separated SHA-256 digest of a GenesisTicket.
func (t GenesisTicket) Hash() ncrypto.Hash {
	buf := make([]byte, 0, 32+8+4+32+8)
	buf = append(buf, t.MinerAddr[:]...)
	buf = binary.BigEndian.AppendUint64(buf, t.Epoch)
	buf = binary.BigEndian.AppendUint32(buf, t.Tier)
	buf = append(buf, t.CommitHash[:]...)
	buf = binary.BigEndian.AppendUint64(buf, t.PowNonce)
	return ncrypto.DomainHash(DomainGenesisTicket, buf)
}

// HasLeadingZeroBits checks whether hash h starts with at least bits zero bits.
func HasLeadingZeroBits(h ncrypto.Hash, bits uint8) bool {
	fullBytes := int(bits / 8)
	remBits := bits % 8
	for i := 0; i < fullBytes; i++ {
		if h[i] != 0 {
			return false
		}
	}
	if remBits > 0 && fullBytes < len(h) {
		mask := byte(0xFF << (8 - remBits))
		if h[fullBytes]&mask != 0 {
			return false
		}
	}
	return true
}

// MineGenesisTicket searches deterministically for a PowNonce satisfying difficultyBits.
func MineGenesisTicket(miner ncrypto.Address, epoch uint64, tier uint32, commitHash ncrypto.Hash, difficultyBits uint8) GenesisTicket {
	t := GenesisTicket{
		MinerAddr:  miner,
		Epoch:      epoch,
		Tier:       tier,
		CommitHash: commitHash,
	}
	for {
		if HasLeadingZeroBits(t.Hash(), difficultyBits) {
			return t
		}
		t.PowNonce++
	}
}

// VerifyGenesisTicket validates that t meets difficultyBits.
func VerifyGenesisTicket(t GenesisTicket, difficultyBits uint8) bool {
	if difficultyBits == 0 {
		return false
	}
	return HasLeadingZeroBits(t.Hash(), difficultyBits)
}

// SubmitBootstrapCommitment admits a zero-NOE-bond commitment during the
// zero-premine Genesis bootstrap phase (CirculatingSupply < GenesisBootstrapThresholdNoets)
// gated by a verified CPU micro-PoW anti-Sybil ticket.
func (e *EpochEngine) SubmitBootstrapCommitment(sc *ncrypto.SignedCommitment, ticket GenesisTicket, difficultyBits uint8) error {
	if e.Stage != StageCommit {
		return fmt.Errorf("%w: got %s, want %s", ErrWrongStage, e.Stage, StageCommit)
	}
	if e.Ledger.CirculatingSupply() >= GenesisBootstrapThresholdNoets {
		return ErrBootstrapClosed
	}
	if err := ncrypto.VerifySignedCommitment(sc); err != nil {
		return err
	}
	if sc.Epoch != e.Epoch {
		return ErrEpochMismatch
	}
	if sc.Tier != e.Policy.Tier.TierID {
		return ErrTierMismatch
	}
	if _, exists := e.Candidates[sc.MinerAddr]; exists {
		return ErrDuplicateCommitment
	}
	if ticket.MinerAddr != sc.MinerAddr || ticket.Epoch != sc.Epoch || ticket.Tier != sc.Tier || ticket.CommitHash != sc.Commitment {
		return ErrGenesisTicketMismatch
	}
	if !VerifyGenesisTicket(ticket, difficultyBits) {
		return ErrInvalidGenesisTicket
	}
	if sc.Bond > 0 {
		if err := e.Ledger.LockBond(sc.MinerAddr, sc.Bond); err != nil {
			return err
		}
	}
	e.Candidates[sc.MinerAddr] = &CandidateRecord{
		Commitment: sc,
		Status:     StatusCommitted,
	}
	e.CandidateOrder = append(e.CandidateOrder, sc.MinerAddr)
	return nil
}
