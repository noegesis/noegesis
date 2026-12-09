package protocol

import (
	"encoding/binary"
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

const (
	DomainGenesisTicket = "noegesis/v0/genesis-pow-ticket"

	// GenesisBootstrapThresholdNoets is the circulating supply threshold below
	// which the protocol uses base genesis PoW difficulty. Once circulation
	// reaches this threshold, free-entry micro-PoW slots remain permanently open
	// (so 0-NOE researchers are never locked out) under a strictly bounded
	// per-epoch cap and an elevated exponential difficulty ramp.
	GenesisBootstrapThresholdNoets uint64 = 1_000 * NoetsPerNOE

	// MaxFreeEntrySlotsPerEpoch hard-caps zero-NOE-bond admissions per epoch
	// so Sybil spammers can never DoS validators, while guaranteeing every
	// 0-NOE outsider permanent censorship-resistant entry with zero L1 sponsors.
	MaxFreeEntrySlotsPerEpoch = 8

	// PostGenesisFreeDifficultyStep adds extra leading-zero PoW bits once
	// circulating NOE exists, encouraging NOE bonds while keeping 0-NOE entry open.
	PostGenesisFreeDifficultyStep uint8 = 2
)

const (
	ErrBootstrapClosed       = ncrypto.SentinelError("protocol: genesis bootstrap window closed (use NOE bond)")
	ErrFreeSlotsExhausted    = ncrypto.SentinelError("protocol: epoch free-entry slots exhausted (wait for next epoch or post NOE bond)")
	ErrInvalidGenesisTicket  = ncrypto.SentinelError("protocol: invalid genesis micro-PoW anti-spam ticket")
	ErrGenesisTicketMismatch = ncrypto.SentinelError("protocol: genesis ticket does not match commitment payload")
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

// RequiredFreeEntryDifficulty returns the exact SHA-256 leading-zero bit
// target and remaining zero-NOE-bond slots for the next free-entry admission
// in this epoch, reading base difficulty, circulating-supply threshold, and
// post-genesis step strictly from e.policy (Round-7 P1 #7). Difficulty scales
// exponentially (+1 bit = 2x work per slot consumed in the same epoch) and
// hard-caps at e.policy.MaxFreeEntrySlots.
func (e *EpochEngine) RequiredFreeEntryDifficulty() (reqBits uint8, remaining int, err error) {
	if e.freeSlotsUsed >= e.policy.MaxFreeEntrySlots {
		return 0, 0, ErrFreeSlotsExhausted
	}
	if e.policy.BootstrapDifficultyBits == 0 {
		return 0, 0, ErrInvalidGenesisTicket
	}
	total := uint16(e.policy.BootstrapDifficultyBits) + uint16(e.freeSlotsUsed)
	if e.ledger.CirculatingSupply() >= e.policy.GenesisBootstrapThresholdNoets {
		total += uint16(e.policy.PostGenesisFreeDifficultyStep)
	}
	if total > 255 {
		total = 255
	}
	return uint8(total), e.policy.MaxFreeEntrySlots - e.freeSlotsUsed, nil
}

// SubmitBootstrapCommitment admits a zero-NOE-bond commitment gated by a
// verified CPU micro-PoW anti-Sybil ticket under the per-epoch bounded
// adaptive-difficulty free-entry quota committed in e.policy (Round-7 P1 #7).
func (e *EpochEngine) SubmitBootstrapCommitment(sc *ncrypto.SignedCommitment, ticket GenesisTicket) error {
	if e.stage != StageCommit {
		return fmt.Errorf("%w: got %s, want %s", ErrWrongStage, e.stage, StageCommit)
	}
	reqBits, _, err := e.RequiredFreeEntryDifficulty()
	if err != nil {
		return err
	}
	if err := ncrypto.VerifySignedCommitment(sc); err != nil {
		return err
	}
	if sc.Epoch != e.epoch {
		return ErrEpochMismatch
	}
	if sc.Tier != e.policy.Tier.TierID {
		return ErrTierMismatch
	}
	if _, exists := e.candidates[sc.MinerAddr]; exists {
		return ErrDuplicateCommitment
	}
	if ticket.MinerAddr != sc.MinerAddr || ticket.Epoch != sc.Epoch || ticket.Tier != sc.Tier || ticket.CommitHash != sc.Commitment {
		return ErrGenesisTicketMismatch
	}
	if !VerifyGenesisTicket(ticket, reqBits) {
		return ErrInvalidGenesisTicket
	}
	if sc.Bond > 0 {
		if err := e.ledger.LockBond(sc.MinerAddr, sc.Bond); err != nil {
			return err
		}
	}
	scCopy := cloneSignedCommitment(sc)
	e.candidates[scCopy.MinerAddr] = &CandidateRecord{
		Commitment: scCopy,
		Status:     StatusCommitted,
	}
	e.candidateOrder = append(e.candidateOrder, sc.MinerAddr)
	e.freeSlotsUsed++
	return nil
}
