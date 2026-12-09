package protocol

import (
	"encoding/binary"
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

const (
	DomainBountySuite = "noegesis/v0/bounty-suite"
	DomainBountyTx    = "noegesis/v0/bounty-create"
	ContextBounty     = "noegesis/v0/ctx-bounty"

	ErrInvalidBounty       = ncrypto.SentinelError("protocol: invalid Layer 3 market bounty parameters")
	ErrBountyNotFound      = ncrypto.SentinelError("protocol: bounty ID not found")
	ErrBountyAlreadyClosed = ncrypto.SentinelError("protocol: bounty already settled or refunded")
	ErrBountySuiteMismatch = ncrypto.SentinelError("protocol: revealed test suite does not match pre-cutoff commitment")
	ErrBountyNotRevealed   = ncrypto.SentinelError("protocol: bounty test suite not yet revealed")
	ErrBountyNotExpired    = ncrypto.SentinelError("protocol: bounty has not reached expiry epoch")
	ErrBountyNotQualified  = ncrypto.SentinelError("protocol: no candidate satisfied bounty verification criteria")
)

// BountyMode selects the deterministic verification rule for a Layer 3 Market Bounty.
type BountyMode uint8

const (
	// BountyModeCompression rewards the lowest-loss brain achieving Loss_int64 <= MaxLossMicroNats.
	BountyModeCompression BountyMode = 1
	// BountyModeExactMatch rewards the lowest-gas brain whose pure-integer InferGreedy
	// output matches every (Prompt -> ExpectedOutput) functional test case bit-for-bit.
	// This allows humans & AI Agents to steer evolution beyond cross-entropy toward
	// exact math, code synthesis, planning, and algorithmic correctness.
	BountyModeExactMatch BountyMode = 2
)

// ExactMatchCase defines a single deterministic functional test (prompt -> exact tokens).
type ExactMatchCase struct {
	Prompt   []uint32
	Expected []uint32
}

// BountySuite is the hidden verification payload revealed strictly AFTER H_commit
// so zero candidates can memorize or leak Layer 3 bounty tasks in advance.
type BountySuite struct {
	Exam            *evalvm.Exam     // Used in BountyModeCompression
	ExactMatchCases []ExactMatchCase // Used in BountyModeExactMatch
}

// Hash computes the canonical domain-separated SHA-256 digest of a BountySuite.
func (s *BountySuite) Hash() ncrypto.Hash {
	if s == nil {
		return ncrypto.Hash{}
	}
	buf := make([]byte, 0, 128)
	if s.Exam != nil {
		eh := s.Exam.Hash()
		buf = append(buf, 1)
		buf = append(buf, eh[:]...)
	} else {
		buf = append(buf, 0)
	}
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(s.ExactMatchCases)))
	for _, tc := range s.ExactMatchCases {
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(tc.Prompt)))
		for _, tok := range tc.Prompt {
			buf = binary.BigEndian.AppendUint32(buf, tok)
		}
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(tc.Expected)))
		for _, tok := range tc.Expected {
			buf = binary.BigEndian.AppendUint32(buf, tok)
		}
	}
	return ncrypto.DomainHash(DomainBountySuite, buf)
}

// ComputeBountySuiteCommitment binds (sponsor, bountyID, suiteHash, nonce) before H_commit.
func ComputeBountySuiteCommitment(sponsor ncrypto.Address, bountyID uint64, suiteHash ncrypto.Hash, nonce [ncrypto.NonceSize]byte) ncrypto.Hash {
	var idBuf [8]byte
	binary.BigEndian.PutUint64(idBuf[:], bountyID)
	return ncrypto.DomainHash(DomainBountySuite, sponsor[:], idBuf[:], suiteHash[:], nonce[:])
}

// BountyStatus tracks a Layer 3 market bounty lifecycle.
type BountyStatus string

const (
	BountyOpen     BountyStatus = "OPEN_COMMITTED"
	BountyRevealed BountyStatus = "SUITE_REVEALED"
	BountyPaid     BountyStatus = "PAID"
	BountyRefunded BountyStatus = "REFUNDED"
)

// MarketBounty represents a NOE-funded, cryptographically committed Layer 3 exam bounty.
type MarketBounty struct {
	ID               uint64
	Title            string
	Sponsor          ncrypto.Address
	SponsorPubKey    []byte
	Tier             evalvm.TierLimits
	Mode             BountyMode
	RewardNoets      uint64
	MaxLossMicroNats int64 // Used when Mode == BountyModeCompression
	ExpiryEpoch      uint64
	SuiteCommitment  ncrypto.Hash
	Signature        []byte

	Status         BountyStatus
	Suite          *BountySuite
	Winner         *ncrypto.Address
	WinnerBrain    string
	WinnerLoss     int64
	WinnerGas      uint64
}

func (b *MarketBounty) signBytes() []byte {
	buf := make([]byte, 0, 160)
	buf = append(buf, []byte(DomainBountyTx)...)
	buf = append(buf, 0)
	buf = binary.BigEndian.AppendUint64(buf, b.ID)
	buf = append(buf, b.Sponsor[:]...)
	buf = binary.BigEndian.AppendUint32(buf, b.Tier.TierID)
	buf = append(buf, byte(b.Mode))
	buf = binary.BigEndian.AppendUint64(buf, b.RewardNoets)
	buf = binary.BigEndian.AppendUint64(buf, uint64(b.MaxLossMicroNats))
	buf = binary.BigEndian.AppendUint64(buf, b.ExpiryEpoch)
	buf = append(buf, b.SuiteCommitment[:]...)
	return buf
}

// SignMarketBounty constructs an ML-DSA-65 signed Layer 3 market bounty order.
func SignMarketBounty(
	sponsor *ncrypto.KeyPair,
	id uint64,
	title string,
	tier evalvm.TierLimits,
	mode BountyMode,
	rewardNoets uint64,
	maxLossMicroNats int64,
	expiryEpoch uint64,
	suiteCommitment ncrypto.Hash,
) (*MarketBounty, error) {
	if rewardNoets == 0 || expiryEpoch == 0 || suiteCommitment.IsZero() {
		return nil, ErrInvalidBounty
	}
	if mode != BountyModeCompression && mode != BountyModeExactMatch {
		return nil, ErrInvalidBounty
	}
	b := &MarketBounty{
		ID:               id,
		Title:            title,
		Sponsor:          sponsor.Address,
		SponsorPubKey:    sponsor.PublicKeyBytes(),
		Tier:             tier,
		Mode:             mode,
		RewardNoets:      rewardNoets,
		MaxLossMicroNats: maxLossMicroNats,
		ExpiryEpoch:      expiryEpoch,
		SuiteCommitment:  suiteCommitment,
		Status:           BountyOpen,
	}
	sig, err := sponsor.SignDeterministic(ContextBounty, b.signBytes())
	if err != nil {
		return nil, err
	}
	b.Signature = sig
	return b, nil
}

// VerifyBountySignature verifies the sponsor's post-quantum ML-DSA-65 signature.
func VerifyBountySignature(b *MarketBounty) error {
	if b == nil {
		return ErrInvalidBounty
	}
	if ncrypto.AddressFromPublicKey(b.SponsorPubKey) != b.Sponsor {
		return ncrypto.ErrAddressMismatch
	}
	return ncrypto.Verify(b.SponsorPubKey, ContextBounty, b.signBytes(), b.Signature)
}

// BountyCandidate is an open-source candidate brain competing for a Layer 3 bounty.
type BountyCandidate struct {
	Miner ncrypto.Address
	Brain *evalvm.Brain
}

// BountyMarket manages Layer 3 NOE-escrowed market bounties on top of a protocol.Ledger.
type BountyMarket struct {
	Ledger  *Ledger
	Bounties map[uint64]*MarketBounty
}

// NewBountyMarket initializes an empty Layer 3 bounty market backed by ledger.
func NewBountyMarket(ledger *Ledger) *BountyMarket {
	return &BountyMarket{
		Ledger:   ledger,
		Bounties: make(map[uint64]*MarketBounty),
	}
}

// PostBounty verifies the sponsor's ML-DSA-65 signature and escrows RewardNoets in Ledger.
func (m *BountyMarket) PostBounty(b *MarketBounty) error {
	if err := VerifyBountySignature(b); err != nil {
		return err
	}
	if _, exists := m.Bounties[b.ID]; exists {
		return fmt.Errorf("%w: duplicate bounty ID %d", ErrInvalidBounty, b.ID)
	}
	if err := m.Ledger.LockBond(b.Sponsor, b.RewardNoets); err != nil {
		return err
	}
	b.Status = BountyOpen
	m.Bounties[b.ID] = b
	return nil
}

// RevealBountySuite opens the sponsor's hidden test suite strictly after H_commit,
// verifying cryptographic equality with SuiteCommitment.
func (m *BountyMarket) RevealBountySuite(bountyID uint64, suite *BountySuite, nonce [ncrypto.NonceSize]byte) error {
	b, ok := m.Bounties[bountyID]
	if !ok {
		return ErrBountyNotFound
	}
	if b.Status != BountyOpen {
		return ErrBountyAlreadyClosed
	}
	if suite == nil {
		return ErrInvalidBounty
	}
	got := ComputeBountySuiteCommitment(b.Sponsor, b.ID, suite.Hash(), nonce)
	if got != b.SuiteCommitment {
		return ErrBountySuiteMismatch
	}
	b.Suite = suite
	b.Status = BountyRevealed
	return nil
}

// SettleBounty deterministically evaluates all open-source candidates against the
// revealed Layer 3 test suite inside SPEC-001/002 and atomically pays RewardNoets
// from escrow to the best qualifying miner.
func (m *BountyMarket) SettleBounty(bountyID uint64, candidates []BountyCandidate) (*MarketBounty, error) {
	b, ok := m.Bounties[bountyID]
	if !ok {
		return nil, ErrBountyNotFound
	}
	if b.Status == BountyPaid || b.Status == BountyRefunded {
		return nil, ErrBountyAlreadyClosed
	}
	if b.Status != BountyRevealed || b.Suite == nil {
		return nil, ErrBountyNotRevealed
	}

	var bestIdx = -1
	var bestLoss int64
	var bestGas uint64

	for i, cand := range candidates {
		if cand.Brain == nil {
			continue
		}
		gas, err := cand.Brain.Validate(b.Tier)
		if err != nil {
			continue
		}

		switch b.Mode {
		case BountyModeCompression:
			if b.Suite.Exam == nil || b.Suite.Exam.Steps() == 0 {
				return nil, ErrInvalidBounty
			}
			res, err := evalvm.Evaluate(cand.Brain, b.Suite.Exam, b.Tier)
			if err != nil || res.LossInt64 > b.MaxLossMicroNats {
				continue
			}
			if bestIdx == -1 || res.LossInt64 < bestLoss || (res.LossInt64 == bestLoss && gas < bestGas) {
				bestIdx = i
				bestLoss = res.LossInt64
				bestGas = gas
			}

		case BountyModeExactMatch:
			if len(b.Suite.ExactMatchCases) == 0 {
				return nil, ErrInvalidBounty
			}
			allPass := true
			var totalLoss int64
			for _, tc := range b.Suite.ExactMatchCases {
				inf, err := evalvm.InferGreedy(cand.Brain, tc.Prompt, len(tc.Expected), 1, b.Tier)
				if err != nil || len(inf.GeneratedTokens) != len(tc.Expected) {
					allPass = false
					break
				}
				for j := range tc.Expected {
					if inf.GeneratedTokens[j] != tc.Expected[j] {
						allPass = false
						break
					}
				}
				if !allPass {
					break
				}
				totalLoss += inf.PromptLossMicroNats
			}
			if !allPass {
				continue
			}
			avgLoss := totalLoss / int64(len(b.Suite.ExactMatchCases))
			// Among functionally exact solvers, prefer lowest inference gas (most efficient brain), then lowest loss
			if bestIdx == -1 || gas < bestGas || (gas == bestGas && avgLoss < bestLoss) {
				bestIdx = i
				bestLoss = avgLoss
				bestGas = gas
			}
		}
	}

	if bestIdx == -1 {
		return nil, ErrBountyNotQualified
	}

	winner := candidates[bestIdx]
	if err := m.Ledger.PayEscrow(b.Sponsor, winner.Miner, b.RewardNoets); err != nil {
		return nil, err
	}
	wAddr := winner.Miner
	b.Winner = &wAddr
	b.WinnerBrain = winner.Brain.Name
	b.WinnerLoss = bestLoss
	b.WinnerGas = bestGas
	b.Status = BountyPaid
	return b, nil
}

// RefundExpiredBounty returns 100% of escrowed NOE to the sponsor if no candidate
// solved the bounty before ExpiryEpoch.
func (m *BountyMarket) RefundExpiredBounty(bountyID uint64, currentEpoch uint64) error {
	b, ok := m.Bounties[bountyID]
	if !ok {
		return ErrBountyNotFound
	}
	if b.Status == BountyPaid || b.Status == BountyRefunded {
		return ErrBountyAlreadyClosed
	}
	if currentEpoch < b.ExpiryEpoch {
		return ErrBountyNotExpired
	}
	if err := m.Ledger.UnlockBond(b.Sponsor, b.RewardNoets); err != nil {
		return err
	}
	b.Status = BountyRefunded
	return nil
}
