package ledger

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

const (
	DomainBFTVote       = "noegesis/v0/bft-vote"
	DomainBFTViewChange = "noegesis/v0/bft-view-change"
	DomainValSet        = "noegesis/v0/validator-set"
	ContextBFTCommit    = "noegesis/v0/sig/bft-commit"
	ContextBFTView      = "noegesis/v0/sig/bft-view-change"
)

var (
	ErrEmptyValidatorSet  = errors.New("ledger: validator set must be non-empty with positive power")
	ErrDuplicateValidator = errors.New("ledger: duplicate validator address")
	ErrMissingQC          = errors.New("ledger: BFT quorum certificate missing")
	ErrUnexpectedProposer = errors.New("ledger: block proposer does not match scheduled BFT proposer")
	ErrUnknownValidator   = errors.New("ledger: vote signed by non-validator address")
	ErrDuplicateVote      = errors.New("ledger: duplicate BFT vote from same validator")
	ErrInsufficientQuorum = errors.New("ledger: BFT commit signatures below 2/3+ quorum threshold")
)

// Validator represents one bonded member of the Fast Layer post-quantum BFT committee.
type Validator struct {
	Address     ncrypto.Address
	PubKey      []byte
	VotingPower uint64
}

// ValidatorSet is a canonical, address-sorted committee with deterministic
// proposer rotation and exact integer 2/3+ BFT quorum accounting.
type ValidatorSet struct {
	Validators []Validator
	TotalPower uint64
	byAddr     map[ncrypto.Address]Validator
}

// NewValidatorSet constructs a validated, canonically sorted ValidatorSet.
func NewValidatorSet(vals []Validator) (*ValidatorSet, error) {
	if len(vals) == 0 {
		return nil, ErrEmptyValidatorSet
	}
	cp := make([]Validator, len(vals))
	copy(cp, vals)
	sort.Slice(cp, func(i, j int) bool {
		return bytes.Compare(cp[i].Address[:], cp[j].Address[:]) < 0
	})

	byAddr := make(map[ncrypto.Address]Validator, len(cp))
	var total uint64
	for _, v := range cp {
		if v.VotingPower == 0 {
			return nil, ErrEmptyValidatorSet
		}
		if ncrypto.AddressFromPublicKey(v.PubKey) != v.Address {
			return nil, ncrypto.ErrAddressMismatch
		}
		if _, dup := byAddr[v.Address]; dup {
			return nil, ErrDuplicateValidator
		}
		byAddr[v.Address] = v
		total += v.VotingPower
	}
	return &ValidatorSet{
		Validators: cp,
		TotalPower: total,
		byAddr:     byAddr,
	}, nil
}

// QuorumPower returns the exact integer 2/3+ BFT finality threshold: floor(2*Total/3) + 1.
func (vs *ValidatorSet) QuorumPower() uint64 {
	return (2*vs.TotalPower)/3 + 1
}

// HasValidator reports whether addr is an active member of this BFT committee.
func (vs *ValidatorSet) HasValidator(addr ncrypto.Address) bool {
	if vs == nil {
		return false
	}
	_, ok := vs.byAddr[addr]
	return ok
}

// ProposerForHeight deterministically selects the primary (Round 0) block
// proposer for (height, prevHash) weighted by VotingPower.
func (vs *ValidatorSet) ProposerForHeight(height uint64, prevHash ncrypto.Hash) Validator {
	return vs.ProposerForRound(height, 0, prevHash)
}

// ProposerForRound deterministically selects the rotating block proposer for
// (height, round, prevHash). Round 0 uses stake-weighted selection; each
// view-change round > 0 deterministically rotates to a distinct backup validator
// so a crashed primary proposer is guaranteed to be bypassed on Round 1.
func (vs *ValidatorSet) ProposerForRound(height uint64, round uint32, prevHash ncrypto.Hash) Validator {
	var hBuf [8]byte
	binary.BigEndian.PutUint64(hBuf[:], height)
	seed := ncrypto.DomainHash("noegesis/v0/bft-proposer", hBuf[:], prevHash[:])
	slot := binary.BigEndian.Uint64(seed[0:8]) % vs.TotalPower
	primaryIdx := len(vs.Validators) - 1
	var acc uint64
	for i, v := range vs.Validators {
		acc += v.VotingPower
		if slot < acc {
			primaryIdx = i
			break
		}
	}
	idx := (primaryIdx + int(round)) % len(vs.Validators)
	return vs.Validators[idx]
}

// Hash computes the canonical SHA-256 commitment over the entire committee.
func (vs *ValidatorSet) Hash() ncrypto.Hash {
	buf := make([]byte, 0, len(vs.Validators)*40)
	for _, v := range vs.Validators {
		buf = append(buf, v.Address[:]...)
		buf = binary.BigEndian.AppendUint64(buf, v.VotingPower)
	}
	return ncrypto.DomainHash(DomainValSet, buf)
}

// VoteType distinguishes BFT consensus vote phases in the canonical vote
// signing payload (SPEC-003 §3.6 & §4.5).
type VoteType uint8

const (
	VoteTypePrevote VoteType = 1
	VoteTypeCommit  VoteType = 2
)

// CommitVote is a single validator's FIPS 204 ML-DSA-65 finality vote on a block header.
type CommitVote struct {
	ValidatorAddr ncrypto.Address
	Signature     []byte
}

// QuorumCertificate aggregates 2/3+ ML-DSA-65 validator votes proving BFT finality.
type QuorumCertificate struct {
	Height    uint64
	BlockHash ncrypto.Hash
	Votes     []CommitVote
}

func bftVoteSignBytes(genesisHash ncrypto.Hash, height uint64, round uint32, voteType VoteType, blockHash ncrypto.Hash) []byte {
	buf := make([]byte, 0, len(DomainBFTVote)+1+32+8+4+1+32)
	buf = append(buf, []byte(DomainBFTVote)...)
	buf = append(buf, 0)
	buf = append(buf, genesisHash[:]...)
	buf = binary.BigEndian.AppendUint64(buf, height)
	buf = binary.BigEndian.AppendUint32(buf, round)
	buf = append(buf, byte(voteType))
	buf = append(buf, blockHash[:]...)
	return buf
}

// SignCommitVote creates a post-quantum ML-DSA-65 BFT finality vote for header
// bound to genesisHash, header.Height, header.Round, VoteTypeCommit, and header.Hash().
func SignCommitVote(kp *ncrypto.KeyPair, genesisHash ncrypto.Hash, header BlockHeader) (CommitVote, error) {
	sig, err := kp.SignDeterministic(ContextBFTCommit, bftVoteSignBytes(genesisHash, header.Height, header.Round, VoteTypeCommit, header.Hash()))
	if err != nil {
		return CommitVote{}, err
	}
	return CommitVote{
		ValidatorAddr: kp.Address,
		Signature:     sig,
	}, nil
}

// VerifyCommitVote validates a single validator's FIPS 204 ML-DSA-65 commit vote
// against vs and returns the validator's VotingPower if valid.
func VerifyCommitVote(vs *ValidatorSet, genesisHash ncrypto.Hash, height uint64, round uint32, blockHash ncrypto.Hash, vote CommitVote) (uint64, error) {
	if vs == nil {
		return 0, ErrEmptyValidatorSet
	}
	val, ok := vs.byAddr[vote.ValidatorAddr]
	if !ok {
		return 0, fmt.Errorf("%w: %s", ErrUnknownValidator, vote.ValidatorAddr.Short())
	}
	signBytes := bftVoteSignBytes(genesisHash, height, round, VoteTypeCommit, blockHash)
	if err := ncrypto.Verify(val.PubKey, ContextBFTCommit, signBytes, vote.Signature); err != nil {
		return 0, fmt.Errorf("%w: validator %s: %v", ErrInvalidBlock, vote.ValidatorAddr.Short(), err)
	}
	return val.VotingPower, nil
}

func bftViewChangeSignBytes(genesisHash ncrypto.Hash, height uint64, newRound uint32) []byte {
	buf := make([]byte, 0, len(DomainBFTViewChange)+1+32+8+4)
	buf = append(buf, []byte(DomainBFTViewChange)...)
	buf = append(buf, 0)
	buf = append(buf, genesisHash[:]...)
	buf = binary.BigEndian.AppendUint64(buf, height)
	buf = binary.BigEndian.AppendUint32(buf, newRound)
	return buf
}

// SignViewChange signs a post-quantum ML-DSA-65 BFT timeout view-change vote
// bound to genesisHash to advance height to newRound (> 0) when the primary
// proposer fails to produce.
func SignViewChange(kp *ncrypto.KeyPair, genesisHash ncrypto.Hash, height uint64, newRound uint32) ([]byte, error) {
	if newRound == 0 {
		return nil, fmt.Errorf("%w: view-change newRound must be > 0", ErrInvalidBlock)
	}
	return kp.SignDeterministic(ContextBFTView, bftViewChangeSignBytes(genesisHash, height, newRound))
}

// VerifyViewChange verifies a validator's ML-DSA-65 view-change signature bound
// to genesisHash and returns its VotingPower if valid.
func VerifyViewChange(vs *ValidatorSet, genesisHash ncrypto.Hash, height uint64, newRound uint32, addr ncrypto.Address, sig []byte) (uint64, error) {
	if vs == nil {
		return 0, ErrEmptyValidatorSet
	}
	if newRound == 0 {
		return 0, fmt.Errorf("%w: view-change newRound must be > 0", ErrInvalidBlock)
	}
	val, ok := vs.byAddr[addr]
	if !ok {
		return 0, fmt.Errorf("%w: %s", ErrUnknownValidator, addr.Short())
	}
	if err := ncrypto.Verify(val.PubKey, ContextBFTView, bftViewChangeSignBytes(genesisHash, height, newRound), sig); err != nil {
		return 0, fmt.Errorf("%w: view-change validator %s: %v", ErrInvalidBlock, addr.Short(), err)
	}
	return val.VotingPower, nil
}

// VerifyQuorumCertificate verifies that qc carries valid, unique ML-DSA-65
// finality votes totaling >= 2/3+ voting power for header bound to genesisHash.
func VerifyQuorumCertificate(vs *ValidatorSet, genesisHash ncrypto.Hash, header BlockHeader, qc *QuorumCertificate) error {
	if qc == nil {
		return ErrMissingQC
	}
	blockHash := header.Hash()
	if qc.Height != header.Height || qc.BlockHash != blockHash {
		return fmt.Errorf("%w: QC height/hash mismatch", ErrInvalidBlock)
	}

	signBytes := bftVoteSignBytes(genesisHash, header.Height, header.Round, VoteTypeCommit, blockHash)
	seen := make(map[ncrypto.Address]bool, len(qc.Votes))
	var signedPower uint64

	for _, vote := range qc.Votes {
		if seen[vote.ValidatorAddr] {
			return fmt.Errorf("%w: %s", ErrDuplicateVote, vote.ValidatorAddr.Short())
		}
		val, ok := vs.byAddr[vote.ValidatorAddr]
		if !ok {
			return fmt.Errorf("%w: %s", ErrUnknownValidator, vote.ValidatorAddr.Short())
		}
		if err := ncrypto.Verify(val.PubKey, ContextBFTCommit, signBytes, vote.Signature); err != nil {
			return fmt.Errorf("%w: validator %s: %v", ErrInvalidBlock, vote.ValidatorAddr.Short(), err)
		}
		seen[vote.ValidatorAddr] = true
		signedPower += val.VotingPower
	}

	if signedPower < vs.QuorumPower() {
		return fmt.Errorf("%w: got %d < quorum %d (total %d)", ErrInsufficientQuorum, signedPower, vs.QuorumPower(), vs.TotalPower)
	}
	return nil
}
