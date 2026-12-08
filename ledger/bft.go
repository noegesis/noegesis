package ledger

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"sort"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

const (
	DomainBFTVote      = "noegesis/v0/bft-vote"
	DomainBFTProposal  = "noegesis/v0/bft-proposal"
	DomainValSet       = "noegesis/v0/validator-set"
	ContextBFTCommit   = "noegesis/v0/sig/bft-commit"
	ContextBFTProposal = "noegesis/v0/sig/bft-proposal"

	// MaxBFTRound caps consensus round numbers accepted on wire and in headers/QCs
	// so proposer-priority evaluation is strictly bounded against CPU DoS.
	MaxBFTRound uint32 = 4096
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
// Weighted Round-Robin proposer priority and exact integer BFT quorum accounting.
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
		if total+v.VotingPower < total {
			return nil, ErrEmptyValidatorSet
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

// SkipPower returns the exact integer f+1 (> 1/3) Tendermint round-skip threshold:
// floor(Total/3) + 1 (arXiv:1807.04938 Algorithm 1, line 55).
func (vs *ValidatorSet) SkipPower() uint64 {
	return vs.TotalPower/3 + 1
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
// (height, round, prevHash) using stake-weighted Round-0 selection followed by
// Tendermint Weighted Round-Robin Proposer Priority (SPEC-003 §4.5.1):
//   - Round 0 selects primaryIdx proportionally to VotingPower via DomainHash.
//   - Each backup round r >= 1 steps Weighted Round-Robin starting from
//     prio[primaryIdx] = -TotalPower, prio[other] = 0, adding VotingPower[i]
//     to every validator, selecting max prio (tie-breaking by ascending Address),
//     and subtracting TotalPower from the selected winner.
//
// Guarantees Round 1 != Round 0 whenever len(Validators) >= 2 and resists
// low-stake Sybil round-stalling without requiring mutable StateRoot fields.
func (vs *ValidatorSet) ProposerForRound(height uint64, round uint32, prevHash ncrypto.Hash) Validator {
	n := len(vs.Validators)
	if n == 1 {
		return vs.Validators[0]
	}
	var hBuf [8]byte
	binary.BigEndian.PutUint64(hBuf[:], height)
	seed := ncrypto.DomainHash("noegesis/v0/bft-proposer", hBuf[:], prevHash[:])
	slot := binary.BigEndian.Uint64(seed[0:8]) % vs.TotalPower
	primaryIdx := n - 1
	var acc uint64
	for i, v := range vs.Validators {
		acc += v.VotingPower
		if slot < acc {
			primaryIdx = i
			break
		}
	}
	if round == 0 {
		return vs.Validators[primaryIdx]
	}
	steps := round
	if steps > MaxBFTRound {
		steps = (steps % MaxBFTRound) + 1
	}

	// Fast exact int64 path (safe whenever TotalPower <= 1<<61; invariant:
	// sum(prio) == -TotalPower and every prio[i] remains inside [-TotalPower, +TotalPower]).
	const maxSafeInt64TotalPower uint64 = 1 << 61
	if vs.TotalPower <= maxSafeInt64TotalPower {
		total := int64(vs.TotalPower)
		prio := make([]int64, n)
		prio[primaryIdx] = -total
		winner := primaryIdx
		for step := uint32(0); step < steps; step++ {
			winner = 0
			for i, v := range vs.Validators {
				prio[i] += int64(v.VotingPower)
				if prio[i] > prio[winner] {
					winner = i
				}
			}
			prio[winner] -= total
		}
		return vs.Validators[winner]
	}

	// Arbitrary-precision integer fallback for extreme uint64 voting powers.
	totalBig := new(big.Int).SetUint64(vs.TotalPower)
	prio := make([]*big.Int, n)
	for i := range prio {
		prio[i] = new(big.Int)
	}
	prio[primaryIdx].Neg(totalBig)
	powBig := make([]*big.Int, n)
	for i, v := range vs.Validators {
		powBig[i] = new(big.Int).SetUint64(v.VotingPower)
	}
	winner := primaryIdx
	for step := uint32(0); step < steps; step++ {
		winner = 0
		for i := 0; i < n; i++ {
			prio[i].Add(prio[i], powBig[i])
			if prio[i].Cmp(prio[winner]) > 0 {
				winner = i
			}
		}
		prio[winner].Sub(prio[winner], totalBig)
	}
	return vs.Validators[winner]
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

// CommitVote is a single validator's FIPS 204 ML-DSA-65 BFT vote (prevote or precommit).
type CommitVote struct {
	ValidatorAddr ncrypto.Address
	Signature     []byte
}

// QuorumCertificate aggregates 2/3+ ML-DSA-65 validator precommit votes proving
// BFT finality. Round records the commit round (>= Block.Header.Round) so a
// locked block re-proposed via POL preserves its exact BlockHash.
type QuorumCertificate struct {
	Height    uint64
	Round     uint32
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

func bftProposalSignBytes(genesisHash ncrypto.Hash, height uint64, round uint32, validRound int64, blockHash ncrypto.Hash) []byte {
	buf := make([]byte, 0, len(DomainBFTProposal)+1+32+8+4+8+32)
	buf = append(buf, []byte(DomainBFTProposal)...)
	buf = append(buf, 0)
	buf = append(buf, genesisHash[:]...)
	buf = binary.BigEndian.AppendUint64(buf, height)
	buf = binary.BigEndian.AppendUint32(buf, round)
	buf = binary.BigEndian.AppendUint64(buf, uint64(validRound))
	buf = append(buf, blockHash[:]...)
	return buf
}

// SignBFTVote creates a post-quantum ML-DSA-65 BFT vote (VoteTypePrevote or
// VoteTypeCommit) for (genesisHash, height, round, voteType, blockHash). A zero
// blockHash encodes a nil vote.
func SignBFTVote(kp *ncrypto.KeyPair, genesisHash ncrypto.Hash, height uint64, round uint32, voteType VoteType, blockHash ncrypto.Hash) (CommitVote, error) {
	if voteType != VoteTypePrevote && voteType != VoteTypeCommit {
		return CommitVote{}, fmt.Errorf("%w: invalid vote type %d", ErrInvalidBlock, voteType)
	}
	sig, err := kp.SignDeterministic(ContextBFTCommit, bftVoteSignBytes(genesisHash, height, round, voteType, blockHash))
	if err != nil {
		return CommitVote{}, err
	}
	return CommitVote{
		ValidatorAddr: kp.Address,
		Signature:     sig,
	}, nil
}

// VerifyBFTVote validates a single validator's FIPS 204 ML-DSA-65 prevote or
// precommit vote against vs and returns the validator's VotingPower if valid.
func VerifyBFTVote(vs *ValidatorSet, genesisHash ncrypto.Hash, height uint64, round uint32, voteType VoteType, blockHash ncrypto.Hash, vote CommitVote) (uint64, error) {
	if vs == nil {
		return 0, ErrEmptyValidatorSet
	}
	if voteType != VoteTypePrevote && voteType != VoteTypeCommit {
		return 0, fmt.Errorf("%w: invalid vote type %d", ErrInvalidBlock, voteType)
	}
	val, ok := vs.byAddr[vote.ValidatorAddr]
	if !ok {
		return 0, fmt.Errorf("%w: %s", ErrUnknownValidator, vote.ValidatorAddr.Short())
	}
	signBytes := bftVoteSignBytes(genesisHash, height, round, voteType, blockHash)
	if err := ncrypto.Verify(val.PubKey, ContextBFTCommit, signBytes, vote.Signature); err != nil {
		return 0, fmt.Errorf("%w: validator %s: %v", ErrInvalidBlock, vote.ValidatorAddr.Short(), err)
	}
	return val.VotingPower, nil
}

// SignPrevote signs a Tendermint VoteTypePrevote vote (zero blockHash = nil).
func SignPrevote(kp *ncrypto.KeyPair, genesisHash ncrypto.Hash, height uint64, round uint32, blockHash ncrypto.Hash) (CommitVote, error) {
	return SignBFTVote(kp, genesisHash, height, round, VoteTypePrevote, blockHash)
}

// VerifyPrevote verifies a Tendermint VoteTypePrevote vote.
func VerifyPrevote(vs *ValidatorSet, genesisHash ncrypto.Hash, height uint64, round uint32, blockHash ncrypto.Hash, vote CommitVote) (uint64, error) {
	return VerifyBFTVote(vs, genesisHash, height, round, VoteTypePrevote, blockHash, vote)
}

// SignPrecommit signs a Tendermint VoteTypeCommit (precommit) vote (zero blockHash = nil).
func SignPrecommit(kp *ncrypto.KeyPair, genesisHash ncrypto.Hash, height uint64, round uint32, blockHash ncrypto.Hash) (CommitVote, error) {
	return SignBFTVote(kp, genesisHash, height, round, VoteTypeCommit, blockHash)
}

// VerifyPrecommit verifies a Tendermint VoteTypeCommit (precommit) vote.
func VerifyPrecommit(vs *ValidatorSet, genesisHash ncrypto.Hash, height uint64, round uint32, blockHash ncrypto.Hash, vote CommitVote) (uint64, error) {
	return VerifyBFTVote(vs, genesisHash, height, round, VoteTypeCommit, blockHash, vote)
}

// SignCommitVote creates a post-quantum ML-DSA-65 BFT finality vote for header
// bound to genesisHash, header.Height, header.Round, VoteTypeCommit, and header.Hash().
func SignCommitVote(kp *ncrypto.KeyPair, genesisHash ncrypto.Hash, header BlockHeader) (CommitVote, error) {
	return SignBFTVote(kp, genesisHash, header.Height, header.Round, VoteTypeCommit, header.Hash())
}

// VerifyCommitVote validates a single validator's FIPS 204 ML-DSA-65 commit vote
// against vs and returns the validator's VotingPower if valid.
func VerifyCommitVote(vs *ValidatorSet, genesisHash ncrypto.Hash, height uint64, round uint32, blockHash ncrypto.Hash, vote CommitVote) (uint64, error) {
	return VerifyBFTVote(vs, genesisHash, height, round, VoteTypeCommit, blockHash, vote)
}

// SignProposal signs a Wire v8 Tendermint proposal envelope binding
// (genesisHash, height, round, validRound, blockHash).
func SignProposal(kp *ncrypto.KeyPair, genesisHash ncrypto.Hash, height uint64, round uint32, validRound int64, blockHash ncrypto.Hash) ([]byte, error) {
	if validRound < -1 || (validRound >= 0 && validRound >= int64(round)) {
		return nil, fmt.Errorf("%w: invalid validRound %d for round %d", ErrInvalidBlock, validRound, round)
	}
	return kp.SignDeterministic(ContextBFTProposal, bftProposalSignBytes(genesisHash, height, round, validRound, blockHash))
}

// VerifyProposal verifies a Wire v8 Tendermint proposal envelope signature
// against vs and returns the proposer's VotingPower if valid.
func VerifyProposal(vs *ValidatorSet, genesisHash ncrypto.Hash, height uint64, round uint32, validRound int64, blockHash ncrypto.Hash, proposer ncrypto.Address, sig []byte) (uint64, error) {
	if vs == nil {
		return 0, ErrEmptyValidatorSet
	}
	if round > MaxBFTRound || validRound < -1 || (validRound >= 0 && validRound >= int64(round)) {
		return 0, fmt.Errorf("%w: invalid round=%d validRound=%d", ErrInvalidBlock, round, validRound)
	}
	val, ok := vs.byAddr[proposer]
	if !ok {
		return 0, fmt.Errorf("%w: %s", ErrUnknownValidator, proposer.Short())
	}
	if err := ncrypto.Verify(val.PubKey, ContextBFTProposal, bftProposalSignBytes(genesisHash, height, round, validRound, blockHash), sig); err != nil {
		return 0, fmt.Errorf("%w: proposal signer %s: %v", ErrInvalidBlock, proposer.Short(), err)
	}
	return val.VotingPower, nil
}

// VerifyPOLPrevotes verifies that votes carries unique valid ML-DSA-65
// VoteTypePrevote signatures totaling >= QuorumPower for (height, validRound, blockHash).
func VerifyPOLPrevotes(vs *ValidatorSet, genesisHash ncrypto.Hash, height uint64, validRound int64, blockHash ncrypto.Hash, votes []CommitVote) error {
	if vs == nil {
		return ErrEmptyValidatorSet
	}
	if validRound < 0 || validRound > int64(MaxBFTRound) || blockHash.IsZero() {
		return fmt.Errorf("%w: invalid POL validRound=%d or zero blockHash", ErrInvalidBlock, validRound)
	}
	signBytes := bftVoteSignBytes(genesisHash, height, uint32(validRound), VoteTypePrevote, blockHash)
	seen := make(map[ncrypto.Address]bool, len(votes))
	var signedPower uint64
	for _, vote := range votes {
		if seen[vote.ValidatorAddr] {
			return fmt.Errorf("%w: POL %s", ErrDuplicateVote, vote.ValidatorAddr.Short())
		}
		val, ok := vs.byAddr[vote.ValidatorAddr]
		if !ok {
			return fmt.Errorf("%w: POL %s", ErrUnknownValidator, vote.ValidatorAddr.Short())
		}
		if err := ncrypto.Verify(val.PubKey, ContextBFTCommit, signBytes, vote.Signature); err != nil {
			return fmt.Errorf("%w: POL validator %s: %v", ErrInvalidBlock, vote.ValidatorAddr.Short(), err)
		}
		seen[vote.ValidatorAddr] = true
		signedPower += val.VotingPower
	}
	if signedPower < vs.QuorumPower() {
		return fmt.Errorf("%w: POL got %d < quorum %d (total %d)", ErrInsufficientQuorum, signedPower, vs.QuorumPower(), vs.TotalPower)
	}
	return nil
}

// VerifyQuorumCertificate verifies that qc carries valid, unique ML-DSA-65
// precommit votes totaling >= 2/3+ voting power for header bound to genesisHash
// at commit round qc.Round (>= header.Round).
func VerifyQuorumCertificate(vs *ValidatorSet, genesisHash ncrypto.Hash, header BlockHeader, qc *QuorumCertificate) error {
	if qc == nil {
		return ErrMissingQC
	}
	blockHash := header.Hash()
	if qc.Height != header.Height || qc.BlockHash != blockHash {
		return fmt.Errorf("%w: QC height/hash mismatch", ErrInvalidBlock)
	}
	if qc.Round < header.Round || qc.Round > MaxBFTRound {
		return fmt.Errorf("%w: QC commit round %d invalid for header round %d", ErrInvalidBlock, qc.Round, header.Round)
	}

	signBytes := bftVoteSignBytes(genesisHash, qc.Height, qc.Round, VoteTypeCommit, blockHash)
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
