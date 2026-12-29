package ledger

import (
	"bytes"
	"encoding/binary"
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

const (
	ErrEmptyValidatorSet  = ncrypto.SentinelError("ledger: validator set must be non-empty with positive power")
	ErrCommitteeTooLarge  = ncrypto.SentinelError("ledger: validator committee exceeds MaxActiveValidators")
	ErrDuplicateValidator = ncrypto.SentinelError("ledger: duplicate validator address")
	ErrMissingQC          = ncrypto.SentinelError("ledger: BFT quorum certificate missing")
	ErrUnexpectedProposer = ncrypto.SentinelError("ledger: block proposer does not match scheduled BFT proposer")
	ErrUnknownValidator   = ncrypto.SentinelError("ledger: vote signed by non-validator address")
	ErrDuplicateVote      = ncrypto.SentinelError("ledger: duplicate BFT vote from same validator")
	ErrInsufficientQuorum = ncrypto.SentinelError("ledger: BFT commit signatures below 2/3+ quorum threshold")
)

// Validator represents one bonded member of the Fast Layer post-quantum BFT committee.
type Validator struct {
	Address          ncrypto.Address
	PubKey           []byte
	VotingPower      uint64
	ProposerPriority int64
}

// ValidatorSet is a canonical, address-sorted committee with deterministic
// CometBFT Weighted Round-Robin ProposerPriority (spec/consensus/proposer-selection.md)
// and exact integer BFT quorum accounting.
type ValidatorSet struct {
	Validators []Validator
	TotalPower uint64
	proposer   int
	byAddr     map[ncrypto.Address]Validator
}

// NewValidatorSet constructs a validated, canonically sorted ValidatorSet.
func NewValidatorSet(vals []Validator) (*ValidatorSet, error) {
	if len(vals) == 0 {
		return nil, ErrEmptyValidatorSet
	}
	cp := make([]Validator, len(vals))
	for i, v := range vals {
		cp[i] = Validator{
			Address:          v.Address,
			PubKey:           append([]byte(nil), v.PubKey...),
			VotingPower:      v.VotingPower,
			ProposerPriority: v.ProposerPriority,
		}
	}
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
		proposer:   -1,
		byAddr:     byAddr,
	}, nil
}

// Clone returns a deep copy of vs (including all Validator PubKeys and ProposerPriorities).
func (vs *ValidatorSet) Clone() *ValidatorSet {
	if vs == nil {
		return nil
	}
	cp := make([]Validator, len(vs.Validators))
	byAddr := make(map[ncrypto.Address]Validator, len(vs.Validators))
	for i, v := range vs.Validators {
		vc := Validator{
			Address:          v.Address,
			PubKey:           append([]byte(nil), v.PubKey...),
			VotingPower:      v.VotingPower,
			ProposerPriority: v.ProposerPriority,
		}
		cp[i] = vc
		byAddr[vc.Address] = vc
	}
	return &ValidatorSet{
		Validators: cp,
		TotalPower: vs.TotalPower,
		proposer:   vs.proposer,
		byAddr:     byAddr,
	}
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

// WithPrioritiesFrom returns a deep copy of vs carrying over ProposerPriority
// from prev for continuing validators and initializing newly added validators
// to -floor(9 * totalPowerBeforeRemovals / 8) = -1.125 * totalPowerBeforeRemovals
// per CometBFT UpdateWithChangeSet (spec/consensus/proposer-selection.md), where
// totalPowerBeforeRemovals is the total voting power AFTER adding new validators
// and applying power updates, BEFORE removing departing validators, followed by
// rescaling and Euclidean centering on the post-removal set.
func (vs *ValidatorSet) WithPrioritiesFrom(prev *ValidatorSet) *ValidatorSet {
	if vs == nil {
		return nil
	}
	out := vs.Clone()
	if prev == nil {
		return out
	}
	// CometBFT UpdateWithChangeSet: total voting power AFTER additions/updates
	// and BEFORE removals = out.TotalPower + sum(old.VotingPower for removed).
	totalBeforeRemovals := new(big.Int).SetUint64(out.TotalPower)
	hasRemoved := false
	for _, old := range prev.Validators {
		if !out.HasValidator(old.Address) {
			totalBeforeRemovals.Add(totalBeforeRemovals, new(big.Int).SetUint64(old.VotingPower))
			hasRemoved = true
		}
	}
	newValPrio := computeNewValidatorPriorityBig(totalBeforeRemovals)
	hasNew := false
	for i := range out.Validators {
		addr := out.Validators[i].Address
		if old, ok := prev.byAddr[addr]; ok {
			out.Validators[i].ProposerPriority = old.ProposerPriority
		} else {
			out.Validators[i].ProposerPriority = newValPrio
			hasNew = true
		}
		out.byAddr[addr] = out.Validators[i]
	}
	if hasNew || hasRemoved || len(out.Validators) != len(prev.Validators) {
		out.rescaleAndCenter()
	}
	return out
}

func computeNewValidatorPriority(totalPower uint64) int64 {
	return computeNewValidatorPriorityBig(new(big.Int).SetUint64(totalPower))
}

func computeNewValidatorPriorityBig(totalBig *big.Int) int64 {
	// Exact integer -floor(9 * totalPower / 8), clamped safely within int64.
	num := new(big.Int).Mul(totalBig, big.NewInt(9))
	num.Quo(num, big.NewInt(8))
	num.Neg(num)
	maxInt := big.NewInt(1<<62 - 1)
	minInt := new(big.Int).Neg(maxInt)
	if num.Cmp(minInt) < 0 {
		return minInt.Int64()
	}
	return num.Int64()
}

func (vs *ValidatorSet) rescaleAndCenter() {
	n := len(vs.Validators)
	if n == 0 {
		return
	}
	// CometBFT PriorityWindowSizeFactor = 2: scale priorities into [-diffMax, diffMax]
	// where diffMax = 2 * TotalPower (capped within safe int64 range).
	const maxSafeDiff uint64 = 1 << 60
	diffMax := new(big.Int).SetUint64(vs.TotalPower)
	diffMax.Mul(diffMax, big.NewInt(2))
	if diffMax.Cmp(new(big.Int).SetUint64(maxSafeDiff)) > 0 {
		diffMax.SetUint64(maxSafeDiff)
	}
	if diffMax.Sign() <= 0 {
		diffMax.SetInt64(1)
	}

	minP := big.NewInt(vs.Validators[0].ProposerPriority)
	maxP := big.NewInt(vs.Validators[0].ProposerPriority)
	for i := 1; i < n; i++ {
		p := big.NewInt(vs.Validators[i].ProposerPriority)
		if p.Cmp(minP) < 0 {
			minP.Set(p)
		}
		if p.Cmp(maxP) > 0 {
			maxP.Set(p)
		}
	}
	diff := new(big.Int).Sub(maxP, minP)
	if diff.Cmp(diffMax) > 0 {
		// ratio = ceil(diff / diffMax) = (diff + diffMax - 1) / diffMax
		ratio := new(big.Int).Add(diff, diffMax)
		ratio.Sub(ratio, big.NewInt(1))
		ratio.Quo(ratio, diffMax)
		if ratio.Sign() > 0 {
			for i := range vs.Validators {
				p := big.NewInt(vs.Validators[i].ProposerPriority)
				p.Quo(p, ratio)
				vs.Validators[i].ProposerPriority = p.Int64()
			}
		}
	}

	// Center around zero average using Euclidean floor division (big.Int.Div),
	// matching CometBFT's ValidatorSet.center semantics (SPEC-003 §4.5.1 #3).
	sum := new(big.Int)
	for _, v := range vs.Validators {
		sum.Add(sum, big.NewInt(v.ProposerPriority))
	}
	avg := new(big.Int).Div(sum, big.NewInt(int64(n)))
	avgI64 := avg.Int64()
	for i := range vs.Validators {
		vs.Validators[i].ProposerPriority -= avgI64
		vs.byAddr[vs.Validators[i].Address] = vs.Validators[i]
	}
}

// CopyIncrementProposerPriority returns a deep copy of vs after executing
// `times` steps of CometBFT Weighted Round-Robin ProposerPriority selection
// (CometBFT spec/consensus/proposer-selection.md):
//  1. Rescale priorities to within 2*TotalPower and shift by average priority.
//  2. Repeat `times` steps:
//     a. Add each validator's VotingPower to its ProposerPriority.
//     b. Select the validator with highest ProposerPriority (tie-breaking by
//     ascending canonical Address, which is slice index order).
//     c. Subtract TotalPower from the selected validator's ProposerPriority.
//
// Selection depends strictly on committed ValidatorSet state (VotingPower and
// persisted ProposerPriority) and NEVER on block content (prevHash, timestamp,
// or transactions).
func (vs *ValidatorSet) CopyIncrementProposerPriority(times int32) *ValidatorSet {
	if vs == nil || len(vs.Validators) == 0 {
		return nil
	}
	out := vs.Clone()
	if times <= 0 {
		return out
	}
	n := len(out.Validators)
	if n == 1 {
		out.proposer = 0
		return out
	}
	out.rescaleAndCenter()

	const maxSafeInt64TotalPower uint64 = 1 << 60
	if out.TotalPower <= maxSafeInt64TotalPower {
		total := int64(out.TotalPower)
		winner := 0
		for step := int32(0); step < times; step++ {
			winner = 0
			for i := 0; i < n; i++ {
				out.Validators[i].ProposerPriority += int64(out.Validators[i].VotingPower)
				if out.Validators[i].ProposerPriority > out.Validators[winner].ProposerPriority {
					winner = i
				}
			}
			out.Validators[winner].ProposerPriority -= total
		}
		out.proposer = winner
		for i := range out.Validators {
			out.byAddr[out.Validators[i].Address] = out.Validators[i]
		}
		return out
	}

	// Arbitrary-precision integer fallback for extreme uint64 voting powers.
	totalBig := new(big.Int).SetUint64(out.TotalPower)
	prios := make([]*big.Int, n)
	pows := make([]*big.Int, n)
	for i, v := range out.Validators {
		prios[i] = big.NewInt(v.ProposerPriority)
		pows[i] = new(big.Int).SetUint64(v.VotingPower)
	}
	winner := 0
	for step := int32(0); step < times; step++ {
		winner = 0
		for i := 0; i < n; i++ {
			prios[i].Add(prios[i], pows[i])
			if prios[i].Cmp(prios[winner]) > 0 {
				winner = i
			}
		}
		prios[winner].Sub(prios[winner], totalBig)
	}
	out.proposer = winner
	maxInt := big.NewInt(1<<62 - 1)
	minInt := new(big.Int).Neg(maxInt)
	for i := range out.Validators {
		p := prios[i]
		if p.Cmp(maxInt) > 0 {
			p = maxInt
		} else if p.Cmp(minInt) < 0 {
			p = minInt
		}
		out.Validators[i].ProposerPriority = p.Int64()
		out.byAddr[out.Validators[i].Address] = out.Validators[i]
	}
	return out
}

// ProposerForHeight deterministically selects the primary (Round 0) block
// proposer from the committed ProposerPriority state. Returns ErrEmptyValidatorSet
// if vs is nil or empty. The prevHash parameter is accepted for API compatibility
// and intentionally ignored (CometBFT WRR is strictly independent of block content).
func (vs *ValidatorSet) ProposerForHeight(height uint64, _ ncrypto.Hash) (Validator, error) {
	return vs.ProposerForRound(height, 0, ncrypto.Hash{})
}

// ProposerForRound deterministically selects the block proposer for backup
// round r >= 0 using CometBFT Weighted Round-Robin ProposerPriority
// (spec/consensus/proposer-selection.md). Returns ErrEmptyValidatorSet if vs is
// nil or empty. Both prevHash and height are intentionally ignored: proposer
// selection depends solely on the committed ValidatorSet (VotingPower +
// persisted ProposerPriority) and the round offset.
func (vs *ValidatorSet) ProposerForRound(_ uint64, round uint32, _ ncrypto.Hash) (Validator, error) {
	if vs == nil || len(vs.Validators) == 0 {
		return Validator{}, ErrEmptyValidatorSet
	}
	n := len(vs.Validators)
	if n == 1 {
		return vs.Validators[0], nil
	}
	steps := round
	if steps > MaxBFTRound {
		steps = steps % (MaxBFTRound + 1)
	}
	stepped := vs.CopyIncrementProposerPriority(int32(steps) + 1)
	if stepped == nil || len(stepped.Validators) == 0 || stepped.proposer < 0 || stepped.proposer >= len(stepped.Validators) {
		return Validator{}, ErrEmptyValidatorSet
	}
	return stepped.Validators[stepped.proposer], nil
}

// Hash computes the canonical CometBFT-style SHA-256 commitment over the entire
// committee: (Address, PubKey, VotingPower) in canonical sorted Address order,
// strictly EXCLUDING ProposerPriority (SPEC-003 §3.8 & §5.3, Round-6 P1 #6).
func (vs *ValidatorSet) Hash() ncrypto.Hash {
	buf := make([]byte, 0, len(vs.Validators)*64)
	for _, v := range vs.Validators {
		buf = append(buf, v.Address[:]...)
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(v.PubKey)))
		buf = append(buf, v.PubKey...)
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

// Clone returns a deep copy of QuorumCertificate so callers never alias vote slices or signatures.
func (qc *QuorumCertificate) Clone() *QuorumCertificate {
	if qc == nil {
		return nil
	}
	cp := *qc
	if qc.Votes != nil {
		cp.Votes = make([]CommitVote, len(qc.Votes))
		for i, v := range qc.Votes {
			vc := v
			if v.Signature != nil {
				vc.Signature = append([]byte(nil), v.Signature...)
			}
			cp.Votes[i] = vc
		}
	}
	return &cp
}

// BFTVoteSignBytes returns the canonical Wire v8+ ML-DSA-65 signing payload
// for a Tendermint prevote or precommit vote (SPEC-003 §3.6 & §4.5.1 #5).
func BFTVoteSignBytes(genesisHash ncrypto.Hash, height uint64, round uint32, voteType VoteType, blockHash ncrypto.Hash) []byte {
	return bftVoteSignBytes(genesisHash, height, round, voteType, blockHash)
}

// BFTProposalSignBytes returns the canonical Wire v8+ ML-DSA-65 signing payload
// for a Tendermint proposal (SPEC-003 §4.5.1 #5).
func BFTProposalSignBytes(genesisHash ncrypto.Hash, height uint64, round uint32, validRound int64, blockHash ncrypto.Hash) []byte {
	return bftProposalSignBytes(genesisHash, height, round, validRound, blockHash)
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
	return verifyQuorumCertificate(vs, genesisHash, header.Height, header.Round, header.Hash(), qc)
}

// Both wire versions bind votes to their own canonical header bytes.
func verifyQuorumCertificate(vs *ValidatorSet, genesisHash ncrypto.Hash, height uint64, round uint32, blockHash ncrypto.Hash, qc *QuorumCertificate) error {
	if qc == nil {
		return ErrMissingQC
	}
	if qc.Height != height || qc.BlockHash != blockHash {
		return fmt.Errorf("%w: QC height/hash mismatch", ErrInvalidBlock)
	}
	if qc.Round < round || qc.Round > MaxBFTRound {
		return fmt.Errorf("%w: QC commit round %d invalid for header round %d", ErrInvalidBlock, qc.Round, round)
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
