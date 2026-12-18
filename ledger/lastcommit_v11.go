package ledger

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/bits"
	"sort"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

const (
	// DomainLastCommitEmptyV11 is the Wire v11 domain separator for the empty
	// LastCommit commitment used when Block.LastCommit == nil (heights 0 and 1;
	// SPEC-003 §4.5.8 #2).
	DomainLastCommitEmptyV11 = "noegesis/v1/last-commit-empty"

	// DomainLastCommitV11 is the Wire v11 domain separator for non-nil
	// Block.LastCommit commitments (SPEC-003 §4.5.8 #2).
	DomainLastCommitV11 = "noegesis/v1/last-commit"

	// ErrInvalidLastCommit is wrapped onto every semantic LastCommit validation
	// failure in ValidateLastCommitV11 alongside the specific sentinel error
	// (ErrDuplicateVote, ErrUnknownValidator, ErrInsufficientQuorum, or
	// ErrInvalidBlock) so Wire v11 fatal-vs-peer-fault classification (item 17,
	// SPEC-003 §4.5.8 #3) can identify LastCommit errors via errors.Is.
	ErrInvalidLastCommit = ncrypto.SentinelError("ledger: invalid LastCommit")
)

// EmptyLastCommitHashV11 returns the normative Wire v11 LastCommitHash
// commitment when Block.LastCommit == nil: DomainHash("noegesis/v1/last-commit-empty").
// Golden digest: e338a9190598890fe842d8ebe6c7030476605a87c4fe37d9b3694234a76e49e7.
//
// Exposed as a pure function rather than an exported package-level var to
// preserve Consensus Invariant P0 #6 (zero mutable exported globals in ledger/).
func EmptyLastCommitHashV11() ncrypto.Hash {
	return ncrypto.DomainHash(DomainLastCommitEmptyV11)
}

// ComputeLastCommitHashV11 computes the normative Wire v11 Header.LastCommitHash
// commitment for lc (SPEC-003 §4.5.8 #2):
//   - If lc == nil: returns EmptyLastCommitHashV11().
//   - Otherwise: returns DomainHash("noegesis/v1/last-commit",
//     be64(Height) || be32(Round) || BlockHash[32] || be32(len(Votes)) ||
//     concat_{v in Votes}(v.ValidatorAddr[32] || be32(len(v.Signature)) || v.Signature)).
//
// This is a pure encoding function (SPEC-003 §4.5.8 #3 Pre-Execution Gate): it
// performs no sorting, deduplication, or signature verification, and encodes
// lc.Votes in its existing slice order. A non-nil lc with an empty Votes slice
// is encoded under DomainLastCommitV11 with len(Votes) = 0 and NEVER returns
// EmptyLastCommitHashV11().
//
// Test-only until Wire v11 cutover (docs/WIRE-V11-PLAN.md item 22).
func ComputeLastCommitHashV11(lc *QuorumCertificate) ncrypto.Hash {
	if lc == nil {
		return EmptyLastCommitHashV11()
	}

	totalLen := 8 + 4 + len(lc.BlockHash) + 4
	for _, v := range lc.Votes {
		totalLen += len(v.ValidatorAddr) + 4 + len(v.Signature)
	}
	buf := make([]byte, 0, totalLen)
	buf = binary.BigEndian.AppendUint64(buf, lc.Height)
	buf = binary.BigEndian.AppendUint32(buf, lc.Round)
	buf = append(buf, lc.BlockHash[:]...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(lc.Votes)))
	for _, v := range lc.Votes {
		buf = append(buf, v.ValidatorAddr[:]...)
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(v.Signature)))
		buf = append(buf, v.Signature...)
	}
	return ncrypto.DomainHash(DomainLastCommitV11, buf)
}

// ValidateLastCommitV11 executes the normative Wire v11 BFT semantic validation
// of Block_H.LastCommit against the previous block's header hash, round, and
// governing committee V_{H-1} (SPEC-003 §4.5.8 #2; CometBFT LastCommit).
//
// Parameters:
//   - blockHeight: H (the height of the block carrying lc).
//   - prevBlockHash: Header_H.PrevHash (i.e., Header_{H-1}.Hash()).
//   - prevHeaderRound: Header_{H-1}.Round.
//   - genesisHash: Block[0].Hash() (bound into every BFT vote signing payload).
//   - vPrev: V_{H-1}, obtained by the caller via CommitteeStateV11.ValidatorSetAtHeight(H-1).
//   - lc: Block_H.LastCommit (never Block_H.QC, which is strictly excluded from state transitions).
//
// Checks run in strict normative order a -> h, returning on the first failure.
// Every returned error wraps BOTH ErrInvalidLastCommit and the underlying
// sentinel (ErrDuplicateVote, ErrUnknownValidator, ErrInsufficientQuorum, or
// ErrInvalidBlock).
//
// Note: This function covers BFT mode only; the non-BFT devnet lc == nil branch
// is unified with devnet empty-committee handling at Wire v11 cutover (item 22).
// Test-only until Wire v11 cutover (docs/WIRE-V11-PLAN.md item 22).
func ValidateLastCommitV11(
	blockHeight uint64,
	prevBlockHash ncrypto.Hash,
	prevHeaderRound uint32,
	genesisHash ncrypto.Hash,
	vPrev *ValidatorSet,
	lc *QuorumCertificate,
) error {
	// a. Heights 0 and 1 MUST have nil LastCommit (no prior BFT-committed block).
	if blockHeight == 0 || blockHeight == 1 {
		if lc != nil {
			return fmt.Errorf("%w: %w: block height %d requires nil LastCommit",
				ErrInvalidLastCommit, ErrInvalidBlock, blockHeight)
		}
		return nil
	}

	// b. Heights >= 2 MUST carry non-nil LastCommit and non-empty V_{H-1}.
	if lc == nil {
		return fmt.Errorf("%w: %w: block height %d requires non-nil LastCommit",
			ErrInvalidLastCommit, ErrInvalidBlock, blockHeight)
	}
	if vPrev == nil || len(vPrev.Validators) == 0 || vPrev.TotalPower == 0 {
		return fmt.Errorf("%w: %w: nil or empty previous validator set V_%d",
			ErrInvalidLastCommit, ErrInvalidBlock, blockHeight-1)
	}

	// c. lc.Height MUST equal H - 1.
	expectedHeight := blockHeight - 1
	if lc.Height != expectedHeight {
		return fmt.Errorf("%w: %w: LastCommit height %d != expected %d",
			ErrInvalidLastCommit, ErrInvalidBlock, lc.Height, expectedHeight)
	}

	// d. lc.BlockHash MUST equal Header_H.PrevHash (and never zero / nil-vote hash).
	if lc.BlockHash.IsZero() || lc.BlockHash != prevBlockHash {
		return fmt.Errorf("%w: %w: LastCommit block hash %s != prev block hash %s",
			ErrInvalidLastCommit, ErrInvalidBlock, lc.BlockHash.Short(), prevBlockHash.Short())
	}

	// e. prevHeaderRound <= lc.Round <= MaxBFTRound (mirrors VerifyQuorumCertificate).
	if lc.Round < prevHeaderRound || lc.Round > MaxBFTRound {
		return fmt.Errorf("%w: %w: LastCommit round %d out of valid range [%d, %d]",
			ErrInvalidLastCommit, ErrInvalidBlock, lc.Round, prevHeaderRound, MaxBFTRound)
	}

	// f. lc.Votes MUST be sorted in strictly ascending raw 32-byte ValidatorAddr
	// order; adjacent equal addresses report ErrDuplicateVote, any other
	// out-of-order pair reports ErrInvalidBlock.
	for i := 1; i < len(lc.Votes); i++ {
		cmp := bytes.Compare(lc.Votes[i-1].ValidatorAddr[:], lc.Votes[i].ValidatorAddr[:])
		if cmp == 0 {
			return fmt.Errorf("%w: %w: duplicate validator %s at vote index %d",
				ErrInvalidLastCommit, ErrDuplicateVote, lc.Votes[i].ValidatorAddr.Short(), i)
		}
		if cmp > 0 {
			return fmt.Errorf("%w: %w: LastCommit votes not in strictly ascending ValidatorAddr order at index %d",
				ErrInvalidLastCommit, ErrInvalidBlock, i)
		}
	}

	// g. Per-vote membership in V_{H-1} and FIPS 204 ML-DSA-65 signature check
	// over bftVoteSignBytes(genesisHash, lc.Height, lc.Round, VoteTypeCommit, lc.BlockHash).
	// Nil precommits (signed over zero BlockHash) necessarily fail signature verification here.
	signBytes := bftVoteSignBytes(genesisHash, lc.Height, lc.Round, VoteTypeCommit, lc.BlockHash)
	var signedPower uint64
	for i, vote := range lc.Votes {
		val, ok := vPrev.byAddr[vote.ValidatorAddr]
		if !ok {
			return fmt.Errorf("%w: %w: validator %s not in V_%d (vote %d)",
				ErrInvalidLastCommit, ErrUnknownValidator, vote.ValidatorAddr.Short(), expectedHeight, i)
		}
		if err := ncrypto.Verify(val.PubKey, ContextBFTCommit, signBytes, vote.Signature); err != nil {
			return fmt.Errorf("%w: %w: invalid ML-DSA-65 commit signature from %s (vote %d): %v",
				ErrInvalidLastCommit, ErrInvalidBlock, vote.ValidatorAddr.Short(), i, err)
		}
		nextPower, carry := bits.Add64(signedPower, val.VotingPower, 0)
		if carry != 0 {
			return fmt.Errorf("%w: %w: signed voting power overflow in LastCommit",
				ErrInvalidLastCommit, ErrInvalidBlock)
		}
		signedPower = nextPower
	}

	// h. Sum of signed validator weights MUST be >= vPrev.QuorumPower() (> 2/3 TotalPower).
	quorum := vPrev.QuorumPower()
	if signedPower < quorum {
		return fmt.Errorf("%w: %w: LastCommit signed power %d < quorum %d (total %d)",
			ErrInvalidLastCommit, ErrInsufficientQuorum, signedPower, quorum, vPrev.TotalPower)
	}
	return nil
}

// NewLastCommitV11 constructs a canonical Wire v11 LastCommit QuorumCertificate
// for block proposers: it deep-copies votes (including every Signature byte
// slice), sorts them in ascending raw 32-byte ValidatorAddr order, and rejects
// any duplicate ValidatorAddr with ErrDuplicateVote.
//
// It intentionally does NOT verify signatures or check quorum (those are
// enforced by ValidateLastCommitV11). Selecting which collected commit votes to
// include is local proposer policy outside this helper.
//
// Test-only until Wire v11 cutover (docs/WIRE-V11-PLAN.md item 22).
func NewLastCommitV11(height uint64, round uint32, blockHash ncrypto.Hash, votes []CommitVote) (*QuorumCertificate, error) {
	var cp []CommitVote
	if len(votes) > 0 {
		cp = make([]CommitVote, len(votes))
		for i, v := range votes {
			var sig []byte
			if v.Signature != nil {
				sig = make([]byte, len(v.Signature))
				copy(sig, v.Signature)
			}
			cp[i] = CommitVote{
				ValidatorAddr: v.ValidatorAddr,
				Signature:     sig,
			}
		}
		sort.Slice(cp, func(i, j int) bool {
			return bytes.Compare(cp[i].ValidatorAddr[:], cp[j].ValidatorAddr[:]) < 0
		})
		for i := 1; i < len(cp); i++ {
			if cp[i-1].ValidatorAddr == cp[i].ValidatorAddr {
				return nil, fmt.Errorf("%w: duplicate validator %s", ErrDuplicateVote, cp[i].ValidatorAddr.Short())
			}
		}
	}
	return &QuorumCertificate{
		Height:    height,
		Round:     round,
		BlockHash: blockHash,
		Votes:     cp,
	}, nil
}
