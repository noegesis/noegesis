package ledger

import (
	"bytes"
	"encoding/binary"
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

const (
	// DomainEquivocationEvidence is the canonical hash domain for CometBFT-style
	// in-block BFT double-sign evidence entries (SPEC-003 §3.6, Wire v9).
	DomainEquivocationEvidence = "noegesis/v0/equivocation-evidence"

	// EquivocationProposerBps awards 10% (1,000 bps) of slashed stake to the block
	// proposer who includes the evidence, permanently burning the remaining 90%
	// (or 100% burned if proposer == offender). Eliminates reporter front-running.
	EquivocationProposerBps uint64 = 1_000

	// DefaultMaxEvidencePoolSize bounds the independent verified evidence pool.
	DefaultMaxEvidencePoolSize = 256
)

// EquivocationEvidence proves that a validator signed two conflicting BFT votes
// with distinct BlockHashes at the exact same (GenesisHash, Height, Round, VoteType)
// under Tendermint Wire v9 (SPEC-003 §3.6 & §4.5). Evidence lives in Block.Evidence
// (committed by BlockHeader.EvidenceHash) and an independent EvidencePool with NO
// sender, NO nonce, and NO fee — preventing zero-balance Sybil mempool squatting.
type EquivocationEvidence struct {
	GenesisHash    ncrypto.Hash
	Height         uint64
	Round          uint32 // Round of both VoteA and VoteB
	RoundB         uint32 // Must equal Round (or 0 when Round == 0)
	VoteType       VoteType
	BlockHashA     ncrypto.Hash
	BlockHashB     ncrypto.Hash
	OffenderPubKey []byte
	VoteA          CommitVote
	VoteB          CommitVote
}

// Clone returns a deep copy of EquivocationEvidence (Consensus Invariant #5).
func (ev *EquivocationEvidence) Clone() *EquivocationEvidence {
	if ev == nil {
		return nil
	}
	cp := *ev
	if ev.OffenderPubKey != nil {
		cp.OffenderPubKey = append([]byte(nil), ev.OffenderPubKey...)
	}
	if ev.VoteA.Signature != nil {
		cp.VoteA.Signature = append([]byte(nil), ev.VoteA.Signature...)
	}
	if ev.VoteB.Signature != nil {
		cp.VoteB.Signature = append([]byte(nil), ev.VoteB.Signature...)
	}
	return &cp
}

// Key returns the canonical (Offender, Height) deduplication key.
func (ev *EquivocationEvidence) Key() EquivocationKey {
	if ev == nil {
		return EquivocationKey{}
	}
	return EquivocationKey{Offender: ev.VoteA.ValidatorAddr, Height: ev.Height}
}

// Hash computes the canonical 32-byte digest committed inside BlockHeader.EvidenceHash.
func (ev *EquivocationEvidence) Hash() ncrypto.Hash {
	if ev == nil {
		return ncrypto.Hash{}
	}
	var hBuf [8]byte
	var rABuf [4]byte
	var rBBuf [4]byte
	binary.BigEndian.PutUint64(hBuf[:], ev.Height)
	binary.BigEndian.PutUint32(rABuf[:], ev.Round)
	binary.BigEndian.PutUint32(rBBuf[:], ev.RoundB)
	return ncrypto.DomainHashFields(
		DomainEquivocationEvidence,
		ev.GenesisHash[:],
		hBuf[:],
		rABuf[:],
		rBBuf[:],
		[]byte{byte(ev.VoteType)},
		ev.VoteA.ValidatorAddr[:],
		ev.OffenderPubKey,
		ev.BlockHashA[:],
		ev.BlockHashB[:],
		ev.VoteA.Signature,
		ev.VoteB.Signature,
	)
}

// EstimateEvidenceBytes returns a deterministic byte-size estimate for
// MaxBlockEvidenceBytes enforcement (pure integer, zero I/O).
func EstimateEvidenceBytes(ev *EquivocationEvidence) uint64 {
	if ev == nil {
		return 0
	}
	return 128 + uint64(len(ev.OffenderPubKey)) + uint64(len(ev.VoteA.Signature)) + uint64(len(ev.VoteB.Signature))
}

// ComputeEvidenceRoot computes the binary SHA-256 Merkle root of Block.Evidence
// using the canonical RFC 6962-separated Merkle tree (SPEC-003 §1.2 & §5.3).
func ComputeEvidenceRoot(evs []*EquivocationEvidence) ncrypto.Hash {
	if len(evs) == 0 {
		return ncrypto.ComputeMerkleRoot(nil)
	}
	leaves := make([]ncrypto.Hash, len(evs))
	for i, ev := range evs {
		leaves[i] = ev.Hash()
	}
	return ncrypto.ComputeMerkleRoot(leaves)
}

// VerifyEquivocationEvidence performs stateless cryptographic verification of a
// BFT double-sign proof (both ML-DSA-65 signatures, distinct BlockHashes, same
// round/height/voteType/genesis/validator).
func VerifyEquivocationEvidence(ev *EquivocationEvidence) error {
	if ev == nil || ev.Height == 0 || ev.GenesisHash.IsZero() {
		return fmt.Errorf("%w: nil evidence, zero genesis hash, or zero height", ErrInvalidEvidence)
	}
	if ev.VoteType != VoteTypePrevote && ev.VoteType != VoteTypeCommit {
		return fmt.Errorf("%w: invalid vote type %d", ErrInvalidEvidence, ev.VoteType)
	}
	if ev.BlockHashA == ev.BlockHashB {
		return fmt.Errorf("%w: conflicting block hashes must differ", ErrInvalidEvidence)
	}
	if ev.VoteA.ValidatorAddr != ev.VoteB.ValidatorAddr {
		return fmt.Errorf("%w: votes must belong to the same validator", ErrInvalidEvidence)
	}
	if ncrypto.AddressFromPublicKey(ev.OffenderPubKey) != ev.VoteA.ValidatorAddr {
		return fmt.Errorf("%w: offender pubkey does not match vote validator address", ErrInvalidEvidence)
	}
	if err := ncrypto.Verify(ev.OffenderPubKey, ContextBFTCommit, bftVoteSignBytes(ev.GenesisHash, ev.Height, ev.Round, ev.VoteType, ev.BlockHashA), ev.VoteA.Signature); err != nil {
		return fmt.Errorf("%w: vote A signature invalid: %v", ErrInvalidEvidence, err)
	}
	if ev.RoundB != 0 && ev.RoundB != ev.Round {
		return fmt.Errorf("%w: cross-round votes (round %d vs %d) are not equivocation in Wire v9", ErrInvalidEvidence, ev.Round, ev.RoundB)
	}
	if err := ncrypto.Verify(ev.OffenderPubKey, ContextBFTCommit, bftVoteSignBytes(ev.GenesisHash, ev.Height, ev.Round, ev.VoteType, ev.BlockHashB), ev.VoteB.Signature); err != nil {
		return fmt.Errorf("%w: vote B signature invalid: %v", ErrInvalidEvidence, err)
	}
	return nil
}

// evidencePool is a CometBFT-style verified evidence pool completely decoupled
// from the account-nonce transaction mempool. Keys are kept canonically sorted
// by (Height asc, Offender asc) so block assembly is strictly deterministic.
type evidencePool struct {
	byKey map[EquivocationKey]*EquivocationEvidence
	keys  []EquivocationKey
}

func newEvidencePool() *evidencePool {
	return &evidencePool{
		byKey: make(map[EquivocationKey]*EquivocationEvidence),
	}
}

func compareEquivocationKeys(a, b EquivocationKey) int {
	if a.Height < b.Height {
		return -1
	}
	if a.Height > b.Height {
		return 1
	}
	return bytes.Compare(a.Offender[:], b.Offender[:])
}

func (ep *evidencePool) clone() *evidencePool {
	if ep == nil {
		return newEvidencePool()
	}
	out := &evidencePool{
		byKey: make(map[EquivocationKey]*EquivocationEvidence, len(ep.byKey)),
		keys:  append([]EquivocationKey(nil), ep.keys...),
	}
	for _, k := range ep.keys {
		if ev, ok := ep.byKey[k]; ok {
			out.byKey[k] = ev.Clone()
		}
	}
	return out
}

func (ep *evidencePool) has(k EquivocationKey) bool {
	if ep == nil {
		return false
	}
	_, ok := ep.byKey[k]
	return ok
}

func (ep *evidencePool) add(ev *EquivocationEvidence) {
	k := ev.Key()
	if _, exists := ep.byKey[k]; exists {
		return
	}
	ep.byKey[k] = ev.Clone()
	// Binary insert into canonically sorted keys slice (Invariant #4).
	lo, hi := 0, len(ep.keys)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if compareEquivocationKeys(ep.keys[mid], k) < 0 {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	ep.keys = append(ep.keys, EquivocationKey{})
	copy(ep.keys[lo+1:], ep.keys[lo:])
	ep.keys[lo] = k
}

func (ep *evidencePool) remove(k EquivocationKey) {
	if ep == nil {
		return
	}
	if _, exists := ep.byKey[k]; !exists {
		return
	}
	delete(ep.byKey, k)
	lo, hi := 0, len(ep.keys)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if compareEquivocationKeys(ep.keys[mid], k) < 0 {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo < len(ep.keys) && ep.keys[lo] == k {
		ep.keys = append(ep.keys[:lo], ep.keys[lo+1:]...)
	}
}

func (ep *evidencePool) len() int {
	if ep == nil {
		return 0
	}
	return len(ep.keys)
}

func (c *Chain) ensureEvidencePool() *evidencePool {
	if c.evPool == nil {
		c.evPool = newEvidencePool()
	}
	return c.evPool
}

// EvidencePoolCount returns the number of verified pending equivocation
// evidences waiting in the independent CometBFT evidence pool.
func (c *Chain) EvidencePoolCount() int {
	if c.evPool == nil {
		return 0
	}
	return c.evPool.len()
}

// PendingEvidence returns deep copies of all verified pending evidence entries
// in canonical deterministic order (Consensus Invariant #4 & #5).
func (c *Chain) PendingEvidence() []*EquivocationEvidence {
	if c.evPool == nil || len(c.evPool.keys) == 0 {
		return nil
	}
	out := make([]*EquivocationEvidence, 0, len(c.evPool.keys))
	for _, k := range c.evPool.keys {
		if ev, ok := c.evPool.byKey[k]; ok {
			out = append(out, ev.Clone())
		}
	}
	return out
}

// SubmitEvidence verifies a BFT double-sign proof against chain state and
// admits it into the independent CometBFT evidence pool (deduplicated strictly
// by (offender, height)). Accepted evidence remains in the pool across blocks
// and rounds until included in a block, slashed, or expired.
func (c *Chain) SubmitEvidence(ev *EquivocationEvidence) error {
	if err := VerifyEquivocationEvidence(ev); err != nil {
		return err
	}
	nextHeight := c.Height() + 1
	if ev.Height == 0 || ev.Height > nextHeight {
		return fmt.Errorf("%w: evidence height %d out of bounds for next block %d", ErrStaleEvidence, ev.Height, nextHeight)
	}
	if genHash := c.GenesisHash(); ev.GenesisHash != genHash {
		return fmt.Errorf("%w: evidence genesis %s != chain genesis %s", ErrInvalidEvidence, ev.GenesisHash.Short(), genHash.Short())
	}
	if nextHeight-ev.Height >= c.schedule.EpochDuration() {
		return fmt.Errorf("%w: evidence age %d >= 1-epoch slashing window %d", ErrStaleEvidence, nextHeight-ev.Height, c.schedule.EpochDuration())
	}
	offender := ev.VoteA.ValidatorAddr
	vsAtH := c.validatorSetAtHeight[ev.Height]
	if ev.Height == nextHeight {
		vsAtH = c.validators
	}
	if vsAtH == nil || !vsAtH.HasValidator(offender) || !bytes.Equal(vsAtH.byAddr[offender].PubKey, ev.OffenderPubKey) {
		return fmt.Errorf("%w: offender %s was not a committee validator at height %d", ErrUnknownValidator, offender.Short(), ev.Height)
	}
	eqKey := ev.Key()
	if c.slashedEquivocations[eqKey.canonicalKey()] {
		return fmt.Errorf("%w: offender %s height %d", ErrDuplicateEvidence, offender.Short(), ev.Height)
	}
	ep := c.ensureEvidencePool()
	if ep.has(eqKey) {
		return fmt.Errorf("%w: offender %s height %d already in evidence pool", ErrDuplicateEvidence, offender.Short(), ev.Height)
	}
	if ep.len() >= DefaultMaxEvidencePoolSize {
		return fmt.Errorf("%w: evidence pool full (%d)", ErrMempoolFull, DefaultMaxEvidencePoolSize)
	}
	if c.autoSyncValidators {
		totalSlashable := c.validatorStakes[offender]
		for _, u := range c.unbondingQueue {
			if u.Validator == offender {
				totalSlashable += u.Amount
			}
		}
		if totalSlashable == 0 {
			return fmt.Errorf("%w: %s", ErrNothingToSlash, offender.Short())
		}
	}
	if c.wouldEmptyValidatorsOnRemoval(offender) {
		return fmt.Errorf("%w: slashing last validator %s would empty committee", ErrEmptyValidatorSet, offender.Short())
	}
	ep.add(ev)
	return nil
}

// selectPendingEvidenceForBlock selects up to MaxBlockEvidenceCount / MaxBlockEvidenceBytes
// verified evidences in canonical sorted order.
func (c *Chain) selectPendingEvidenceForBlock() []*EquivocationEvidence {
	if c.evPool == nil || len(c.evPool.keys) == 0 {
		return nil
	}
	var out []*EquivocationEvidence
	var totalBytes uint64
	for _, k := range c.evPool.keys {
		if len(out) >= MaxBlockEvidenceCount {
			break
		}
		ev := c.evPool.byKey[k]
		if ev == nil {
			continue
		}
		evBytes := EstimateEvidenceBytes(ev)
		if totalBytes+evBytes > MaxBlockEvidenceBytes {
			continue
		}
		out = append(out, ev.Clone())
		totalBytes += evBytes
	}
	return out
}

// pruneEvidencePool removes only evidences that have been slashed or expired
// (age >= EpochDuration at nextHeight = committedHeight + 1). Any still-valid
// unincluded evidence remains in the pool across blocks/rounds!
func (c *Chain) pruneEvidencePool(committedHeight uint64) {
	if c.evPool == nil || len(c.evPool.keys) == 0 {
		return
	}
	nextHeight := committedHeight + 1
	var toRemove []EquivocationKey
	for _, k := range c.evPool.keys {
		if c.slashedEquivocations[k.canonicalKey()] {
			toRemove = append(toRemove, k)
			continue
		}
		if nextHeight >= k.Height && nextHeight-k.Height >= c.schedule.EpochDuration() {
			toRemove = append(toRemove, k)
			continue
		}
	}
	for _, k := range toRemove {
		c.evPool.remove(k)
	}
}

// applyEvidence verifies and executes a single in-block EquivocationEvidence
// entry during block production or block replay (SPEC-003 §3.6, Round-6 P0 #2).
// Slashes 100% of offender's active + unbonding stake: 90% permanently burned,
// 10% awarded to proposerAddr (or 100% burned if proposerAddr == offender).
func (c *Chain) applyEvidence(ev *EquivocationEvidence, proposerAddr ncrypto.Address, height uint64) error {
	if err := VerifyEquivocationEvidence(ev); err != nil {
		return err
	}
	if ev.Height == 0 || ev.Height > height {
		return fmt.Errorf("%w: evidence height %d out of bounds for block %d", ErrStaleEvidence, ev.Height, height)
	}
	if genHash := c.GenesisHash(); ev.GenesisHash != genHash {
		return fmt.Errorf("%w: evidence genesis %s != chain genesis %s", ErrInvalidEvidence, ev.GenesisHash.Short(), genHash.Short())
	}
	// Strictly shorter than the 1-epoch unbonding period (max age = EpochDuration-1).
	if height-ev.Height >= c.schedule.EpochDuration() {
		return fmt.Errorf("%w: evidence age %d >= 1-epoch slashing window %d", ErrStaleEvidence, height-ev.Height, c.schedule.EpochDuration())
	}
	offender := ev.VoteA.ValidatorAddr
	vsAtH := c.validatorSetAtHeight[ev.Height]
	if ev.Height == height {
		vsAtH = c.validators
	}
	if vsAtH == nil || !vsAtH.HasValidator(offender) || !bytes.Equal(vsAtH.byAddr[offender].PubKey, ev.OffenderPubKey) {
		return fmt.Errorf("%w: offender %s was not a committee validator at height %d", ErrUnknownValidator, offender.Short(), ev.Height)
	}
	eqKey := ev.Key()
	if c.slashedEquivocations[eqKey.canonicalKey()] {
		return fmt.Errorf("%w: offender %s height %d", ErrDuplicateEvidence, offender.Short(), ev.Height)
	}
	totalSlashable := c.validatorStakes[offender]
	for _, u := range c.unbondingQueue {
		if u.Validator == offender {
			totalSlashable += u.Amount
		}
	}
	if totalSlashable == 0 {
		return fmt.Errorf("%w: %s", ErrNothingToSlash, offender.Short())
	}
	// Round-7 P1 #5: Reject any mutation (including slashing the last validator)
	// that would leave the BFT validator set empty.
	if c.wouldEmptyValidatorsOnRemoval(offender) {
		return fmt.Errorf("%w: slashing last validator %s would empty committee", ErrEmptyValidatorSet, offender.Short())
	}
	// 90% burned, 10% awarded to the block proposer (100% burned if proposer == offender).
	if proposerAddr != offender {
		bountyRecipient := proposerAddr
		if _, _, err := c.ledger.SlashBondWithBountyBps(offender, totalSlashable, &bountyRecipient, EquivocationProposerBps); err != nil {
			return err
		}
	} else {
		if _, _, err := c.ledger.SlashBondWithBountyBps(offender, totalSlashable, nil, 0); err != nil {
			return err
		}
	}
	delete(c.validatorStakes, offender)
	delete(c.validatorPubKeys, offender)
	c.blockTouchedExtra = append(c.blockTouchedExtra, offender)
	remainingQueue := c.unbondingQueue[:0]
	for _, u := range c.unbondingQueue {
		if u.Validator != offender {
			remainingQueue = append(remainingQueue, u)
		}
	}
	c.unbondingQueue = remainingQueue
	c.slashedEquivocations[eqKey.canonicalKey()] = true
	if err := c.rebuildStakedValidators(); err != nil {
		return err
	}
	return nil
}
