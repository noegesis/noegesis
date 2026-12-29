package ledger

import (
	"bytes"
	"errors"
	"fmt"
	"math/bits"
	"sort"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/protocol"
)

const (
	// ErrTotalVotingPowerExceeded is returned when the combined ActivePower
	// summed across ALL non-tombstoned bonded candidate addresses (including
	// unselected addresses ranked > protocol.MaxActiveValidators) exceeds
	// protocol.MaxTotalVotingPower (SPEC-003 §3.8.2 Combined Voting Power
	// Overflow Guard).
	ErrTotalVotingPowerExceeded = ncrypto.SentinelError("ledger: total candidate voting power exceeds MaxTotalVotingPower")
)

// collectCandidateAddrsV11 returns all unique addresses present in either
// BootstrapValidatorStakes or ValidatorStakes in canonical ascending byte
// order (Consensus Invariant #4: zero bare map iteration).
func collectCandidateAddrsV11(s *BondingStateV11) []ncrypto.Address {
	if s == nil {
		return nil
	}
	seen := make(map[ncrypto.Address]bool, len(s.BootstrapValidatorStakes)+len(s.ValidatorStakes))
	for _, addr := range ncrypto.SortedAddressKeys(s.BootstrapValidatorStakes) {
		seen[addr] = true
	}
	for _, addr := range ncrypto.SortedAddressKeys(s.ValidatorStakes) {
		seen[addr] = true
	}
	return ncrypto.SortedAddressKeys(seen)
}

// checkTotalCandidateActivePowerV11 verifies that the sum of ActivePower(v)
// across ALL non-tombstoned addresses (including addresses ranked > 256)
// does not overflow uint64 and does not exceed protocol.MaxTotalVotingPower.
// If extraAddr is non-nil, extraAmount is added to that address's ActivePower
// (for pre-mutation checks in ApplyValidatorStake without maintaining cached totals).
func checkTotalCandidateActivePowerV11(s *BondingStateV11, extraAddr *ncrypto.Address, extraAmount uint64) error {
	if s == nil {
		return nil
	}
	seen := make(map[ncrypto.Address]bool, len(s.BootstrapValidatorStakes)+len(s.ValidatorStakes)+1)
	for _, addr := range ncrypto.SortedAddressKeys(s.BootstrapValidatorStakes) {
		seen[addr] = true
	}
	for _, addr := range ncrypto.SortedAddressKeys(s.ValidatorStakes) {
		seen[addr] = true
	}
	if extraAddr != nil {
		seen[*extraAddr] = true
	}

	var total uint64
	for _, addr := range ncrypto.SortedAddressKeys(seen) {
		if s.TombstonedValidators[addr] {
			continue
		}
		ap, err := s.ActivePower(addr)
		if err != nil {
			return err
		}
		if extraAddr != nil && addr == *extraAddr && extraAmount > 0 {
			nextAP, carry := bits.Add64(ap, extraAmount, 0)
			if carry != 0 {
				return fmt.Errorf("%w: ActivePower overflow for %s", ErrBootstrapWeightOverflow, addr.Short())
			}
			ap = nextAP
		}
		if ap == 0 {
			continue
		}
		nextTotal, carry := bits.Add64(total, ap, 0)
		if carry != 0 || nextTotal > protocol.MaxTotalVotingPower {
			return fmt.Errorf("%w: combined candidate voting power exceeds MaxTotalVotingPower %d",
				ErrTotalVotingPowerExceeded, protocol.MaxTotalVotingPower)
		}
		total = nextTotal
	}
	return nil
}

// SelectActiveValidatorsV11 deterministically selects the Wire v11 active BFT
// committee from s (SPEC-003 §3.8.2 items 3–4, §4.5.8 (a)):
//   - Candidates: all addresses NOT in TombstonedValidators with ActivePower(v) > 0.
//   - Sums ActivePower across ALL candidates (including those ranked > 256) with
//     overflow-checked addition, returning ErrTotalVotingPowerExceeded if
//     sum > protocol.MaxTotalVotingPower (exact equality is accepted).
//   - Fails closed if any candidate is missing a public key in ValidatorPubKeys
//     or if AddressFromPublicKey(pubKey) != address (never silently skipped).
//   - Returns ErrEmptyValidatorSet if there are zero candidates.
//   - Sorts candidates by ActivePower descending, then raw 32-byte Address
//     ascending, truncates to top protocol.MaxActiveValidators (256), and builds
//     the canonical address-sorted ValidatorSet via NewValidatorSet with all
//     ProposerPriority initialized to 0.
//
// Pure function: never mutates s. Test-only until Wire v11 cutover (item 22).
func SelectActiveValidatorsV11(s *BondingStateV11) (*ValidatorSet, error) {
	if s == nil {
		return nil, ErrEmptyValidatorSet
	}
	addrs := collectCandidateAddrsV11(s)
	candidates := make([]Validator, 0, len(addrs))
	var totalAll uint64

	for _, addr := range addrs {
		if s.TombstonedValidators[addr] {
			continue
		}
		ap, err := s.ActivePower(addr)
		if err != nil {
			return nil, err
		}
		if ap == 0 {
			continue
		}
		nextTotal, carry := bits.Add64(totalAll, ap, 0)
		if carry != 0 || nextTotal > protocol.MaxTotalVotingPower {
			return nil, fmt.Errorf("%w: combined candidate voting power exceeds MaxTotalVotingPower %d",
				ErrTotalVotingPowerExceeded, protocol.MaxTotalVotingPower)
		}
		totalAll = nextTotal

		pk := s.ValidatorPubKeys[addr]
		if len(pk) == 0 || ncrypto.AddressFromPublicKey(pk) != addr {
			return nil, fmt.Errorf("%w: candidate validator %s missing or mismatched pubkey in ValidatorPubKeys",
				ncrypto.ErrAddressMismatch, addr.Short())
		}
		candidates = append(candidates, Validator{
			Address:          addr,
			PubKey:           append([]byte(nil), pk...),
			VotingPower:      ap,
			ProposerPriority: 0,
		})
	}
	if len(candidates) == 0 {
		return nil, ErrEmptyValidatorSet
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].VotingPower != candidates[j].VotingPower {
			return candidates[i].VotingPower > candidates[j].VotingPower
		}
		return bytes.Compare(candidates[i].Address[:], candidates[j].Address[:]) < 0
	})
	if len(candidates) > protocol.MaxActiveValidators {
		candidates = candidates[:protocol.MaxActiveValidators]
	}
	return NewValidatorSet(candidates)
}

// CommitteeStateV11 tracks the Wire v11 active BFT committee (V_{Tip+1}),
// pre-committed next-height committee (V_{Tip+2}), and retained historical
// governing committees across (Tip-EpochDuration, Tip] per CometBFT H+2
// pipeline semantics (SPEC-003 §4.5.1 #3–#4, docs/WIRE-V11-PLAN.md item 10).
//
// Test-only until Wire v11 cutover (item 22); not wired into Chain.
type CommitteeStateV11 struct {
	// SoloProposer is derived from the verified devnet genesis document.
	// GenesisDocHash already commits it. It is zero for every BFT committee.
	SoloProposer   ncrypto.Address
	Tip            uint64
	Validators     *ValidatorSet            // V_{Tip+1}
	NextValidators *ValidatorSet            // V_{Tip+2}
	History        map[uint64]*ValidatorSet // governing sets for (Tip-EpochDuration, Tip]
	EpochDuration  uint64
}

// NewCommitteeStateV11 initializes CommitteeStateV11 from a genesis
// BondingStateV11: selects V_0 via SelectActiveValidatorsV11 (all
// ProposerPriority = 0), sets Tip = 0 and Validators = NextValidators = V_0
// (matching SPEC-003 §3.8.3 Block #0 StateRoot layout). Returns
// ErrEmptyValidatorSet if the genesis committee is empty.
func NewCommitteeStateV11(genesis *BondingStateV11) (*CommitteeStateV11, error) {
	if genesis == nil {
		return nil, ErrEmptyValidatorSet
	}
	epDur := genesis.Schedule.EpochDuration()
	if epDur == 0 {
		return nil, fmt.Errorf("%w: EpochDuration must be > 0", ErrInvalidEpochSchedule)
	}
	v0, err := SelectActiveValidatorsV11(genesis)
	if err != nil {
		return nil, err
	}
	return &CommitteeStateV11{
		Tip:            0,
		Validators:     v0.Clone(),
		NextValidators: v0.Clone(),
		History:        make(map[uint64]*ValidatorSet),
		EpochDuration:  epDur,
	}, nil
}

// ValidatorSetAtHeight returns the governing ValidatorSet for height h:
//   - h == Tip+1: returns Validators (V_{Tip+1}), true;
//   - Tip-EpochDuration < h <= Tip: returns the retained historical set from History[h], true;
//   - all other heights (including 0, Tip+2, and pruned heights <= Tip-EpochDuration): returns nil, false.
//
// Matches the height semantics of Chain.validatorSetAtHeightV11 (Plan item 05).
func (c *CommitteeStateV11) ValidatorSetAtHeight(h uint64) (*ValidatorSet, bool) {
	if c == nil || h == 0 {
		return nil, false
	}
	if h == c.Tip+1 {
		if c.Validators == nil {
			return nil, false
		}
		return c.Validators.Clone(), true
	}
	if h <= c.Tip {
		vs, ok := c.History[h]
		if !ok || vs == nil {
			return nil, false
		}
		return vs.Clone(), true
	}
	return nil, false
}

// Clone returns an isolated deep copy of Validators, NextValidators, and History.
func (c *CommitteeStateV11) Clone() *CommitteeStateV11 {
	if c == nil {
		return nil
	}
	hist := make(map[uint64]*ValidatorSet, len(c.History))
	for _, h := range ncrypto.SortedKeys(c.History) {
		hist[h] = c.History[h].Clone()
	}
	return &CommitteeStateV11{
		SoloProposer:   c.SoloProposer,
		Tip:            c.Tip,
		Validators:     c.Validators.Clone(),
		NextValidators: c.NextValidators.Clone(),
		History:        hist,
		EpochDuration:  c.EpochDuration,
	}
}

// advanceBootstrapSunset evaluates SPEC-005 §5.2 on the post-transaction,
// post-maturity state. Only the projected weights are private to the
// projection. Committee selection reads the other fields without mutation.
func (s *BondingStateV11) advanceBootstrapSunset(epoch uint64) error {
	policy := s.SunsetParams
	if s.BootstrapSunsetCompleted || epoch < policy.SunsetMinEpoch {
		return nil
	}
	if s.BootstrapDecayStep >= policy.SunsetDecayEpochs {
		return fmt.Errorf("%w: invalid bootstrap decay step", ErrBondingConservation)
	}
	next := s.BootstrapDecayStep + 1
	projected := *s
	projected.BootstrapValidatorStakes = make(map[ncrypto.Address]uint64, len(s.BootstrapValidatorStakes))
	var burned uint64
	for _, addr := range ncrypto.SortedAddressKeys(s.BootstrapValidatorStakes) {
		current := s.BootstrapValidatorStakes[addr]
		// The quotient fits because the multiplier is smaller than D.
		hi, lo := bits.Mul64(s.BootstrapInitialStakes[addr], uint64(policy.SunsetDecayEpochs-next))
		target, _ := bits.Div64(hi, lo, uint64(policy.SunsetDecayEpochs))
		remaining := min(current, target)
		if remaining > 0 {
			projected.BootstrapValidatorStakes[addr] = remaining
		}
		burned += current - remaining
	}

	selected, err := SelectActiveValidatorsV11(&projected)
	if errors.Is(err, ErrEmptyValidatorSet) {
		// No projected quorum. The actual post-block set is checked separately.
		return nil
	}
	if err != nil {
		return err
	}
	if !projected.handoverEligible(selected) {
		return nil
	}
	s.BootstrapValidatorStakes = projected.BootstrapValidatorStakes
	s.TotalBootstrapBurned += burned
	s.BootstrapDecayStep = next
	if next == policy.SunsetDecayEpochs {
		s.BootstrapSunsetCompleted = true
		s.BootstrapSunsetEpoch = epoch
	}
	return nil
}

// The selector bounds the sum of all candidates by MaxInt64/8. All
// subtotals and the cross-products by two and three therefore fit in uint64.
func (s *BondingStateV11) handoverEligible(selected *ValidatorSet) bool {
	var totalPower, bonded, largestBond, online, qualifyingStake uint64
	var qualifyingCount uint32
	for _, v := range selected.Validators {
		stake := s.ValidatorStakes[v.Address]
		totalPower += v.VotingPower
		bonded += stake
		largestBond = max(largestBond, stake)
		if !s.WindowQualifiedV11(v.Address) {
			continue
		}
		online += s.BootstrapValidatorStakes[v.Address]
		if stake >= MinValidatorStakeNoets {
			qualifyingCount++
			qualifyingStake += stake
		}
	}
	return qualifyingStake >= s.SunsetParams.SunsetHandoverStakeNoets &&
		qualifyingCount >= s.SunsetParams.SunsetMinValidators &&
		bonded > 0 && 3*largestBond <= bonded &&
		3*(online+qualifyingStake) > 2*totalPower
}

// ExecuteBlockV11 atomically executes blockHeight == com.Tip+1 across bond and
// com in normative order (SPEC-003 §3.8.2 items 3–4, §4.5.1 #3–#4, §4.5.8 #2;
// SPEC-005 §5.2):
//  1. Step 1 (Cosmos BeginBlock order): update ValidatorSigningInfo on dryBond
//     strictly from header-committed lastCommit against V_{H-1} (fetched from
//     com.ValidatorSetAtHeight(blockHeight-1)); NEVER reads Block.QC.
//  2. Run dryBond.ExecuteBlock (Evidence -> Transactions -> Maturity);
//  3. At H_final, evaluate bootstrap decay on the projected committee.
//     Select the post-block top-256 active set via SelectActiveValidatorsV11
//     (single whole-block Non-Empty Committee Invariant returning ErrEmptyValidatorSet);
//  4. Record History[blockHeight] = old Validators, prune History entries with
//     height <= blockHeight-EpochDuration, promote Validators = old NextValidators,
//     compute NextValidators = selected.WithPrioritiesFrom(old NextValidators).CopyIncrementProposerPriority(1),
//     and set Tip = blockHeight.
//
// On any error, both bond (including ValidatorSigningInfo) and com remain
// completely unmodified. Test-only until Wire v11 cutover (item 22).
func ExecuteBlockV11(
	bond *BondingStateV11,
	com *CommitteeStateV11,
	blockHeight uint64,
	proposer ncrypto.Address,
	lastCommit *QuorumCertificate,
	evidence []*EquivocationEvidence,
	txs []*Tx,
) (BlockBondingReportV11, error) {
	return executeBlockV11(bond, com, blockHeight, proposer, lastCommit, evidence, txs, MaxBlockTxBytes)
}

func executeBlockV11(
	bond *BondingStateV11,
	com *CommitteeStateV11,
	blockHeight uint64,
	proposer ncrypto.Address,
	lastCommit *QuorumCertificate,
	evidence []*EquivocationEvidence,
	txs []*Tx,
	txByteBudget uint64,
) (BlockBondingReportV11, error) {
	if bond == nil || com == nil {
		return BlockBondingReportV11{}, fmt.Errorf("%w: nil BondingStateV11 or CommitteeStateV11", ErrInvalidTxPayload)
	}
	if blockHeight != com.Tip+1 {
		return BlockBondingReportV11{}, fmt.Errorf("%w: blockHeight %d != expected %d", ErrChainLinkBroken, blockHeight, com.Tip+1)
	}
	if com.Validators == nil || com.NextValidators == nil {
		return BlockBondingReportV11{}, ErrEmptyValidatorSet
	}

	// Reject oversized blocks before signing-window work or signature checks.
	if _, err := checkBlockTxBytesV11(txs, txByteBudget); err != nil {
		return BlockBondingReportV11{}, err
	}

	dryBond := bond.Clone()
	dryCom := com.Clone()

	if err := beginCommitteeBlockV11(dryBond, dryCom, blockHeight, lastCommit); err != nil {
		return BlockBondingReportV11{}, err
	}
	rep, err := dryBond.ExecuteBlock(blockHeight, proposer, evidence, txs)
	if err != nil {
		return BlockBondingReportV11{}, err
	}
	if err := finishCommitteeBlockV11(dryBond, dryCom, blockHeight); err != nil {
		return BlockBondingReportV11{}, err
	}
	*bond = *dryBond
	*com = *dryCom
	return rep, nil
}

func beginCommitteeBlockV11(dryBond *BondingStateV11, dryCom *CommitteeStateV11, blockHeight uint64, lastCommit *QuorumCertificate) error {
	// Step 1 (Cosmos BeginBlock order): deterministic signing-window update from
	// header-committed Block.LastCommit against V_{H-1} (never V_H, never Block.QC).
	var vPrev *ValidatorSet
	if blockHeight >= 2 {
		var ok bool
		vPrev, ok = dryCom.ValidatorSetAtHeight(blockHeight - 1)
		if !ok || vPrev == nil || len(vPrev.Validators) == 0 {
			return fmt.Errorf("%w: %w: missing previous validator set V_%d",
				ErrInvalidLastCommit, ErrInvalidBlock, blockHeight-1)
		}
	}
	return dryBond.ApplySigningWindowStepV11(blockHeight, vPrev, lastCommit)
}

func finishCommitteeBlockV11(dryBond *BondingStateV11, dryCom *CommitteeStateV11, blockHeight uint64) error {
	duration := dryBond.Schedule.EpochDuration()
	if duration == 0 {
		return ErrInvalidEpochSchedule
	}
	if blockHeight%duration == 0 {
		if err := dryBond.advanceBootstrapSunset(blockHeight / duration); err != nil {
			return err
		}
	}
	selected, err := SelectActiveValidatorsV11(dryBond)
	if err != nil {
		return err
	}

	// Snapshot the committee that governed blockHeight and prune expired history.
	dryCom.History[blockHeight] = dryCom.Validators.Clone()
	if dryCom.EpochDuration > 0 && blockHeight >= dryCom.EpochDuration {
		cutoff := blockHeight - dryCom.EpochDuration
		for _, h := range ncrypto.SortedKeys(dryCom.History) {
			if h <= cutoff {
				delete(dryCom.History, h)
			}
		}
	}

	// CometBFT H+2 transition: V_{H+1} <- old V_{H+1}; V_{H+2} inherits priorities from old V_{H+1}.
	oldNext := dryCom.NextValidators
	dryCom.Validators = oldNext.Clone()
	dryCom.NextValidators = selected.WithPrioritiesFrom(oldNext).CopyIncrementProposerPriority(1)
	dryCom.Tip = blockHeight

	return nil
}

// AssembleBlockV11 is a local block-assembly policy that filters candidate
// evidence (in given order) and then candidate transactions (in given order),
// testing each incremental addition via ExecuteBlockV11 on isolated clones:
//   - Evidence rejected specifically with ErrEmptyValidatorSet is returned in
//     deferredEvidence so the caller keeps it in the evidence pool until expiry
//     (SPEC-003 §3.8.2 item 4);
//   - Evidence rejected for any other reason and any rejected transactions are
//     dropped;
//   - Neither bond nor com is mutated;
//   - lastCommit is forwarded verbatim to each trial ExecuteBlockV11 call
//     (never reads Block.QC);
//   - The returned (evidence, txs) is guaranteed to pass ExecuteBlockV11 when
//     the base state itself is executable at blockHeight.
//
// Test-only until Wire v11 cutover (item 22).
func AssembleBlockV11(
	bond *BondingStateV11,
	com *CommitteeStateV11,
	blockHeight uint64,
	proposer ncrypto.Address,
	lastCommit *QuorumCertificate,
	evidenceCandidates []*EquivocationEvidence,
	txCandidates []*Tx,
) (evidence []*EquivocationEvidence, txs []*Tx, deferredEvidence []*EquivocationEvidence) {
	return assembleBlockV11(bond, com, blockHeight, proposer, lastCommit, evidenceCandidates, txCandidates, MaxBlockTxBytes, nil)
}

// AssembleBlockWithPolicyV11 lets local producers reject a trial body before
// replay, without passing a transport policy into consensus execution. The
// policy must treat its arguments as read-only. Test-only until item 22.
func AssembleBlockWithPolicyV11(
	bond *BondingStateV11,
	com *CommitteeStateV11,
	blockHeight uint64,
	proposer ncrypto.Address,
	lastCommit *QuorumCertificate,
	evidenceCandidates []*EquivocationEvidence,
	txCandidates []*Tx,
	fits func([]*EquivocationEvidence, []*Tx) bool,
) (evidence []*EquivocationEvidence, txs []*Tx, deferredEvidence []*EquivocationEvidence) {
	return assembleBlockV11(bond, com, blockHeight, proposer, lastCommit, evidenceCandidates, txCandidates, MaxBlockTxBytes, fits)
}

func assembleBlockV11(
	bond *BondingStateV11,
	com *CommitteeStateV11,
	blockHeight uint64,
	proposer ncrypto.Address,
	lastCommit *QuorumCertificate,
	evidenceCandidates []*EquivocationEvidence,
	txCandidates []*Tx,
	txByteBudget uint64,
	fits func([]*EquivocationEvidence, []*Tx) bool,
) (evidence []*EquivocationEvidence, txs []*Tx, deferredEvidence []*EquivocationEvidence) {
	if bond == nil || com == nil {
		return nil, nil, nil
	}

	for _, ev := range evidenceCandidates {
		trialEv := make([]*EquivocationEvidence, len(evidence)+1)
		copy(trialEv, evidence)
		trialEv[len(evidence)] = ev
		if fits != nil && !fits(trialEv, nil) {
			continue
		}
		trialBond := bond.Clone()
		trialCom := com.Clone()
		if _, err := executeBlockV11(trialBond, trialCom, blockHeight, proposer, lastCommit, trialEv, nil, txByteBudget); err != nil {
			if errors.Is(err, ErrEmptyValidatorSet) {
				deferredEvidence = append(deferredEvidence, ev)
			}
			continue
		}
		evidence = trialEv
	}

	for _, tx := range txCandidates {
		trialTxs := make([]*Tx, len(txs)+1)
		copy(trialTxs, txs)
		trialTxs[len(txs)] = tx
		if fits != nil && !fits(evidence, trialTxs) {
			continue
		}
		trialBond := bond.Clone()
		trialCom := com.Clone()
		if _, err := executeBlockV11(trialBond, trialCom, blockHeight, proposer, lastCommit, evidence, trialTxs, txByteBudget); err != nil {
			continue
		}
		txs = trialTxs
	}

	return evidence, txs, deferredEvidence
}
