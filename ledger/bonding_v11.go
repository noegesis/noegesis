package ledger

import (
	"fmt"
	"math/bits"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/protocol"
)

const (
	// ErrValidatorTombstoned is returned when a permanently tombstoned
	// validator attempts to stake via TxValidatorStake (SPEC-003 §3.6).
	ErrValidatorTombstoned = ncrypto.SentinelError("ledger: validator is permanently tombstoned")

	// ErrBootstrapWeightBounds is returned when genesis initial bootstrap
	// voting power violates MinValidatorStakeNoets <= InitialBootstrapWeight <=
	// min(MaxBootstrapVotingPower, S_handover) or overflows uint64 (SPEC-003 §3.8.2).
	ErrBootstrapWeightBounds = ncrypto.SentinelError("ledger: initial bootstrap voting power out of bounds")

	// ErrBootstrapWeightOverflow is returned on uint64 overflow in Wire v11
	// bootstrap weight or combined ActivePower arithmetic.
	ErrBootstrapWeightOverflow = ncrypto.SentinelError("ledger: bootstrap weight or active voting power overflow")

	// ErrBondingConservation is returned when Wire v11 dual conservation
	// (NOE supply/bond conservation or non-spendable bootstrap weight
	// conservation) is violated (SPEC-003 §3.8.2 item 5).
	ErrBondingConservation = ncrypto.SentinelError("ledger: Wire v11 dual bonding conservation violated")
)

// BootstrapUnbondingEntry records non-spendable genesis bootstrap voting weight
// in the 1-epoch slashable exit queue (SPEC-003 §3.6 & §3.8.2). Unlike
// UnbondingEntry, matured bootstrap entries are permanently destroyed into
// TotalBootstrapBurned and NEVER unlock into liquid Balances or LockedBonds.
type BootstrapUnbondingEntry struct {
	Validator    ncrypto.Address
	Amount       uint64
	UnlockHeight uint64
}

// BootstrapGenesisValidatorV11 is a genesis committee member entry used to
// initialize non-spendable bootstrap weight in BondingStateV11.
type BootstrapGenesisValidatorV11 struct {
	Address     ncrypto.Address
	PubKey      []byte
	VotingPower uint64
}

// SlashResultV11 reports the exact NOE and bootstrap weight accounting deltas
// produced by executing a single verified EquivocationEvidence.
type SlashResultV11 struct {
	Offender          ncrypto.Address
	NOESlashed        uint64
	NOEBurned         uint64
	NOEProposerReward uint64
	BootstrapBurned   uint64
}

// BlockBondingReportV11 summarizes all evidence slashing results executed
// during BondingStateV11.ExecuteBlock.
type BlockBondingReportV11 struct {
	Slashes []SlashResultV11
}

// BondingStateV11 implements standalone Wire v11 dual-track validator bonding,
// unbonding, maturity, equivocation slashing, permanent tombstoning, and dual
// conservation (SPEC-003 §3.6, §3.8.2 items 1–5; SPEC-005 §5.2;
// docs/WIRE-V11-PLAN.md item 09).
//
// Test-only until Wire v11 cutover (item 22); not wired into Chain or any v10
// production execution path.
type BondingStateV11 struct {
	Network      string
	Schedule     EpochSchedule
	Policy       protocol.NichePolicy
	SunsetParams protocol.SunsetPolicyParams

	// NOE side: reuses protocol.Ledger for liquid Balances, LockedBonds,
	// TotalGenesis, TotalMinted, TotalBurned, and CheckConservationFull.
	Ledger           *protocol.Ledger
	ValidatorStakes  map[ncrypto.Address]uint64
	ValidatorPubKeys map[ncrypto.Address][]byte
	UnbondingQueue   []UnbondingEntry

	// Non-spendable genesis bootstrap weight side (never convertible to NOE).
	BootstrapInitialStakes   map[ncrypto.Address]uint64
	BootstrapValidatorStakes map[ncrypto.Address]uint64
	BootstrapUnbondingQueue  []BootstrapUnbondingEntry
	InitialBootstrapWeight   uint64
	TotalBootstrapBurned     uint64
	BootstrapDecayStep       uint32
	BootstrapSunsetCompleted bool
	BootstrapSunsetEpoch     uint64

	// Permanent tombstones and (Offender, Height) evidence deduplication.
	TombstonedValidators map[ncrypto.Address]bool
	SlashedEquivocations map[string]bool

	// Deterministic signing-window state updated as Step 1 of ApplyBlock from
	// header-committed Block.LastCommit (SPEC-005 §5.2, Wire v11 Plan item 12).
	ValidatorSigningInfo map[ncrypto.Address]SigningInfoV11
}

// ValidateBootstrapGenesisWeightsV11 validates per-validator minimum voting
// power (>= MinValidatorStakeNoets), overflow-checked cumulative sum, and
// normative bounds MinValidatorStakeNoets <= sum <= min(MaxBootstrapVotingPower,
// sunset.SunsetHandoverStakeNoets) (SPEC-003 §3.8.2 item 1, SPEC-005 §5.2).
// Shared by NewBondingStateV11 (item 09) and node.VerifyGenesisFileV11 (item 08).
func ValidateBootstrapGenesisWeightsV11(powers []uint64, sunset protocol.SunsetPolicyParams) (uint64, error) {
	if len(powers) == 0 {
		return 0, ErrEmptyValidatorSet
	}
	var totalBoot uint64
	for i, power := range powers {
		if power < MinValidatorStakeNoets {
			return 0, fmt.Errorf("%w: genesis validator %d voting_power %d < MinValidatorStakeNoets %d",
				ErrBootstrapWeightBounds, i, power, MinValidatorStakeNoets)
		}
		nextTotal, carry := bits.Add64(totalBoot, power, 0)
		if carry != 0 {
			return 0, fmt.Errorf("%w: genesis bootstrap voting power sum overflows uint64", ErrBootstrapWeightOverflow)
		}
		totalBoot = nextTotal
	}
	upperBound := protocol.MaxBootstrapVotingPower
	if sunset.SunsetHandoverStakeNoets < upperBound {
		upperBound = sunset.SunsetHandoverStakeNoets
	}
	if totalBoot < MinValidatorStakeNoets || totalBoot > upperBound {
		return 0, fmt.Errorf("%w: InitialBootstrapWeight %d out of [%d, %d] (MaxBootstrapVotingPower=%d, S_handover=%d)",
			ErrBootstrapWeightBounds, totalBoot, MinValidatorStakeNoets, upperBound,
			protocol.MaxBootstrapVotingPower, sunset.SunsetHandoverStakeNoets)
	}
	return totalBoot, nil
}

// NewBondingStateV11 initializes a Wire v11 genesis BondingStateV11 enforcing:
//   - strict zero premine (TotalGenesis == 0) on testnet and mainnet;
//   - per-validator VotingPower >= MinValidatorStakeNoets, unique addresses,
//     and Address == AddressFromPublicKey(PubKey);
//   - only single-proposer devnet may have an empty committee and zero bootstrap weight;
//   - for a non-empty committee, an overflow-checked cumulative sum satisfying
//     MinValidatorStakeNoets <= InitialBootstrapWeight <= min(MaxBootstrapVotingPower, S_handover);
//   - public-network validators start with zero balances and locked bonds.
func NewBondingStateV11(
	network string,
	schedule EpochSchedule,
	policy protocol.NichePolicy,
	sunset protocol.SunsetPolicyParams,
	genesisCommittee []BootstrapGenesisValidatorV11,
	devnetGenesisBalances map[ncrypto.Address]uint64,
) (*BondingStateV11, error) {
	switch network {
	case "mainnet", "testnet", "devnet":
	default:
		return nil, fmt.Errorf("%w: unsupported network %q", protocol.ErrInvalidPolicy, network)
	}
	if err := schedule.Validate(); err != nil {
		return nil, err
	}
	if policy.PhaseDurations != schedule.ToPhaseDurations() {
		return nil, fmt.Errorf("%w: schedule PhaseDurations != policy PhaseDurations", protocol.ErrInvalidPolicy)
	}
	if err := protocol.ValidatePolicyV3(policy, sunset); err != nil {
		return nil, err
	}
	if len(genesisCommittee) == 0 && network != "devnet" {
		return nil, ErrEmptyValidatorSet
	}

	led := protocol.NewLedger()
	if network == "testnet" || network == "mainnet" {
		for _, addr := range ncrypto.SortedAddressKeys(devnetGenesisBalances) {
			if devnetGenesisBalances[addr] > 0 {
				return nil, fmt.Errorf("%w: non-zero genesis balance forbidden on %s (zero premine)", protocol.ErrInvalidPolicy, network)
			}
		}
	} else if len(devnetGenesisBalances) > 0 {
		addrs := ncrypto.SortedAddressKeys(devnetGenesisBalances)
		led.SeedGenesisBalances(addrs, devnetGenesisBalances)
	}

	bootInitial := make(map[ncrypto.Address]uint64, len(genesisCommittee))
	bootActive := make(map[ncrypto.Address]uint64, len(genesisCommittee))
	valPubs := make(map[ncrypto.Address][]byte, len(genesisCommittee))
	powers := make([]uint64, 0, len(genesisCommittee))

	for i, gv := range genesisCommittee {
		if len(gv.PubKey) == 0 || ncrypto.AddressFromPublicKey(gv.PubKey) != gv.Address {
			return nil, fmt.Errorf("%w: genesis validator %d address/pubkey mismatch", ncrypto.ErrAddressMismatch, i)
		}
		if _, dup := bootInitial[gv.Address]; dup {
			return nil, fmt.Errorf("%w: duplicate genesis validator %s", ErrDuplicateValidator, gv.Address.Short())
		}
		powers = append(powers, gv.VotingPower)
		bootInitial[gv.Address] = gv.VotingPower
		bootActive[gv.Address] = gv.VotingPower
		valPubs[gv.Address] = append([]byte(nil), gv.PubKey...)
	}

	// Only single-proposer devnet has no bootstrap weight. Every non-empty
	// committee, including a devnet BFT committee, uses the same bounds.
	var totalBoot uint64
	if len(powers) > 0 {
		var err error
		totalBoot, err = ValidateBootstrapGenesisWeightsV11(powers, sunset)
		if err != nil {
			return nil, err
		}
	}

	s := &BondingStateV11{
		Network:                  network,
		Schedule:                 schedule,
		Policy:                   policy,
		SunsetParams:             sunset,
		Ledger:                   led,
		ValidatorStakes:          make(map[ncrypto.Address]uint64),
		ValidatorPubKeys:         valPubs,
		UnbondingQueue:           nil,
		BootstrapInitialStakes:   bootInitial,
		BootstrapValidatorStakes: bootActive,
		BootstrapUnbondingQueue:  nil,
		InitialBootstrapWeight:   totalBoot,
		TotalBootstrapBurned:     0,
		BootstrapDecayStep:       0,
		TombstonedValidators:     make(map[ncrypto.Address]bool),
		SlashedEquivocations:     make(map[string]bool),
		ValidatorSigningInfo:     make(map[ncrypto.Address]SigningInfoV11),
	}
	return s, nil
}

// Clone returns an isolated deep copy of all maps, both unbonding queues, and
// the underlying protocol.Ledger.
func (s *BondingStateV11) Clone() *BondingStateV11 {
	if s == nil {
		return nil
	}
	valStakes := make(map[ncrypto.Address]uint64, len(s.ValidatorStakes))
	for _, addr := range ncrypto.SortedAddressKeys(s.ValidatorStakes) {
		valStakes[addr] = s.ValidatorStakes[addr]
	}
	valPubs := make(map[ncrypto.Address][]byte, len(s.ValidatorPubKeys))
	for _, addr := range ncrypto.SortedAddressKeys(s.ValidatorPubKeys) {
		valPubs[addr] = append([]byte(nil), s.ValidatorPubKeys[addr]...)
	}
	var unbonding []UnbondingEntry
	if len(s.UnbondingQueue) > 0 {
		unbonding = make([]UnbondingEntry, len(s.UnbondingQueue))
		copy(unbonding, s.UnbondingQueue)
	}
	bootInit := make(map[ncrypto.Address]uint64, len(s.BootstrapInitialStakes))
	for _, addr := range ncrypto.SortedAddressKeys(s.BootstrapInitialStakes) {
		bootInit[addr] = s.BootstrapInitialStakes[addr]
	}
	bootActive := make(map[ncrypto.Address]uint64, len(s.BootstrapValidatorStakes))
	for _, addr := range ncrypto.SortedAddressKeys(s.BootstrapValidatorStakes) {
		bootActive[addr] = s.BootstrapValidatorStakes[addr]
	}
	var bootUnbonding []BootstrapUnbondingEntry
	if len(s.BootstrapUnbondingQueue) > 0 {
		bootUnbonding = make([]BootstrapUnbondingEntry, len(s.BootstrapUnbondingQueue))
		copy(bootUnbonding, s.BootstrapUnbondingQueue)
	}
	tombstoned := make(map[ncrypto.Address]bool, len(s.TombstonedValidators))
	for _, addr := range ncrypto.SortedAddressKeys(s.TombstonedValidators) {
		tombstoned[addr] = s.TombstonedValidators[addr]
	}
	slashed := make(map[string]bool, len(s.SlashedEquivocations))
	for _, k := range ncrypto.SortedKeys(s.SlashedEquivocations) {
		slashed[k] = s.SlashedEquivocations[k]
	}
	signingInfo := make(map[ncrypto.Address]SigningInfoV11, len(s.ValidatorSigningInfo))
	for _, addr := range ncrypto.SortedAddressKeys(s.ValidatorSigningInfo) {
		signingInfo[addr] = s.ValidatorSigningInfo[addr].Clone()
	}
	return &BondingStateV11{
		Network:                  s.Network,
		Schedule:                 s.Schedule,
		Policy:                   s.Policy,
		SunsetParams:             s.SunsetParams,
		Ledger:                   s.Ledger.Clone(),
		ValidatorStakes:          valStakes,
		ValidatorPubKeys:         valPubs,
		UnbondingQueue:           unbonding,
		BootstrapInitialStakes:   bootInit,
		BootstrapValidatorStakes: bootActive,
		BootstrapUnbondingQueue:  bootUnbonding,
		InitialBootstrapWeight:   s.InitialBootstrapWeight,
		TotalBootstrapBurned:     s.TotalBootstrapBurned,
		BootstrapDecayStep:       s.BootstrapDecayStep,
		BootstrapSunsetCompleted: s.BootstrapSunsetCompleted,
		BootstrapSunsetEpoch:     s.BootstrapSunsetEpoch,
		TombstonedValidators:     tombstoned,
		SlashedEquivocations:     slashed,
		ValidatorSigningInfo:     signingInfo,
	}
}

// ActivePower returns BootstrapValidatorStakes[addr] + ValidatorStakes[addr]
// using overflow-checked uint64 addition (SPEC-003 §3.8.2 item 3).
func (s *BondingStateV11) ActivePower(addr ncrypto.Address) (uint64, error) {
	if s == nil {
		return 0, nil
	}
	b := s.BootstrapValidatorStakes[addr]
	n := s.ValidatorStakes[addr]
	sum, carry := bits.Add64(b, n, 0)
	if carry != 0 {
		return 0, fmt.Errorf("%w: ActivePower overflow for %s (%d + %d)", ErrBootstrapWeightOverflow, addr.Short(), b, n)
	}
	return sum, nil
}

// ApplyValidatorStake executes a Wire v11 TxValidatorStake against s:
//   - Defensive pubkey check: pubKey must be non-empty and match sender (ErrInvalidTxPayload).
//   - Tombstone check runs STRICTLY BEFORE balance checks (ErrValidatorTombstoned).
//   - Deducts amount + fee; locks amount into Ledger LockedBonds and adds to
//     ValidatorStakes[sender].
//   - Post-stake ValidatorStakes[sender] MUST be >= MinValidatorStakeNoets
//     (NOE portion only; bootstrap weight does NOT count toward the NOE stake floor).
//   - Post-stake sum of ActivePower across ALL non-tombstoned addresses MUST be
//     <= protocol.MaxTotalVotingPower (ErrTotalVotingPowerExceeded, SPEC-003 §3.8.2).
//   - Never modifies any bootstrap weight field.
func (s *BondingStateV11) ApplyValidatorStake(sender ncrypto.Address, pubKey []byte, amount, fee uint64, proposer ncrypto.Address) error {
	if s == nil || s.Ledger == nil {
		return fmt.Errorf("%w: nil BondingStateV11", ErrInvalidTxPayload)
	}
	if amount == 0 {
		return fmt.Errorf("%w: validator stake amount must be > 0", ErrInvalidTxPayload)
	}
	// Architect ruling (item 10): defensive pubkey check guarantees SelectActiveValidatorsV11
	// never encounters a bonded candidate with a missing or mismatched pubkey.
	if len(pubKey) == 0 || ncrypto.AddressFromPublicKey(pubKey) != sender {
		return fmt.Errorf("%w: validator stake pubkey missing or does not match sender %s", ErrInvalidTxPayload, sender.Short())
	}
	// Architect ruling: permanent tombstone check runs BEFORE balance check.
	if s.TombstonedValidators[sender] {
		return fmt.Errorf("%w: %s", ErrValidatorTombstoned, sender.Short())
	}
	totalCost, carry := bits.Add64(amount, fee, 0)
	if carry != 0 || s.Ledger.BalanceOf(sender) < totalCost {
		return ErrInsufficientFunds
	}
	// Architect ruling: MinValidatorStakeNoets floor checks NOE ValidatorStakes only.
	newNOEStake, carry := bits.Add64(s.ValidatorStakes[sender], amount, 0)
	if carry != 0 || newNOEStake < MinValidatorStakeNoets {
		return fmt.Errorf("%w: total NOE stake %d < min %d", ErrInsufficientStake, newNOEStake, MinValidatorStakeNoets)
	}
	if _, carry := bits.Add64(s.BootstrapValidatorStakes[sender], newNOEStake, 0); carry != 0 {
		return fmt.Errorf("%w: ActivePower overflow for %s", ErrBootstrapWeightOverflow, sender.Short())
	}
	// SPEC-003 §3.8.2 Combined Voting Power Overflow Guard: single pass over all
	// non-tombstoned bonded addresses on the proposed post-stake state (no cached sum).
	if err := checkTotalCandidateActivePowerV11(s, &sender, amount); err != nil {
		return err
	}
	if err := s.Ledger.LockBond(sender, amount); err != nil {
		return err
	}
	if fee > 0 {
		if _, err := s.Ledger.CollectFee(sender, proposer, fee, FeeBurnBps); err != nil {
			_ = s.Ledger.UnlockBond(sender, amount)
			return err
		}
	}
	s.ValidatorStakes[sender] = newNOEStake
	s.ValidatorPubKeys[sender] = append([]byte(nil), pubKey...)
	return nil
}

// ApplyValidatorUnstake executes a Wire v11 TxValidatorUnstake against s
// (SPEC-003 §3.6 items 1–3):
//   - Deducts non-spendable BootstrapValidatorStakes first (into
//     BootstrapUnbondingQueue), and only any remainder from real NOE
//     ValidatorStakes (into UnbondingQueue). A single unstake spanning both
//     weights creates two entries, both with UnlockHeight = blockHeight + EpochDuration.
//   - Returns ErrInsufficientStakedAmount if amount > ActivePower(sender).
//   - Post-unstake ActivePower MUST be 0 or >= MinValidatorStakeNoets (checked
//     against combined ActivePower, not NOE alone).
//   - Does NOT check ErrLastValidatorCannotLeave (deferred to whole-block check
//     in item 10 / SPEC-003 §3.8.2 item 4).
func (s *BondingStateV11) ApplyValidatorUnstake(sender ncrypto.Address, amount, fee uint64, proposer ncrypto.Address, blockHeight uint64) error {
	if s == nil || s.Ledger == nil {
		return fmt.Errorf("%w: nil BondingStateV11", ErrInvalidTxPayload)
	}
	if amount == 0 {
		return fmt.Errorf("%w: validator unstake amount must be > 0", ErrInvalidTxPayload)
	}
	if s.Ledger.BalanceOf(sender) < fee {
		return ErrInsufficientFunds
	}
	activePower, err := s.ActivePower(sender)
	if err != nil {
		return err
	}
	if amount > activePower {
		return fmt.Errorf("%w: have %d, want %d", ErrInsufficientStakedAmount, activePower, amount)
	}
	// Architect ruling: remaining stake floor checks combined ActivePower.
	remActive := activePower - amount
	if remActive > 0 && remActive < MinValidatorStakeNoets {
		return fmt.Errorf("%w: remaining active power %d < min %d (unstake full amount to exit)", ErrInsufficientStake, remActive, MinValidatorStakeNoets)
	}
	unlockHeight, carry := bits.Add64(blockHeight, s.Schedule.EpochDuration(), 0)
	if carry != 0 {
		return fmt.Errorf("%w: unbonding unlockHeight overflow", ErrInvalidEpochSchedule)
	}
	if fee > 0 {
		if _, err := s.Ledger.CollectFee(sender, proposer, fee, FeeBurnBps); err != nil {
			return err
		}
	}

	curBoot := s.BootstrapValidatorStakes[sender]
	bootDeduct := amount
	if bootDeduct > curBoot {
		bootDeduct = curBoot
	}
	noeDeduct := amount - bootDeduct

	if bootDeduct > 0 {
		remBoot := curBoot - bootDeduct
		if remBoot == 0 {
			delete(s.BootstrapValidatorStakes, sender)
		} else {
			s.BootstrapValidatorStakes[sender] = remBoot
		}
		s.BootstrapUnbondingQueue = append(s.BootstrapUnbondingQueue, BootstrapUnbondingEntry{
			Validator:    sender,
			Amount:       bootDeduct,
			UnlockHeight: unlockHeight,
		})
	}
	if noeDeduct > 0 {
		remNOE := s.ValidatorStakes[sender] - noeDeduct
		if remNOE == 0 {
			delete(s.ValidatorStakes, sender)
		} else {
			s.ValidatorStakes[sender] = remNOE
		}
		s.UnbondingQueue = append(s.UnbondingQueue, UnbondingEntry{
			Validator:    sender,
			Amount:       noeDeduct,
			UnlockHeight: unlockHeight,
		})
	}
	if remActive == 0 {
		delete(s.ValidatorPubKeys, sender)
	}
	return nil
}

// ApplyTransfer executes a liquid NOE transfer plus fee on s.Ledger.
func (s *BondingStateV11) ApplyTransfer(sender, to ncrypto.Address, amount, fee uint64, proposer ncrypto.Address) error {
	if s == nil || s.Ledger == nil {
		return fmt.Errorf("%w: nil BondingStateV11", ErrInvalidTxPayload)
	}
	totalCost, carry := bits.Add64(amount, fee, 0)
	if carry != 0 || s.Ledger.BalanceOf(sender) < totalCost {
		return ErrInsufficientFunds
	}
	if amount > 0 {
		if err := s.Ledger.Transfer(sender, to, amount); err != nil {
			return err
		}
	}
	if fee > 0 {
		if _, err := s.Ledger.CollectFee(sender, proposer, fee, FeeBurnBps); err != nil {
			return err
		}
	}
	return nil
}

// ApplyTx dispatches TxValidatorStake, TxValidatorUnstake, and TxTransfer
// against s for blockHeight.
func (s *BondingStateV11) ApplyTx(tx *Tx, proposer ncrypto.Address, blockHeight uint64) error {
	if tx == nil {
		return ErrNilTx
	}
	switch tx.Type {
	case TxValidatorStake:
		return s.ApplyValidatorStake(tx.Sender, tx.SenderPubKey, tx.Amount, tx.Fee, proposer)
	case TxValidatorUnstake:
		return s.ApplyValidatorUnstake(tx.Sender, tx.Amount, tx.Fee, proposer, blockHeight)
	case TxTransfer:
		return s.ApplyTransfer(tx.Sender, tx.To, tx.Amount, tx.Fee, proposer)
	default:
		return fmt.Errorf("%w: unsupported tx type %s in BondingStateV11", ErrInvalidTxPayload, tx.Type)
	}
}

// ReleaseMaturedUnbondings processes both unbonding queues at blockHeight
// (strictly AFTER evidence and transactions in the same block):
//   - UnbondingQueue entries with UnlockHeight <= blockHeight unlock into liquid Balances;
//   - BootstrapUnbondingQueue entries with UnlockHeight <= blockHeight are permanently
//     burned into TotalBootstrapBurned and NEVER enter Balances or LockedBonds.
func (s *BondingStateV11) ReleaseMaturedUnbondings(blockHeight uint64) error {
	if s == nil || s.Ledger == nil {
		return fmt.Errorf("%w: nil BondingStateV11", ErrInvalidTxPayload)
	}
	if len(s.UnbondingQueue) > 0 {
		remaining := make([]UnbondingEntry, 0, len(s.UnbondingQueue))
		for _, u := range s.UnbondingQueue {
			if u.UnlockHeight <= blockHeight {
				if err := s.Ledger.UnlockBond(u.Validator, u.Amount); err != nil {
					return err
				}
			} else {
				remaining = append(remaining, u)
			}
		}
		s.UnbondingQueue = remaining
	}
	if len(s.BootstrapUnbondingQueue) > 0 {
		remaining := make([]BootstrapUnbondingEntry, 0, len(s.BootstrapUnbondingQueue))
		for _, u := range s.BootstrapUnbondingQueue {
			if u.UnlockHeight <= blockHeight {
				nextBurned, carry := bits.Add64(s.TotalBootstrapBurned, u.Amount, 0)
				if carry != 0 {
					return fmt.Errorf("%w: TotalBootstrapBurned overflow", ErrBootstrapWeightOverflow)
				}
				s.TotalBootstrapBurned = nextBurned
			} else {
				remaining = append(remaining, u)
			}
		}
		s.BootstrapUnbondingQueue = remaining
	}
	return nil
}

// ApplyEvidence executes a single pre-validated (ValidateEvidenceV11 block mode)
// EquivocationEvidence against s (SPEC-003 §3.6 & §3.8.2 item 4):
//   - Deduplicates (Offender, Height) in SlashedEquivocations (ErrDuplicateEvidence).
//   - Slashes 100% of noeSlashable (ValidatorStakes + unmatured UnbondingQueue):
//     proposer reward = floor(noeSlashable * 1000 / 10000), remainder burned
//     (100% burned when proposer == offender).
//   - Slashes 100% of bootstrapSlashable (BootstrapValidatorStakes + unmatured
//     BootstrapUnbondingQueue): 100% burned into TotalBootstrapBurned, 0 NOE reward.
//   - Always records offender in TombstonedValidators and (Offender, Height) in
//     SlashedEquivocations even when both slashable totals are 0.
func (s *BondingStateV11) ApplyEvidence(ev *EquivocationEvidence, proposer ncrypto.Address) (SlashResultV11, error) {
	if s == nil || s.Ledger == nil || ev == nil || ev.Height == 0 {
		return SlashResultV11{}, fmt.Errorf("%w: nil state or invalid evidence", ErrInvalidEvidence)
	}
	offender := ev.VoteA.ValidatorAddr
	eqKey := ev.Key().canonicalKey()
	if s.SlashedEquivocations[eqKey] {
		return SlashResultV11{}, fmt.Errorf("%w: offender %s height %d", ErrDuplicateEvidence, offender.Short(), ev.Height)
	}

	// 1. Collect all slashable real NOE (active + unmatured unbonding queue).
	noeSlashable := s.ValidatorStakes[offender]
	for _, u := range s.UnbondingQueue {
		if u.Validator == offender {
			next, carry := bits.Add64(noeSlashable, u.Amount, 0)
			if carry != 0 {
				return SlashResultV11{}, fmt.Errorf("%w: noeSlashable overflow", ErrBootstrapWeightOverflow)
			}
			noeSlashable = next
		}
	}

	// 2. Collect all slashable non-spendable bootstrap weight (active + unmatured queue).
	bootSlashable := s.BootstrapValidatorStakes[offender]
	for _, u := range s.BootstrapUnbondingQueue {
		if u.Validator == offender {
			next, carry := bits.Add64(bootSlashable, u.Amount, 0)
			if carry != 0 {
				return SlashResultV11{}, fmt.Errorf("%w: bootstrapSlashable overflow", ErrBootstrapWeightOverflow)
			}
			bootSlashable = next
		}
	}

	// 3. Slash real NOE via protocol.Ledger.SlashBondWithBountyBps (floor reward,
	//    remainder merged into burned; 100% burned if proposer == offender).
	var noeBurned, noeReward uint64
	if noeSlashable > 0 {
		var err error
		if proposer != offender {
			beneficiary := proposer
			noeBurned, noeReward, err = s.Ledger.SlashBondWithBountyBps(offender, noeSlashable, &beneficiary, EquivocationProposerBps)
		} else {
			noeBurned, noeReward, err = s.Ledger.SlashBondWithBountyBps(offender, noeSlashable, nil, 0)
		}
		if err != nil {
			return SlashResultV11{}, err
		}
	}
	delete(s.ValidatorStakes, offender)
	if len(s.UnbondingQueue) > 0 {
		remNOEQ := make([]UnbondingEntry, 0, len(s.UnbondingQueue))
		for _, u := range s.UnbondingQueue {
			if u.Validator != offender {
				remNOEQ = append(remNOEQ, u)
			}
		}
		s.UnbondingQueue = remNOEQ
	}

	// 4. Permanently burn non-spendable bootstrap weight (0 liquid NOE minted/rewarded).
	if bootSlashable > 0 {
		nextBurned, carry := bits.Add64(s.TotalBootstrapBurned, bootSlashable, 0)
		if carry != 0 {
			return SlashResultV11{}, fmt.Errorf("%w: TotalBootstrapBurned overflow", ErrBootstrapWeightOverflow)
		}
		s.TotalBootstrapBurned = nextBurned
	}
	delete(s.BootstrapValidatorStakes, offender)
	if len(s.BootstrapUnbondingQueue) > 0 {
		remBootQ := make([]BootstrapUnbondingEntry, 0, len(s.BootstrapUnbondingQueue))
		for _, u := range s.BootstrapUnbondingQueue {
			if u.Validator != offender {
				remBootQ = append(remBootQ, u)
			}
		}
		s.BootstrapUnbondingQueue = remBootQ
	}

	delete(s.ValidatorPubKeys, offender)
	s.TombstonedValidators[offender] = true
	s.SlashedEquivocations[eqKey] = true

	return SlashResultV11{
		Offender:          offender,
		NOESlashed:        noeSlashable,
		NOEBurned:         noeBurned,
		NOEProposerReward: noeReward,
		BootstrapBurned:   bootSlashable,
	}, nil
}

// ExecuteBlock executes the bonding sub-steps for one block (evidence,
// transactions, and unbonding maturity) in the normative intra-block order
// (SPEC-003 §3.8.2 item 3):
//
//	Evidence -> Transactions -> Maturity (ReleaseMaturedUnbondings)
//
// NOTE: This is NOT the complete Wire v11 block execution entry point; it does
// NOT run Step 1 signing-window updates (ApplySigningWindowStepV11) or active
// committee selection. The complete block execution entry point is
// ExecuteBlockV11 in committee_v11.go.
//
// Execution is atomic: if any step fails, s is left unmodified.
func (s *BondingStateV11) ExecuteBlock(blockHeight uint64, proposer ncrypto.Address, evidence []*EquivocationEvidence, txs []*Tx) (BlockBondingReportV11, error) {
	if s == nil {
		return BlockBondingReportV11{}, fmt.Errorf("%w: nil BondingStateV11", ErrInvalidTxPayload)
	}
	dry := s.Clone()
	var rep BlockBondingReportV11

	// Step 1: Evidence (runs BEFORE maturity so UnlockHeight == blockHeight is still slashable).
	for _, ev := range evidence {
		res, err := dry.ApplyEvidence(ev, proposer)
		if err != nil {
			return BlockBondingReportV11{}, err
		}
		rep.Slashes = append(rep.Slashes, res)
	}
	// Step 2: Transactions (Wire v11 stateless VerifyTxV11 runs strictly before
	// stateful ApplyTx, rejecting non-zero unused fields, unencodable payloads,
	// and invalid signatures before any state mutation; SPEC-003 §4.5.8 R4).
	for _, tx := range txs {
		if err := VerifyTxV11(tx); err != nil {
			return BlockBondingReportV11{}, err
		}
		if err := dry.ApplyTx(tx, proposer, blockHeight); err != nil {
			return BlockBondingReportV11{}, err
		}
	}
	// Step 3: Matured unbondings (after evidence and transactions).
	if err := dry.ReleaseMaturedUnbondings(blockHeight); err != nil {
		return BlockBondingReportV11{}, err
	}

	*s = *dry
	return rep, nil
}

// CheckDualConservation verifies both independent Wire v11 conservation
// invariants (SPEC-003 §3.8.2 item 5 & SPEC-005 §5.2):
//  1. NOE conservation:
//     sum(Balances) + sum(LockedBonds) + TotalBurned == TotalGenesis + TotalMinted
//     AND sum(LockedBonds) == sum(ValidatorStakes) + sum(UnbondingQueue).
//  2. Non-spendable bootstrap weight conservation:
//     sum(BootstrapValidatorStakes) + sum(BootstrapUnbondingQueue) + TotalBootstrapBurned
//     == InitialBootstrapWeight <= min(MaxBootstrapVotingPower, S_handover).
func (s *BondingStateV11) CheckDualConservation() error {
	if s == nil || s.Ledger == nil {
		return fmt.Errorf("%w: nil BondingStateV11", ErrBondingConservation)
	}
	if (s.Network == "testnet" || s.Network == "mainnet") && s.Ledger.TotalGenesis() != 0 {
		return fmt.Errorf("%w: %s TotalGenesis=%d != 0", ErrBondingConservation, s.Network, s.Ledger.TotalGenesis())
	}
	if err := s.Ledger.CheckConservationFull(); err != nil {
		return fmt.Errorf("%w: %v", ErrBondingConservation, err)
	}

	// Verify sum(LockedBonds) == sum(ValidatorStakes) + sum(UnbondingQueue)
	// AND per-account LockedBondOf matches active + unbonding NOE stake.
	var totalLocked uint64
	lockedByAddr := make(map[ncrypto.Address]uint64)
	for it := s.Ledger.IterSorted(); it != nil && it.Next(); {
		addr := ncrypto.Address(it.Key())
		acct := it.Value()
		if acct.LockedBond > 0 {
			next, carry := bits.Add64(totalLocked, acct.LockedBond, 0)
			if carry != 0 {
				return fmt.Errorf("%w: sum(LockedBonds) overflow", ErrBondingConservation)
			}
			totalLocked = next
			lockedByAddr[addr] = acct.LockedBond
		}
	}

	var totalNOEBonded uint64
	expectedLockedByAddr := make(map[ncrypto.Address]uint64)
	for _, addr := range ncrypto.SortedAddressKeys(s.ValidatorStakes) {
		amt := s.ValidatorStakes[addr]
		next, carry := bits.Add64(totalNOEBonded, amt, 0)
		if carry != 0 {
			return fmt.Errorf("%w: sum(ValidatorStakes) overflow", ErrBondingConservation)
		}
		totalNOEBonded = next
		if amt > 0 {
			expectedLockedByAddr[addr] = amt
		}
	}
	for _, u := range s.UnbondingQueue {
		next, carry := bits.Add64(totalNOEBonded, u.Amount, 0)
		if carry != 0 {
			return fmt.Errorf("%w: sum(ValidatorStakes)+sum(UnbondingQueue) overflow", ErrBondingConservation)
		}
		totalNOEBonded = next
		if u.Amount > 0 {
			cur, c2 := bits.Add64(expectedLockedByAddr[u.Validator], u.Amount, 0)
			if c2 != 0 {
				return fmt.Errorf("%w: per-account NOE bond overflow", ErrBondingConservation)
			}
			expectedLockedByAddr[u.Validator] = cur
		}
	}
	if totalLocked != totalNOEBonded {
		return fmt.Errorf("%w: sum(LockedBonds)=%d != sum(ValidatorStakes)+sum(UnbondingQueue)=%d",
			ErrBondingConservation, totalLocked, totalNOEBonded)
	}
	for _, addr := range ncrypto.SortedAddressKeys(lockedByAddr) {
		if expectedLockedByAddr[addr] != lockedByAddr[addr] {
			return fmt.Errorf("%w: account %s LockedBond=%d != expected NOE bond=%d",
				ErrBondingConservation, addr.Short(), lockedByAddr[addr], expectedLockedByAddr[addr])
		}
	}
	for _, addr := range ncrypto.SortedAddressKeys(expectedLockedByAddr) {
		if lockedByAddr[addr] != expectedLockedByAddr[addr] {
			return fmt.Errorf("%w: account %s expected NOE bond=%d != LockedBond=%d",
				ErrBondingConservation, addr.Short(), expectedLockedByAddr[addr], lockedByAddr[addr])
		}
	}

	// Verify Bootstrap Weight Conservation:
	// sum(BootstrapValidatorStakes) + sum(BootstrapUnbondingQueue) + TotalBootstrapBurned
	// == InitialBootstrapWeight <= min(MaxBootstrapVotingPower, S_handover).
	var bootActiveSum uint64
	for _, addr := range ncrypto.SortedAddressKeys(s.BootstrapValidatorStakes) {
		next, carry := bits.Add64(bootActiveSum, s.BootstrapValidatorStakes[addr], 0)
		if carry != 0 {
			return fmt.Errorf("%w: sum(BootstrapValidatorStakes) overflow", ErrBondingConservation)
		}
		bootActiveSum = next
	}
	var bootUnbondSum uint64
	for _, u := range s.BootstrapUnbondingQueue {
		next, carry := bits.Add64(bootUnbondSum, u.Amount, 0)
		if carry != 0 {
			return fmt.Errorf("%w: sum(BootstrapUnbondingQueue) overflow", ErrBondingConservation)
		}
		bootUnbondSum = next
	}
	bootLive, c1 := bits.Add64(bootActiveSum, bootUnbondSum, 0)
	bootTotal, c2 := bits.Add64(bootLive, s.TotalBootstrapBurned, 0)
	if (c1 | c2) != 0 {
		return fmt.Errorf("%w: bootstrap conservation sum overflow", ErrBondingConservation)
	}
	if bootTotal != s.InitialBootstrapWeight {
		return fmt.Errorf("%w: bootstrap active(%d)+unbonding(%d)+burned(%d)=%d != InitialBootstrapWeight(%d)",
			ErrBondingConservation, bootActiveSum, bootUnbondSum, s.TotalBootstrapBurned, bootTotal, s.InitialBootstrapWeight)
	}
	upperBound := protocol.MaxBootstrapVotingPower
	if s.SunsetParams.SunsetHandoverStakeNoets < upperBound {
		upperBound = s.SunsetParams.SunsetHandoverStakeNoets
	}
	if s.InitialBootstrapWeight > upperBound {
		return fmt.Errorf("%w: InitialBootstrapWeight %d > min(MaxBootstrapVotingPower=%d, S_handover=%d)",
			ErrBondingConservation, s.InitialBootstrapWeight, protocol.MaxBootstrapVotingPower, s.SunsetParams.SunsetHandoverStakeNoets)
	}

	// Tombstoned validators must hold zero active stakes.
	for _, addr := range ncrypto.SortedAddressKeys(s.TombstonedValidators) {
		if !s.TombstonedValidators[addr] {
			continue
		}
		if s.ValidatorStakes[addr] != 0 || s.BootstrapValidatorStakes[addr] != 0 {
			return fmt.Errorf("%w: tombstoned validator %s retains active stake (noe=%d boot=%d)",
				ErrBondingConservation, addr.Short(), s.ValidatorStakes[addr], s.BootstrapValidatorStakes[addr])
		}
	}
	return nil
}

// LiveBootstrapWeight returns sum(BootstrapValidatorStakes) + sum(BootstrapUnbondingQueue)
// with overflow checking (monotonically non-increasing after genesis).
func (s *BondingStateV11) LiveBootstrapWeight() (uint64, error) {
	if s == nil {
		return 0, nil
	}
	var total uint64
	for _, addr := range ncrypto.SortedAddressKeys(s.BootstrapValidatorStakes) {
		next, carry := bits.Add64(total, s.BootstrapValidatorStakes[addr], 0)
		if carry != 0 {
			return 0, fmt.Errorf("%w: LiveBootstrapWeight active overflow", ErrBootstrapWeightOverflow)
		}
		total = next
	}
	for _, u := range s.BootstrapUnbondingQueue {
		next, carry := bits.Add64(total, u.Amount, 0)
		if carry != 0 {
			return 0, fmt.Errorf("%w: LiveBootstrapWeight queue overflow", ErrBootstrapWeightOverflow)
		}
		total = next
	}
	return total, nil
}
