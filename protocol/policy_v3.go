package protocol

import (
	"encoding/binary"
	"fmt"
	"math/bits"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

const (
	// PolicyVersionV3 is the canonical Wire v11 PolicyHash serialization version
	// prefix (SPEC-003 §3.8.1). In v10 production code, NichePolicy.PolicyHash()
	// remains fixed at PolicyVersionV2; PolicyHashV3 is test-only until cutover
	// item 22.
	PolicyVersionV3 uint32 = 3

	// MinValidatorStakeNoets is the minimum bonded NOE (100 NOE) required to enter
	// or remain inside the Fast Layer post-quantum BFT validator committee
	// (SPEC-003 §3.4, §3.8.1). Defined once here and re-exported by ledger.
	MinValidatorStakeNoets uint64 = 100 * NoetsPerNOE

	// MaxTotalVotingPower is the CometBFT overflow guard (math.MaxInt64 / 8 =
	// 1,152,921,504,606,846,975) bounding total voting power and handover stake
	// (SPEC-003 §3.8.1, §3.8.2; SPEC-005 §5.2).
	MaxTotalVotingPower uint64 = (1<<63 - 1) / 8

	// MaxBootstrapVotingPower is the independent cap on cumulative initial
	// non-spendable genesis bootstrap voting power (100,000 NOE-equivalent,
	// < 0.48% of MaxSupplyNoets; SPEC-003 §3.8.2 & SPEC-005 §5.2).
	// Shared by Wire v11 Plan items 08 and 09.
	MaxBootstrapVotingPower uint64 = 10_000_000_000_000

	// MaxActiveValidators is the Cosmos-style top-N active BFT committee cap
	// (SPEC-003 §3.8.2 & §4.5.8). Shared by Wire v11 Plan items 08 and 10.
	MaxActiveValidators = 256

	// Normative SPEC-003 §3.8.1 / SPEC-005 §5.2 bounds for Wire v11 bootstrap
	// sunset and Cosmos-style signed-blocks liveness window parameters.
	MinSunsetEpoch             uint64 = 1
	MinSunsetValidators        uint32 = 4
	MinSunsetDecayEpochs       uint32 = 1
	MaxSunsetDecayEpochs       uint32 = 1024
	MinSignedBlocksWindow      uint64 = 1
	MaxSignedBlocksWindow      uint64 = 100_000
	MinSignedPerWindowBpsFloor uint32 = 1
	MaxSignedPerWindowBps      uint32 = uint32(BasisPoints)
)

// SunsetPolicyParams holds the six Wire v11 bootstrap-sunset and Cosmos-style
// signed-blocks-window parameters appended after ExamParamSetHash in PolicyHash
// v3 (SPEC-003 §3.8.1, SPEC-005 §5.2). Kept separate from NichePolicy until
// Wire v11 cutover (item 22) so Wire v10 PolicyHash v2 and Validate() remain
// byte-for-byte unchanged.
type SunsetPolicyParams struct {
	SunsetMinEpoch           uint64 // K_sunset >= 1 (no upper bound in SPEC-003 §3.8.1)
	SunsetHandoverStakeNoets uint64 // S_handover in [SunsetMinValidators * MinValidatorStakeNoets, MaxTotalVotingPower]
	SunsetMinValidators      uint32 // N_min >= 4 (bounded above only via N_min * MinValidatorStakeNoets <= S_handover <= MaxTotalVotingPower)
	SunsetDecayEpochs        uint32 // D in [1, 1024]
	SignedBlocksWindow       uint64 // W in [1, min(MaxSignedBlocksWindow, EpochDuration)]
	MinSignedPerWindowBps    uint32 // [1, 10000] bps
}

// MainnetSunsetPolicyParams returns the normative SPEC-003 §3.8.1 / SPEC-005 §5.2
// Wire v11 mainnet defaults for DefaultEdgePolicy().
func MainnetSunsetPolicyParams() SunsetPolicyParams {
	return SunsetPolicyParams{
		SunsetMinEpoch:           26,
		SunsetHandoverStakeNoets: 10_000_000_000_000, // 100,000 NOE
		SunsetMinValidators:      4,
		SunsetDecayEpochs:        13,
		SignedBlocksWindow:       1000,
		MinSignedPerWindowBps:    5000,
	}
}

// TestnetSunsetPolicyParams returns the normative SPEC-003 §3.8.1 / SPEC-005 §5.2
// Wire v11 testnet defaults for InterimDevnetDesktopPolicy().
func TestnetSunsetPolicyParams() SunsetPolicyParams {
	return SunsetPolicyParams{
		SunsetMinEpoch:           26,
		SunsetHandoverStakeNoets: 100_000_000_000, // 1,000 NOE
		SunsetMinValidators:      4,
		SunsetDecayEpochs:        4,
		SignedBlocksWindow:       10,
		MinSignedPerWindowBps:    5000,
	}
}

// EpochDurationChecked returns the exact sum of the four phase block counts in
// d, rejecting uint64 overflow.
func (d PhaseDurations) EpochDurationChecked() (uint64, error) {
	s1, c1 := bits.Add64(d.CommitBlocks, d.FutureDelayBlocks, 0)
	s2, c2 := bits.Add64(s1, d.RevealBlocks, 0)
	s3, c3 := bits.Add64(s2, d.ChallengeBlocks, 0)
	if (c1 | c2 | c3) != 0 {
		return 0, fmt.Errorf("%w: PhaseDurations sum overflows uint64", ErrInvalidPolicy)
	}
	return s3, nil
}

// Validate enforces every SPEC-003 §3.8.1 / SPEC-005 §5.2 bound on the six
// Wire v11 sunset and signing-window parameters against epochDuration.
func (s SunsetPolicyParams) Validate(epochDuration uint64) error {
	if epochDuration == 0 {
		return fmt.Errorf("%w: epochDuration must be >= 1", ErrInvalidPolicy)
	}
	if s.SunsetMinEpoch < MinSunsetEpoch {
		return fmt.Errorf("%w: SunsetMinEpoch %d < %d", ErrInvalidPolicy, s.SunsetMinEpoch, MinSunsetEpoch)
	}
	if s.SunsetMinValidators < MinSunsetValidators {
		return fmt.Errorf("%w: SunsetMinValidators %d < %d", ErrInvalidPolicy, s.SunsetMinValidators, MinSunsetValidators)
	}
	if s.SunsetHandoverStakeNoets > MaxTotalVotingPower {
		return fmt.Errorf("%w: SunsetHandoverStakeNoets %d > MaxTotalVotingPower %d",
			ErrInvalidPolicy, s.SunsetHandoverStakeNoets, MaxTotalVotingPower)
	}
	// Exact 128-bit product prevents uint64 wraparound when SunsetMinValidators
	// approaches math.MaxUint32 (max ~4.29e9 * 1e10 = ~4.29e19 > 2^64).
	minStakeHi, minStakeLo := bits.Mul64(uint64(s.SunsetMinValidators), MinValidatorStakeNoets)
	if minStakeHi > 0 || s.SunsetHandoverStakeNoets < minStakeLo {
		return fmt.Errorf("%w: SunsetHandoverStakeNoets %d < SunsetMinValidators(%d) * MinValidatorStakeNoets(%d)",
			ErrInvalidPolicy, s.SunsetHandoverStakeNoets, s.SunsetMinValidators, MinValidatorStakeNoets)
	}
	if s.SunsetDecayEpochs < MinSunsetDecayEpochs || s.SunsetDecayEpochs > MaxSunsetDecayEpochs {
		return fmt.Errorf("%w: SunsetDecayEpochs %d out of [%d, %d]",
			ErrInvalidPolicy, s.SunsetDecayEpochs, MinSunsetDecayEpochs, MaxSunsetDecayEpochs)
	}
	maxWindow := MaxSignedBlocksWindow
	if epochDuration < maxWindow {
		maxWindow = epochDuration
	}
	if s.SignedBlocksWindow < MinSignedBlocksWindow || s.SignedBlocksWindow > maxWindow {
		return fmt.Errorf("%w: SignedBlocksWindow %d out of [%d, %d] (epochDuration=%d)",
			ErrInvalidPolicy, s.SignedBlocksWindow, MinSignedBlocksWindow, maxWindow, epochDuration)
	}
	if s.MinSignedPerWindowBps < MinSignedPerWindowBpsFloor || s.MinSignedPerWindowBps > MaxSignedPerWindowBps {
		return fmt.Errorf("%w: MinSignedPerWindowBps %d out of [%d, %d]",
			ErrInvalidPolicy, s.MinSignedPerWindowBps, MinSignedPerWindowBpsFloor, MaxSignedPerWindowBps)
	}
	return nil
}

// ValidatePolicyV3 validates a NichePolicy together with its Wire v11
// SunsetPolicyParams per SPEC-003 §3.8.1 and SPEC-005 §5.2.
func ValidatePolicyV3(p NichePolicy, s SunsetPolicyParams) error {
	if err := p.Validate(); err != nil {
		return err
	}
	epochDur, err := p.PhaseDurations.EpochDurationChecked()
	if err != nil {
		return err
	}
	return s.Validate(epochDur)
}

// PolicyHashV3 computes the canonical Wire v11 PolicyHash (SPEC-003 §3.8.1)
// under DomainNichePolicy with fixed version prefix PolicyVersionV3 (3),
// followed by all v2 NichePolicy fields in identical order and the 36-byte
// SunsetPolicyParams suffix. It always encodes version 3 regardless of
// p.PolicyVersion.
func PolicyHashV3(p NichePolicy, s SunsetPolicyParams) ncrypto.Hash {
	buf := make([]byte, 0, 292+len(p.Tier.Name))
	buf = binary.BigEndian.AppendUint32(buf, PolicyVersionV3)
	buf = binary.BigEndian.AppendUint32(buf, p.Tier.TierID)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(p.Tier.Name)))
	buf = append(buf, []byte(p.Tier.Name)...)
	buf = binary.BigEndian.AppendUint64(buf, p.Tier.MaxMemoryBytes)
	buf = binary.BigEndian.AppendUint64(buf, p.Tier.MaxGasPerToken)
	buf = binary.BigEndian.AppendUint32(buf, p.Tier.MaxProgramOps)
	buf = binary.BigEndian.AppendUint64(buf, p.WeightBps)
	buf = binary.BigEndian.AppendUint64(buf, p.AlphaDenom)
	buf = binary.BigEndian.AppendUint64(buf, p.LambdaQ48)
	buf = binary.BigEndian.AppendUint64(buf, uint64(p.RMinQ16))
	buf = binary.BigEndian.AppendUint64(buf, uint64(p.RUnitQ16))
	buf = binary.BigEndian.AppendUint64(buf, uint64(p.SignificanceBatchBytes))
	buf = binary.BigEndian.AppendUint64(buf, uint64(p.SignificanceMinBatches))
	buf = binary.BigEndian.AppendUint64(buf, uint64(p.SignificanceZ))
	buf = binary.BigEndian.AppendUint64(buf, uint64(p.CanarySpamMarginMicroNats))
	buf = binary.BigEndian.AppendUint64(buf, p.MinBondNoets)
	buf = binary.BigEndian.AppendUint64(buf, p.ChallengeBondNoets)
	buf = binary.BigEndian.AppendUint64(buf, p.NonRevealPenaltyBps)
	buf = binary.BigEndian.AppendUint64(buf, p.SlashBurnBps)
	buf = binary.BigEndian.AppendUint64(buf, uint64(p.MaxFreeEntrySlots))
	buf = binary.BigEndian.AppendUint64(buf, p.FreeSlotFraudCooldownEpochs)
	buf = binary.BigEndian.AppendUint64(buf, p.GenesisBootstrapThresholdNoets)
	buf = append(buf, p.PostGenesisFreeDifficultyStep)
	buf = append(buf, p.BootstrapDifficultyBits)
	buf = binary.BigEndian.AppendUint64(buf, p.PhaseDurations.CommitBlocks)
	buf = binary.BigEndian.AppendUint64(buf, p.PhaseDurations.FutureDelayBlocks)
	buf = binary.BigEndian.AppendUint64(buf, p.PhaseDurations.RevealBlocks)
	buf = binary.BigEndian.AppendUint64(buf, p.PhaseDurations.ChallengeBlocks)
	buf = binary.BigEndian.AppendUint64(buf, uint64(p.PhaseDurations.MinCommitDurationSec))
	buf = binary.BigEndian.AppendUint64(buf, uint64(p.PhaseDurations.MinExamDurationSec))
	buf = binary.BigEndian.AppendUint64(buf, uint64(p.PhaseDurations.MinRevealDurationSec))
	buf = binary.BigEndian.AppendUint64(buf, uint64(p.PhaseDurations.MinChallengeDurationSec))
	buf = append(buf, p.ExamParamSetHash[:]...)
	// SPEC-003 §3.8.1 R9 bootstrap sunset & signing-window suffix (+36 bytes):
	buf = binary.BigEndian.AppendUint64(buf, s.SunsetMinEpoch)
	buf = binary.BigEndian.AppendUint64(buf, s.SunsetHandoverStakeNoets)
	buf = binary.BigEndian.AppendUint32(buf, s.SunsetMinValidators)
	buf = binary.BigEndian.AppendUint32(buf, s.SunsetDecayEpochs)
	buf = binary.BigEndian.AppendUint64(buf, s.SignedBlocksWindow)
	buf = binary.BigEndian.AppendUint32(buf, s.MinSignedPerWindowBps)
	return ncrypto.DomainHash(DomainNichePolicy, buf)
}
