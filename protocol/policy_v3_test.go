package protocol

import (
	"errors"
	"math"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

func TestV11_07_PolicyHashV3GoldenVectorsAndV10Unchanged(t *testing.T) {
	const (
		wantEdgeV2    = "b505c68cd288eb7fef6ef8f4f574c25689c490563ea08e29077a2b9ca7c4dfee"
		wantInterimV2 = "8601ad72ee818c5bd60141cef05b179d70b541ae729173feab677aa5bde9b965"
		wantEdgeV3    = "a9df811dadb5c1537eec6c6e17715aaf2a264a247bcf12169fca03da44cc36dc"
		wantInterimV3 = "29d0613689dc686877a08bfe546dda296afedfa9009f503027430b994c69cd58"
	)

	edge := DefaultEdgePolicy()
	interim := InterimDevnetDesktopPolicy()

	// Verify v10 PolicyHash() goldens remain byte-for-byte unchanged.
	if got := edge.PolicyHash().Hex(); got != wantEdgeV2 {
		t.Fatalf("v10 DefaultEdgePolicy().PolicyHash() = %s, want %s", got, wantEdgeV2)
	}
	if got := interim.PolicyHash().Hex(); got != wantInterimV2 {
		t.Fatalf("v10 InterimDevnetDesktopPolicy().PolicyHash() = %s, want %s", got, wantInterimV2)
	}

	// Verify v11 PolicyHashV3 goldens match SPEC-003 §3.8.1.
	mainSunset := MainnetSunsetPolicyParams()
	testSunset := TestnetSunsetPolicyParams()

	if err := ValidatePolicyV3(edge, mainSunset); err != nil {
		t.Fatalf("ValidatePolicyV3(DefaultEdgePolicy, MainnetSunsetPolicyParams) failed: %v", err)
	}
	if err := ValidatePolicyV3(interim, testSunset); err != nil {
		t.Fatalf("ValidatePolicyV3(InterimDevnetDesktopPolicy, TestnetSunsetPolicyParams) failed: %v", err)
	}

	gotEdgeV3 := PolicyHashV3(edge, mainSunset).Hex()
	if gotEdgeV3 != wantEdgeV3 {
		t.Fatalf("PolicyHashV3(Edge, mainnet) = %s, want %s", gotEdgeV3, wantEdgeV3)
	}
	gotInterimV3 := PolicyHashV3(interim, testSunset).Hex()
	if gotInterimV3 != wantInterimV3 {
		t.Fatalf("PolicyHashV3(InterimDevnetDesktop, testnet) = %s, want %s", gotInterimV3, wantInterimV3)
	}

	// PolicyHashV3 must hardcode version prefix 3 regardless of p.PolicyVersion.
	edgeAltVer := edge
	edgeAltVer.PolicyVersion = 99
	if got := PolicyHashV3(edgeAltVer, mainSunset).Hex(); got != wantEdgeV3 {
		t.Fatalf("PolicyHashV3 read p.PolicyVersion instead of fixed 3: got %s, want %s", got, wantEdgeV3)
	}
}

func TestV11_07_PolicyHashV3SensitiveToEverySunsetField(t *testing.T) {
	basePolicy := DefaultEdgePolicy()
	baseSunset := MainnetSunsetPolicyParams()
	baseHash := PolicyHashV3(basePolicy, baseSunset)

	mutations := []struct {
		name   string
		mutate func(*SunsetPolicyParams)
	}{
		{"SunsetMinEpoch", func(s *SunsetPolicyParams) { s.SunsetMinEpoch++ }},
		{"SunsetHandoverStakeNoets", func(s *SunsetPolicyParams) { s.SunsetHandoverStakeNoets++ }},
		{"SunsetMinValidators", func(s *SunsetPolicyParams) { s.SunsetMinValidators++ }},
		{"SunsetDecayEpochs", func(s *SunsetPolicyParams) { s.SunsetDecayEpochs++ }},
		{"SignedBlocksWindow", func(s *SunsetPolicyParams) { s.SignedBlocksWindow++ }},
		{"MinSignedPerWindowBps", func(s *SunsetPolicyParams) { s.MinSignedPerWindowBps++ }},
	}

	seen := map[ncrypto.Hash]string{baseHash: "baseline"}
	for _, tc := range mutations {
		s := baseSunset
		tc.mutate(&s)
		h := PolicyHashV3(basePolicy, s)
		if h == baseHash {
			t.Errorf("mutating %s did not change PolicyHashV3 (%s)", tc.name, h.Short())
		}
		if prev, dup := seen[h]; dup {
			t.Errorf("mutating %s collided with %s (%s)", tc.name, prev, h.Short())
		}
		seen[h] = tc.name
	}
}

func TestV11_07_SunsetPolicyParamsExactBounds(t *testing.T) {
	basePolicy := DefaultEdgePolicy() // EpochDuration = 10_080
	baseSunset := MainnetSunsetPolicyParams()
	maxValidatorsAtCap := uint32(MaxTotalVotingPower / MinValidatorStakeNoets) // 115_292_150

	// Policy with EpochDuration > MaxSignedBlocksWindow (100_000) to test the
	// MaxSignedBlocksWindow branch of min(MaxSignedBlocksWindow, EpochDuration).
	longPD := MainnetPhaseDurations()
	longPD.CommitBlocks = 120_000
	longPolicy := basePolicy.WithPhaseDurations(longPD)
	if err := longPolicy.Validate(); err != nil {
		t.Fatalf("longPolicy.Validate() failed: %v", err)
	}

	// Testnet policy with EpochDuration = 10 < MaxSignedBlocksWindow.
	testnetPolicy := InterimDevnetDesktopPolicy()
	testnetSunset := TestnetSunsetPolicyParams()

	type boundCase struct {
		name    string
		policy  NichePolicy
		sunset  SunsetPolicyParams
		wantErr bool
	}

	with := func(base SunsetPolicyParams, fn func(*SunsetPolicyParams)) SunsetPolicyParams {
		fn(&base)
		return base
	}

	cases := []boundCase{
		// 1. SunsetMinEpoch: [1, no upper bound]
		{
			name:    "SunsetMinEpoch/lower(1)",
			policy:  basePolicy,
			sunset:  with(baseSunset, func(s *SunsetPolicyParams) { s.SunsetMinEpoch = 1 }),
			wantErr: false,
		},
		{
			name:    "SunsetMinEpoch/lower-1(0)",
			policy:  basePolicy,
			sunset:  with(baseSunset, func(s *SunsetPolicyParams) { s.SunsetMinEpoch = 0 }),
			wantErr: true,
		},
		{
			name:    "SunsetMinEpoch/no-upper-bound(MaxUint64)",
			policy:  basePolicy,
			sunset:  with(baseSunset, func(s *SunsetPolicyParams) { s.SunsetMinEpoch = math.MaxUint64 }),
			wantErr: false,
		},

		// 2. SunsetHandoverStakeNoets: [SunsetMinValidators * MinValidatorStakeNoets, MaxTotalVotingPower]
		{
			name:   "SunsetHandoverStakeNoets/lower(N_min*MinStake)",
			policy: basePolicy,
			sunset: with(baseSunset, func(s *SunsetPolicyParams) {
				s.SunsetMinValidators = 4
				s.SunsetHandoverStakeNoets = 4 * MinValidatorStakeNoets
			}),
			wantErr: false,
		},
		{
			name:   "SunsetHandoverStakeNoets/lower-1",
			policy: basePolicy,
			sunset: with(baseSunset, func(s *SunsetPolicyParams) {
				s.SunsetMinValidators = 4
				s.SunsetHandoverStakeNoets = 4*MinValidatorStakeNoets - 1
			}),
			wantErr: true,
		},
		{
			name:   "SunsetHandoverStakeNoets/upper(MaxTotalVotingPower)",
			policy: basePolicy,
			sunset: with(baseSunset, func(s *SunsetPolicyParams) {
				s.SunsetHandoverStakeNoets = MaxTotalVotingPower
			}),
			wantErr: false,
		},
		{
			name:   "SunsetHandoverStakeNoets/upper+1(MaxTotalVotingPower+1)",
			policy: basePolicy,
			sunset: with(baseSunset, func(s *SunsetPolicyParams) {
				s.SunsetHandoverStakeNoets = MaxTotalVotingPower + 1
			}),
			wantErr: true,
		},

		// 3. SunsetMinValidators: [4, no independent upper bound; cross-field ceiling floor(MaxTotalVotingPower/MinValidatorStakeNoets)]
		{
			name:   "SunsetMinValidators/lower(4)",
			policy: basePolicy,
			sunset: with(baseSunset, func(s *SunsetPolicyParams) {
				s.SunsetMinValidators = 4
				s.SunsetHandoverStakeNoets = 4 * MinValidatorStakeNoets
			}),
			wantErr: false,
		},
		{
			name:   "SunsetMinValidators/lower-1(3)",
			policy: basePolicy,
			sunset: with(baseSunset, func(s *SunsetPolicyParams) {
				s.SunsetMinValidators = 3
				s.SunsetHandoverStakeNoets = 4 * MinValidatorStakeNoets
			}),
			wantErr: true,
		},
		{
			name:   "SunsetMinValidators/cross-field-upper(MaxTotalVotingPower/MinStake)",
			policy: basePolicy,
			sunset: with(baseSunset, func(s *SunsetPolicyParams) {
				s.SunsetMinValidators = maxValidatorsAtCap
				s.SunsetHandoverStakeNoets = MaxTotalVotingPower
			}),
			wantErr: false,
		},
		{
			name:   "SunsetMinValidators/cross-field-upper+1",
			policy: basePolicy,
			sunset: with(baseSunset, func(s *SunsetPolicyParams) {
				s.SunsetMinValidators = maxValidatorsAtCap + 1
				s.SunsetHandoverStakeNoets = MaxTotalVotingPower
			}),
			wantErr: true,
		},

		// 4. SunsetDecayEpochs: [1, 1024]
		{
			name:    "SunsetDecayEpochs/lower(1)",
			policy:  basePolicy,
			sunset:  with(baseSunset, func(s *SunsetPolicyParams) { s.SunsetDecayEpochs = 1 }),
			wantErr: false,
		},
		{
			name:    "SunsetDecayEpochs/lower-1(0)",
			policy:  basePolicy,
			sunset:  with(baseSunset, func(s *SunsetPolicyParams) { s.SunsetDecayEpochs = 0 }),
			wantErr: true,
		},
		{
			name:    "SunsetDecayEpochs/upper(1024)",
			policy:  basePolicy,
			sunset:  with(baseSunset, func(s *SunsetPolicyParams) { s.SunsetDecayEpochs = 1024 }),
			wantErr: false,
		},
		{
			name:    "SunsetDecayEpochs/upper+1(1025)",
			policy:  basePolicy,
			sunset:  with(baseSunset, func(s *SunsetPolicyParams) { s.SunsetDecayEpochs = 1025 }),
			wantErr: true,
		},

		// 5a. SignedBlocksWindow with EpochDuration = 10_080 (< 100_000): [1, 10_080]
		{
			name:    "SignedBlocksWindow/mainnet-lower(1)",
			policy:  basePolicy,
			sunset:  with(baseSunset, func(s *SunsetPolicyParams) { s.SignedBlocksWindow = 1 }),
			wantErr: false,
		},
		{
			name:    "SignedBlocksWindow/mainnet-lower-1(0)",
			policy:  basePolicy,
			sunset:  with(baseSunset, func(s *SunsetPolicyParams) { s.SignedBlocksWindow = 0 }),
			wantErr: true,
		},
		{
			name:    "SignedBlocksWindow/mainnet-upper(10080)",
			policy:  basePolicy,
			sunset:  with(baseSunset, func(s *SunsetPolicyParams) { s.SignedBlocksWindow = 10_080 }),
			wantErr: false,
		},
		{
			name:    "SignedBlocksWindow/mainnet-upper+1(10081)",
			policy:  basePolicy,
			sunset:  with(baseSunset, func(s *SunsetPolicyParams) { s.SignedBlocksWindow = 10_081 }),
			wantErr: true,
		},

		// 5b. SignedBlocksWindow with testnet EpochDuration = 10 (< 100_000): [1, 10]
		{
			name:    "SignedBlocksWindow/testnet-lower(1)",
			policy:  testnetPolicy,
			sunset:  with(testnetSunset, func(s *SunsetPolicyParams) { s.SignedBlocksWindow = 1 }),
			wantErr: false,
		},
		{
			name:    "SignedBlocksWindow/testnet-lower-1(0)",
			policy:  testnetPolicy,
			sunset:  with(testnetSunset, func(s *SunsetPolicyParams) { s.SignedBlocksWindow = 0 }),
			wantErr: true,
		},
		{
			name:    "SignedBlocksWindow/testnet-upper(10)",
			policy:  testnetPolicy,
			sunset:  with(testnetSunset, func(s *SunsetPolicyParams) { s.SignedBlocksWindow = 10 }),
			wantErr: false,
		},
		{
			name:    "SignedBlocksWindow/testnet-upper+1(11)",
			policy:  testnetPolicy,
			sunset:  with(testnetSunset, func(s *SunsetPolicyParams) { s.SignedBlocksWindow = 11 }),
			wantErr: true,
		},

		// 5c. SignedBlocksWindow with EpochDuration > 100_000: [1, 100_000]
		{
			name:    "SignedBlocksWindow/cap-lower(1)",
			policy:  longPolicy,
			sunset:  with(baseSunset, func(s *SunsetPolicyParams) { s.SignedBlocksWindow = 1 }),
			wantErr: false,
		},
		{
			name:    "SignedBlocksWindow/cap-lower-1(0)",
			policy:  longPolicy,
			sunset:  with(baseSunset, func(s *SunsetPolicyParams) { s.SignedBlocksWindow = 0 }),
			wantErr: true,
		},
		{
			name:    "SignedBlocksWindow/cap-upper(100000)",
			policy:  longPolicy,
			sunset:  with(baseSunset, func(s *SunsetPolicyParams) { s.SignedBlocksWindow = MaxSignedBlocksWindow }),
			wantErr: false,
		},
		{
			name:    "SignedBlocksWindow/cap-upper+1(100001)",
			policy:  longPolicy,
			sunset:  with(baseSunset, func(s *SunsetPolicyParams) { s.SignedBlocksWindow = MaxSignedBlocksWindow + 1 }),
			wantErr: true,
		},

		// 6. MinSignedPerWindowBps: [1, 10_000]
		{
			name:    "MinSignedPerWindowBps/lower(1)",
			policy:  basePolicy,
			sunset:  with(baseSunset, func(s *SunsetPolicyParams) { s.MinSignedPerWindowBps = 1 }),
			wantErr: false,
		},
		{
			name:    "MinSignedPerWindowBps/lower-1(0)",
			policy:  basePolicy,
			sunset:  with(baseSunset, func(s *SunsetPolicyParams) { s.MinSignedPerWindowBps = 0 }),
			wantErr: true,
		},
		{
			name:    "MinSignedPerWindowBps/upper(10000)",
			policy:  basePolicy,
			sunset:  with(baseSunset, func(s *SunsetPolicyParams) { s.MinSignedPerWindowBps = 10_000 }),
			wantErr: false,
		},
		{
			name:    "MinSignedPerWindowBps/upper+1(10001)",
			policy:  basePolicy,
			sunset:  with(baseSunset, func(s *SunsetPolicyParams) { s.MinSignedPerWindowBps = 10_001 }),
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePolicyV3(tc.policy, tc.sunset)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected ErrInvalidPolicy, got nil")
				}
				if !errors.Is(err, ErrInvalidPolicy) {
					t.Fatalf("expected errors.Is(err, ErrInvalidPolicy), got: %v", err)
				}
			} else if err != nil {
				t.Fatalf("expected valid, got error: %v", err)
			}
		})
	}
}

func TestV11_07_SunsetMinValidators128BitOverflowProtection(t *testing.T) {
	basePolicy := DefaultEdgePolicy()
	baseSunset := MainnetSunsetPolicyParams()

	// Values that overflow uint64 when multiplied by MinValidatorStakeNoets (1e10):
	//   - math.MaxUint32 (4,294,967,295): 4.2949e19 (hi=2, lo=6,056,184,802,580,905,984)
	//   - 1,844,674,408 = ceil(2^64 / 1e10): wraps mod 2^64 to 6,290,448,384 (< 100,000 NOE!),
	//     so replacing bits.Mul64 with naive uint64 multiplication would FALSELY ACCEPT this!
	//   - 3,689,348,815 = ceil(2*2^64 / 1e10): wraps mod 2^64 to 2,580,896,768 (< 100 NOE!),
	//     likewise falsely accepted under naive uint64 multiplication.
	overflowCases := []struct {
		name     string
		nMin     uint32
		handover uint64
	}{
		{"MaxUint32_with_mainnet_handover", math.MaxUint32, baseSunset.SunsetHandoverStakeNoets},
		{"MaxUint32_with_MaxTotalVotingPower", math.MaxUint32, MaxTotalVotingPower},
		{"Wraparound_1x2pow64_with_mainnet_handover", 1_844_674_408, baseSunset.SunsetHandoverStakeNoets},
		{"Wraparound_2x2pow64_with_mainnet_handover", 3_689_348_815, baseSunset.SunsetHandoverStakeNoets},
	}

	for _, tc := range overflowCases {
		t.Run(tc.name, func(t *testing.T) {
			s := baseSunset
			s.SunsetMinValidators = tc.nMin
			s.SunsetHandoverStakeNoets = tc.handover
			err := ValidatePolicyV3(basePolicy, s)
			if err == nil {
				t.Fatalf("ValidatePolicyV3 accepted overflowing SunsetMinValidators=%d with SunsetHandoverStakeNoets=%d",
					tc.nMin, tc.handover)
			}
			if !errors.Is(err, ErrInvalidPolicy) {
				t.Fatalf("expected ErrInvalidPolicy, got: %v", err)
			}
		})
	}
}

func TestV11_07_ValidateRejectsZeroEpochAndEpochDurationOverflow(t *testing.T) {
	if err := MainnetSunsetPolicyParams().Validate(0); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("Validate(0) = %v, want ErrInvalidPolicy", err)
	}
	pd := MainnetPhaseDurations()
	pd.CommitBlocks = math.MaxUint64
	if _, err := pd.EpochDurationChecked(); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("EpochDurationChecked overflow = %v, want ErrInvalidPolicy", err)
	}
}
