package protocol

// Centralized SPEC-005 *calibrate* parameters.
// Every constant in this file is an initial protocol value marked *calibrate*
// in spec/SPEC-005-TOKENOMICS.md and MUST be tuned on the public testnet before
// mainnet launch (待测试网校准).
//
// Normative fixed constants (21,000,000 NOE cap, alpha = 1/256, tier weights,
// 50% slash burn) live in monetary.go and are NOT calibrated here.
const (
	// RMinQ16 is the smallest log-relative gain r_q16 that can mint (~0.5%).
	// SPEC-005 §2.3 (*calibrate* 待测试网校准).
	RMinQ16 int64 = 328

	// RUnitQ16 is the log-relative gain worth one standard release (~5%),
	// replacing legacy absolute DeltaL_ref.
	// SPEC-005 §2.3 (*calibrate* 待测试网校准).
	RUnitQ16 int64 = 3361

	// SignificanceBatchBytes is the consecutive byte batch size B for paired
	// batch-means statistical significance testing.
	// SPEC-005 §3 (*calibrate* 待测试网校准).
	SignificanceBatchBytes int = 4096

	// SignificanceMinBatches is the minimum number of full B-byte batches n_b
	// required to mint (32 * 4096 = 128 KiB minimum full exam).
	// SPEC-005 §3 (*calibrate* 待测试网校准).
	SignificanceMinBatches int = 32

	// SignificanceZ is the integer standard-error multiplier Z for the lower
	// confidence bound gate: mean - Z*se >= 0.
	// SPEC-005 §3 (*calibrate* 待测试网校准).
	SignificanceZ int64 = 3

	// GasPriceNoetsEdge is the per-gas evaluation fee price for Tier 0 Edge.
	// SPEC-005 §4.1 (*calibrate* 待测试网校准).
	GasPriceNoetsEdge uint64 = 1

	// GasPriceNoetsDesktop is the per-gas evaluation fee price for Tier 1 Desktop.
	// SPEC-005 §4.1 (*calibrate* 待测试网校准).
	GasPriceNoetsDesktop uint64 = 1

	// GasPriceNoetsFlagship is the per-gas evaluation fee price for Tier 2 Flagship.
	// SPEC-005 §4.1 (*calibrate* 待测试网校准).
	GasPriceNoetsFlagship uint64 = 1

	// BondFloorNoets is the minimum nominal submission bond floor B_floor (100 NOE).
	// SPEC-005 §4.3 (*calibrate* 待测试网校准).
	BondFloorNoets uint64 = 100 * NoetsPerNOE

	// FreeSlotKWork converts VM canary gas into SHA-256 work for the free-slot
	// difficulty floor ceil(log2(MaxCanaryGas * K_work)).
	// SPEC-005 §4.4 (*calibrate* 待测试网校准).
	FreeSlotKWork uint64 = 1

	// FreeSlotFraudCooldownEpochs is the number of epochs an address is banned
	// from zero-bond free-entry slots after submitting a fraudulent canary or
	// Stage 7 claim on a free slot (*calibrate* 待测试网校准).
	FreeSlotFraudCooldownEpochs uint64 = 8

	// BootstrapSunsetEpoch is K_sunset: the epoch at which genesis bootstrap
	// validator voting power is automatically removed (~6 months at 7d/epoch).
	// SPEC-005 §5.2 (*calibrate* 待测试网校准).
	BootstrapSunsetEpoch uint64 = 26

	// BootstrapHandoverStakeNoets is S_handover: the total on-chain staked NOE
	// threshold that triggers early removal of genesis bootstrap voting power.
	// SPEC-005 §5.2 (*calibrate* 待测试网校准).
	BootstrapHandoverStakeNoets uint64 = 100_000 * NoetsPerNOE
)
