package protocol

import (
	"encoding/binary"
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

const (
	DomainExamParamSet = "noegesis/v1/exam-param-set"

	// ExamParamSetVersionV1 is the canonical version prefix committed into ParamSetHash.
	ExamParamSetVersionV1 uint32 = 1

	// Spec004SamplingFracBits is the Q62 fractional bit width used by SPEC-004
	// Appendix A (Turner 2010 bit-by-bit squaring binary logarithm).
	Spec004SamplingFracBits uint32 = 62

	// Spec004L2GeneratorVersionV1 identifies the v1 seeded Layer 2 generator registry.
	Spec004L2GeneratorVersionV1 uint32 = 1

	// MaxExamDocBytesBound strictly bounds MaxDocBytes < 2^60 so SPEC-004
	// Appendix A 128-bit cross-multiplication (eHi * w_j) can never overflow.
	MaxExamDocBytesBound uint64 = (uint64(1) << 60) - 1
)

// ExamOracleParams centralizes every SPEC-004 §9 *calibrate* parameter in one
// struct hashed canonically into ParamSetHash -> ExamRoot (SPEC-004 §5.6 & §9)
// and into NichePolicy.PolicyHash (SPEC-003 §3.8).
// Every economic/timing field below is an initial *calibrate* value (待测试网校准).
type ExamOracleParams struct {
	ParamSetVersion                uint32 // Canonical serialization version prefix (1)
	DataWindowBlocks               uint64 // *calibrate* 待测试网校准: 1,200 blocks (20 h)
	DataWindowMinSeconds           uint64 // *calibrate* 待测试网校准: 72,000 s (20 h)
	BeaconRevealBlocks             uint64 // *calibrate* 待测试网校准: 240 blocks (4 h)
	BeaconRevealMinSeconds         uint64 // *calibrate* 待测试网校准: 14,400 s (4 h)
	L2GeneratorVersion             uint32 // Seeded Layer 2 generator registry version (1)
	SamplingFracBits               uint32 // Appendix A binary logarithm precision (62 = Q62)
	GenesisBootstrapThresholdNoets uint64 // Circulating supply threshold for bootstrap PoW tickets
	MinDocBytes                    uint64 // *calibrate* 待测试网校准: 1 KiB
	MaxDocBytes                    uint64 // *calibrate* 待测试网校准: 64 KiB
	MaxDocsPerSender               uint32 // *calibrate* 待测试网校准: 64 per epoch
	DedupEpochs                    uint64 // *calibrate* 待测试网校准: 8 epochs
	DataFeePerKiB                  uint64 // *calibrate* 待测试网校准: 100% burned per KiB
	DataPowBitsPerKiB              uint8  // *calibrate* 待测试网校准: bootstrap PoW bits/KiB
	TargetL1Bytes                  uint64 // *calibrate* 待测试网校准: 512 KiB
	MinL1Bytes                     uint64 // *calibrate* 待测试网校准: 128 KiB (32 * 4 KiB)
	TargetCanaryBytes              uint64 // *calibrate* 待测试网校准: 16 KiB
	MaxSenderShareBps              uint64 // *calibrate* 待测试网校准: 1000 (10%)
	MinDistinctSenders             uint32 // *calibrate* 待测试网校准: 16
	BatchBytes                     uint32 // *calibrate* 待测试网校准: 4096
	TrimBps                        uint64 // *calibrate* 待测试网校准: 1000 (10% each side)
	L2WeightBps                    uint64 // *calibrate* 待测试网校准: 2500 (25%)
	TargetL2AnswerBytes            uint64 // *calibrate* 待测试网校准: 32 KiB
	L2RegressionToleranceMicroNats int64  // *calibrate* 待测试网校准: allowed L2 noise margin
	L2BandLowMicroNats             int64  // *calibrate* 待测试网校准: L2 too-easy threshold
	L2BandHighMicroNats            int64  // *calibrate* 待测试网校准: L2 too-hard threshold
	BeaconSlashNoets               uint64 // *calibrate* 待测试网校准: slash for withheld beacon reveal
	DataShareBps                   uint64 // *calibrate* 待测试网校准: 500 (5% of R(t,c))
	MaxExamDataBytesPerBlock       uint64 // *calibrate* 待测试网校准: 1 MiB
}

// DefaultExamOracleParams returns the initial SPEC-004 §9 *calibrate* parameter set.
func DefaultExamOracleParams() ExamOracleParams {
	return ExamOracleParams{
		ParamSetVersion:                ExamParamSetVersionV1,
		DataWindowBlocks:               1_200,                       // 20 h @ 60 s/block
		DataWindowMinSeconds:           20 * 3600,                   // 72,000 s
		BeaconRevealBlocks:             240,                         // 4 h @ 60 s/block
		BeaconRevealMinSeconds:         4 * 3600,                    // 14,400 s
		L2GeneratorVersion:             Spec004L2GeneratorVersionV1, // v1 generator registry
		SamplingFracBits:               Spec004SamplingFracBits,     // Q62 (Turner 2010)
		GenesisBootstrapThresholdNoets: GenesisBootstrapThresholdNoets,
		MinDocBytes:                    1024,               // 1 KiB
		MaxDocBytes:                    evalvm.MaxDocBytes, // 64 KiB (single source of truth in evalvm.MaxDocBytes)
		MaxDocsPerSender:               64,                 // 64 docs/epoch/sender
		DedupEpochs:                    8,                  // 8-epoch rolling exact dedup
		DataFeePerKiB:                  100_000,            // 0.001 NOE/KiB (*calibrate* 待测试网校准)
		DataPowBitsPerKiB:              10,                 // bootstrap PoW bits/KiB (*calibrate* 待测试网校准)
		TargetL1Bytes:                  512 * 1024,         // 512 KiB
		MinL1Bytes:                     128 * 1024,         // 128 KiB (32 batches * 4 KiB)
		TargetCanaryBytes:              16 * 1024,          // 16 KiB
		MaxSenderShareBps:              1_000,              // 10%
		MinDistinctSenders:             16,                 // 16 distinct senders
		BatchBytes:                     4096,               // 4 KiB
		TrimBps:                        1_000,              // 10% trimmed each side
		L2WeightBps:                    2_500,              // 25% Layer 2 weight
		TargetL2AnswerBytes:            32 * 1024,          // 32 KiB Layer 2 answer bytes
		L2RegressionToleranceMicroNats: 10_000,             // 0.01 nat/B (*calibrate* 待测试网校准)
		L2BandLowMicroNats:             300_000,            // 0.30 nat/B (*calibrate* 待测试网校准)
		L2BandHighMicroNats:            1_500_000,          // 1.50 nat/B (*calibrate* 待测试网校准)
		BeaconSlashNoets:               10 * NoetsPerNOE,   // 10 NOE (*calibrate* 待测试网校准)
		DataShareBps:                   500,                // 5% to untrimmed scored data contributors
		MaxExamDataBytesPerBlock:       1024 * 1024,        // 1 MiB/block
	}
}

// InterimExamOracleParams returns the v0.9 engineering-transition SPEC-004
// parameter profile aligned with TestnetPhaseDurations (FutureDelayBlocks=2 ->
// DataWindowBlocks=1 + BeaconRevealBlocks=1; 64 B x 16 batches = 1,024 B min).
func InterimExamOracleParams() ExamOracleParams {
	p := DefaultExamOracleParams()
	p.DataWindowBlocks = 1
	p.DataWindowMinSeconds = 1
	p.BeaconRevealBlocks = 1
	p.BeaconRevealMinSeconds = 1
	p.MinDocBytes = 64
	p.BatchBytes = 64
	p.MinL1Bytes = 1024
	p.TargetL1Bytes = 1536
	p.TargetCanaryBytes = 512
	return p
}

// Validate enforces structural and overflow-safety bounds on ExamOracleParams.
func (p ExamOracleParams) Validate() error {
	if p.ParamSetVersion != ExamParamSetVersionV1 {
		return fmt.Errorf("%w: unsupported ExamOracleParams version %d (want %d)", ErrInvalidPolicy, p.ParamSetVersion, ExamParamSetVersionV1)
	}
	if p.DataWindowBlocks == 0 || p.BeaconRevealBlocks == 0 {
		return fmt.Errorf("%w: ExamOracleParams DataWindowBlocks (%d) and BeaconRevealBlocks (%d) must be >= 1",
			ErrInvalidPolicy, p.DataWindowBlocks, p.BeaconRevealBlocks)
	}
	if p.DataWindowBlocks > ^uint64(0)-p.BeaconRevealBlocks {
		return fmt.Errorf("%w: ExamOracleParams sub-window block sum overflows uint64", ErrInvalidPolicy)
	}
	if p.L2GeneratorVersion != Spec004L2GeneratorVersionV1 {
		return fmt.Errorf("%w: unsupported L2GeneratorVersion %d (want %d)", ErrInvalidPolicy, p.L2GeneratorVersion, Spec004L2GeneratorVersionV1)
	}
	if p.SamplingFracBits != Spec004SamplingFracBits {
		return fmt.Errorf("%w: unsupported SamplingFracBits %d (want %d)", ErrInvalidPolicy, p.SamplingFracBits, Spec004SamplingFracBits)
	}
	if p.MinDocBytes == 0 || p.MaxDocBytes < p.MinDocBytes {
		return fmt.Errorf("%w: invalid doc byte bounds [%d, %d]", ErrInvalidPolicy, p.MinDocBytes, p.MaxDocBytes)
	}
	if p.MaxDocBytes > evalvm.MaxDocBytes {
		return fmt.Errorf("%w: MaxDocBytes %d exceeds evalvm.MaxDocBytes %d", ErrInvalidPolicy, p.MaxDocBytes, evalvm.MaxDocBytes)
	}
	if p.MaxDocBytes > MaxExamDocBytesBound {
		return fmt.Errorf("%w: MaxDocBytes %d exceeds 2^60-1 overflow bound", ErrInvalidPolicy, p.MaxDocBytes)
	}
	if p.BatchBytes == 0 {
		return fmt.Errorf("%w: ExamOracleParams BatchBytes must be >= 1", ErrInvalidPolicy)
	}
	return nil
}

// ParamSetHash computes the canonical version-prefixed 32-byte SHA-256
// commitment over all SPEC-004 §9 parameters in fixed big-endian order for
// inclusion in ExamRoot and PolicyHash.
func (p ExamOracleParams) ParamSetHash() ncrypto.Hash {
	buf := make([]byte, 0, 29*8)
	buf = binary.BigEndian.AppendUint32(buf, p.ParamSetVersion)
	buf = binary.BigEndian.AppendUint64(buf, p.DataWindowBlocks)
	buf = binary.BigEndian.AppendUint64(buf, p.DataWindowMinSeconds)
	buf = binary.BigEndian.AppendUint64(buf, p.BeaconRevealBlocks)
	buf = binary.BigEndian.AppendUint64(buf, p.BeaconRevealMinSeconds)
	buf = binary.BigEndian.AppendUint32(buf, p.L2GeneratorVersion)
	buf = binary.BigEndian.AppendUint32(buf, p.SamplingFracBits)
	buf = binary.BigEndian.AppendUint64(buf, p.GenesisBootstrapThresholdNoets)
	buf = binary.BigEndian.AppendUint64(buf, p.MinDocBytes)
	buf = binary.BigEndian.AppendUint64(buf, p.MaxDocBytes)
	buf = binary.BigEndian.AppendUint32(buf, p.MaxDocsPerSender)
	buf = binary.BigEndian.AppendUint64(buf, p.DedupEpochs)
	buf = binary.BigEndian.AppendUint64(buf, p.DataFeePerKiB)
	buf = append(buf, p.DataPowBitsPerKiB)
	buf = binary.BigEndian.AppendUint64(buf, p.TargetL1Bytes)
	buf = binary.BigEndian.AppendUint64(buf, p.MinL1Bytes)
	buf = binary.BigEndian.AppendUint64(buf, p.TargetCanaryBytes)
	buf = binary.BigEndian.AppendUint64(buf, p.MaxSenderShareBps)
	buf = binary.BigEndian.AppendUint32(buf, p.MinDistinctSenders)
	buf = binary.BigEndian.AppendUint32(buf, p.BatchBytes)
	buf = binary.BigEndian.AppendUint64(buf, p.TrimBps)
	buf = binary.BigEndian.AppendUint64(buf, p.L2WeightBps)
	buf = binary.BigEndian.AppendUint64(buf, p.TargetL2AnswerBytes)
	buf = binary.BigEndian.AppendUint64(buf, uint64(p.L2RegressionToleranceMicroNats))
	buf = binary.BigEndian.AppendUint64(buf, uint64(p.L2BandLowMicroNats))
	buf = binary.BigEndian.AppendUint64(buf, uint64(p.L2BandHighMicroNats))
	buf = binary.BigEndian.AppendUint64(buf, p.BeaconSlashNoets)
	buf = binary.BigEndian.AppendUint64(buf, p.DataShareBps)
	buf = binary.BigEndian.AppendUint64(buf, p.MaxExamDataBytesPerBlock)
	return ncrypto.DomainHash(DomainExamParamSet, buf)
}
