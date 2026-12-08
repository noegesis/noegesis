package protocol

import (
	"encoding/binary"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

const DomainExamParamSet = "noegesis/v1/exam-param-set"

// ExamOracleParams centralizes every SPEC-004 §9 *calibrate* parameter in one
// struct hashed canonically into ParamSetHash -> ExamRoot (SPEC-004 §5.6 & §9).
// Every field below is an initial *calibrate* value (待测试网校准).
type ExamOracleParams struct {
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
		MinDocBytes:                    1024,            // 1 KiB
		MaxDocBytes:                    64 * 1024,       // 64 KiB
		MaxDocsPerSender:               64,              // 64 docs/epoch/sender
		DedupEpochs:                    8,               // 8-epoch rolling exact dedup
		DataFeePerKiB:                  100_000,         // 0.001 NOE/KiB (*calibrate* 待测试网校准)
		DataPowBitsPerKiB:              10,              // bootstrap PoW bits/KiB (*calibrate* 待测试网校准)
		TargetL1Bytes:                  512 * 1024,      // 512 KiB
		MinL1Bytes:                     128 * 1024,      // 128 KiB (32 batches * 4 KiB)
		TargetCanaryBytes:              16 * 1024,       // 16 KiB
		MaxSenderShareBps:              1_000,           // 10%
		MinDistinctSenders:             16,              // 16 distinct senders
		BatchBytes:                     4096,            // 4 KiB
		TrimBps:                        1_000,           // 10% trimmed each side
		L2WeightBps:                    2_500,           // 25% Layer 2 weight
		TargetL2AnswerBytes:            32 * 1024,       // 32 KiB Layer 2 answer bytes
		L2RegressionToleranceMicroNats: 10_000,          // 0.01 nat/B (*calibrate* 待测试网校准)
		L2BandLowMicroNats:             300_000,         // 0.30 nat/B (*calibrate* 待测试网校准)
		L2BandHighMicroNats:            1_500_000,       // 1.50 nat/B (*calibrate* 待测试网校准)
		BeaconSlashNoets:               10 * NoetsPerNOE, // 10 NOE (*calibrate* 待测试网校准)
		DataShareBps:                   500,             // 5% to untrimmed scored data contributors
		MaxExamDataBytesPerBlock:       1024 * 1024,     // 1 MiB/block
	}
}

// ParamSetHash computes the canonical 32-byte SHA-256 commitment over all
// SPEC-004 §9 parameters in fixed big-endian order for inclusion in ExamRoot.
func (p ExamOracleParams) ParamSetHash() ncrypto.Hash {
	buf := make([]byte, 0, 21*8)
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
