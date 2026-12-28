package ledger

import (
	"bytes"
	"encoding/binary"
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

// SPEC-006 §6.4.1. These codecs are isolated from the active Wire v11 path.
const (
	MaxManifestProgramBytes = 262144
	manifestFixedBytes      = 76
	maxManifestBytes        = manifestFixedBytes + evalvm.MaxBrainNameBytesV11 + MaxManifestProgramBytes
	manifestMagic           = "NOEMANIF"
	manifestVersion         = 1
	ErrInvalidManifest      = ncrypto.SentinelError("ledger: invalid brain manifest")
)

// BrainManifestV1 contains only the canonical program and the weight commitment.
// Table entries and weight chunks are not part of the transaction.
type BrainManifestV1 struct {
	TierID            uint32
	Name              string
	Program           []byte
	NumTensors        uint32
	TotalPayloadBytes uint64
	TotalChunks       uint64
	WeightRoot        ncrypto.Hash
}

type manifestResources struct {
	registerBytes uint64
	ops           uint32
}

// Inspect the fixed-width Program.Encode layout without allocating any of the
// declared registers, state vectors or instructions. Only instructions reading a
// weight require WeightID to name a tensor (SPEC-006 §6.4.1 item 4).
func (m *BrainManifestV1) inspect() (manifestResources, error) {
	var r manifestResources
	if m == nil || len(m.Name) > evalvm.MaxBrainNameBytesV11 || !evalvm.IsValidUTF8([]byte(m.Name)) ||
		evalvm.ValidateBrainNameV11(m.Name) != nil || m.NumTensors == 0 || m.NumTensors > evalvm.MaxBrainTensorsV11 ||
		m.TotalPayloadBytes%4 != 0 || m.TotalPayloadBytes < 4*uint64(m.NumTensors) ||
		m.TotalChunks < uint64(m.NumTensors) || m.TotalChunks > m.TotalPayloadBytes/4 {
		return r, ErrInvalidManifest
	}
	p := m.Program
	// vocab, dimension count, state count, output, instruction count.
	if len(p) < 18 || len(p) > MaxManifestProgramBytes {
		return r, ErrInvalidManifest
	}
	nd := binary.BigEndian.Uint32(p[4:])
	if uint64(nd)*4 > uint64(len(p)-18) {
		return r, ErrInvalidManifest
	}
	p = p[8:]
	for i := uint32(0); i < nd; i++ {
		r.registerBytes += 4 * uint64(binary.BigEndian.Uint32(p))
		p = p[4:]
	}
	ns := binary.BigEndian.Uint32(p)
	if uint64(ns)*2 > uint64(len(p)-10) {
		return r, ErrInvalidManifest
	}
	p = p[4+2*int(ns)+2:]
	r.ops = binary.BigEndian.Uint32(p)
	p = p[4:]
	if 18*uint64(r.ops) != uint64(len(p)) {
		return r, ErrInvalidManifest
	}
	for len(p) != 0 {
		switch evalvm.Opcode(p[0]) {
		case evalvm.OpEmbedLookup, evalvm.OpMatVec, evalvm.OpAddBias, evalvm.OpQMatVecQ8, evalvm.OpQMatVecQ4,
			evalvm.OpRMSNormQ16, evalvm.OpSSMScanStep, evalvm.OpRoPEQ16:
			if uint32(binary.BigEndian.Uint16(p[7:])) >= m.NumTensors {
				return r, fmt.Errorf("%w: tensor index outside table", ErrInvalidManifest)
			}
		case evalvm.OpVecAdd, evalvm.OpVecMul, evalvm.OpReLU, evalvm.OpClamp, evalvm.OpScaleShift,
			evalvm.OpCopy, evalvm.OpSiLULUT, evalvm.OpRingWrite, evalvm.OpCausalAttnQ16, evalvm.OpTopKRoute:
		default:
			return r, fmt.Errorf("%w: unknown opcode %x", ErrInvalidManifest, p[0])
		}
		p = p[18:]
	}
	return r, nil
}

// Encode returns the exact SPEC-006 §6.4.1 representation.
func (m *BrainManifestV1) Encode() ([]byte, error) {
	if _, err := m.inspect(); err != nil {
		return nil, err
	}
	out := make([]byte, 0, manifestFixedBytes+len(m.Name)+len(m.Program))
	out = append(out, manifestMagic...)
	out = binary.BigEndian.AppendUint32(out, manifestVersion)
	out = binary.BigEndian.AppendUint32(out, m.TierID)
	out = binary.BigEndian.AppendUint32(out, uint32(len(m.Name)))
	out = append(out, m.Name...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(m.Program)))
	out = append(out, m.Program...)
	out = binary.BigEndian.AppendUint32(out, m.NumTensors)
	out = binary.BigEndian.AppendUint64(out, m.TotalPayloadBytes)
	out = binary.BigEndian.AppendUint64(out, m.TotalChunks)
	return append(out, m.WeightRoot[:]...), nil
}

// DecodeBrainManifestV1 checks lengths before slicing or copying. Returned
// metadata does not alias an input frame.
func DecodeBrainManifestV1(raw []byte) (*BrainManifestV1, error) {
	m, _, err := decodeManifestV12(raw)
	return m, err
}

func decodeManifestV12(raw []byte) (*BrainManifestV1, manifestResources, error) {
	if len(raw) < manifestFixedBytes || len(raw) > maxManifestBytes || string(raw[:8]) != manifestMagic ||
		binary.BigEndian.Uint32(raw[8:]) != manifestVersion {
		return nil, manifestResources{}, ErrInvalidManifest
	}
	n := binary.BigEndian.Uint32(raw[16:])
	if n > evalvm.MaxBrainNameBytesV11 || int(n) > len(raw)-manifestFixedBytes {
		return nil, manifestResources{}, ErrInvalidManifest
	}
	i := 20 + int(n)
	size := binary.BigEndian.Uint32(raw[i:])
	if size > MaxManifestProgramBytes || int(size) != len(raw)-manifestFixedBytes-int(n) {
		return nil, manifestResources{}, ErrInvalidManifest
	}
	tail := raw[i+4+int(size):]
	m := &BrainManifestV1{
		TierID: binary.BigEndian.Uint32(raw[12:]), Name: string(raw[20:i]), Program: bytes.Clone(raw[i+4 : i+4+int(size)]),
		NumTensors: binary.BigEndian.Uint32(tail), TotalPayloadBytes: binary.BigEndian.Uint64(tail[4:]),
		TotalChunks: binary.BigEndian.Uint64(tail[12:]), WeightRoot: ncrypto.Hash(tail[20:]),
	}
	res, err := m.inspect()
	if err != nil {
		return nil, manifestResources{}, err
	}
	return m, res, nil
}

// CandidateKeyV12 identifies one admitted reveal in an epoch (SPEC-006 §6.4.3).
func CandidateKeyV12(epoch uint64, miner ncrypto.Address, manifestHash ncrypto.Hash) ncrypto.Hash {
	return ncrypto.DomainHash("noegesis/v1/avail-candidate", binary.BigEndian.AppendUint64(nil, epoch), miner[:], manifestHash[:])
}
