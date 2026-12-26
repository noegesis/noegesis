package evalvm

import (
	"encoding/binary"
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

const (
	DomainArch       = "noegesis/v0/arch"
	DomainExam       = "noegesis/v0/exam"
	DomainInit       = "noegesis/v0/init"
	DomainStep       = "noegesis/v0/step"
	DomainStepMerkle = "noegesis/v0/step-merkle"
	DomainStateLeaf  = "noegesis/v0/state-leaf"
	DomainStateNode  = "noegesis/v0/state-node"
	DomainStatePad   = "noegesis/v0/state-pad"
)

// Opcode identifies a deterministic pure-integer tensor instruction per SPEC-001 section 4.
type Opcode uint8

const (
	OpEmbedLookup Opcode = 0x01
	OpMatVec      Opcode = 0x02
	OpAddBias     Opcode = 0x03
	OpVecAdd      Opcode = 0x04
	OpVecMul      Opcode = 0x05
	OpReLU        Opcode = 0x06
	OpClamp       Opcode = 0x07
	OpScaleShift  Opcode = 0x08
	OpCopy        Opcode = 0x09

	// SPEC-002 Block-Quantized Tensor, Attention, RoPE, SSM & MoE Opcodes
	OpQMatVecQ8     Opcode = 0x10
	OpQMatVecQ4     Opcode = 0x11
	OpRMSNormQ16    Opcode = 0x12
	OpSiLULUT       Opcode = 0x13
	OpRoPEQ16       Opcode = 0x15
	OpRingWrite     Opcode = 0x16
	OpCausalAttnQ16 Opcode = 0x17
	OpSSMScanStep   Opcode = 0x18
	OpTopKRoute     Opcode = 0x19
)

const (
	ErrNilBrain          = ncrypto.SentinelError("evalvm: nil brain, program, or weights")
	ErrInvalidProgram    = ncrypto.SentinelError("evalvm: invalid program definition")
	ErrInvalidWeights    = ncrypto.SentinelError("evalvm: invalid weight tensor definition")
	ErrMemoryLimitExceed = ncrypto.SentinelError("evalvm: memory limit exceeded")
	ErrGasLimitExceed    = ncrypto.SentinelError("evalvm: gas per token limit exceeded")
	ErrProgramOpsExceed  = ncrypto.SentinelError("evalvm: program instruction count limit exceeded")
	ErrInvalidExam       = ncrypto.SentinelError("evalvm: exam must contain at least 2 tokens within vocab")
	ErrInvalidStepIndex  = ncrypto.SentinelError("evalvm: step index out of range")
)

// TierLimits specifies the hard consensus resource envelope for a compute niche.
type TierLimits struct {
	TierID         uint32
	Name           string
	MaxMemoryBytes uint64
	MaxGasPerToken uint64
	MaxProgramOps  uint32
}

// TierEdge returns the immutable Phase 0 Edge compute niche resource limits.
// Returned by value from a function (never a mutable package var) per P0 #6.
func TierEdge() TierLimits {
	return TierLimits{
		TierID:         0,
		Name:           "Edge",
		MaxMemoryBytes: 64 * 1024, // 64 KiB for Phase 0 edge prototype
		MaxGasPerToken: 16_384,
		MaxProgramOps:  64,
	}
}

// TierDesktop returns the immutable Phase 0 Desktop compute niche resource limits.
func TierDesktop() TierLimits {
	return TierLimits{
		TierID:         1,
		Name:           "Desktop",
		MaxMemoryBytes: 512 * 1024,
		MaxGasPerToken: 131_072,
		MaxProgramOps:  256,
	}
}

// TierFlagship returns the immutable Phase 0 Flagship compute niche resource limits.
func TierFlagship() TierLimits {
	return TierLimits{
		TierID:         2,
		Name:           "Flagship",
		MaxMemoryBytes: 4 * 1024 * 1024,
		MaxGasPerToken: 1_048_576,
		MaxProgramOps:  1024,
	}
}

// Instruction represents a single deterministic SPEC-001 VM tensor op.
type Instruction struct {
	Op       Opcode
	Dst      uint16
	SrcA     uint16
	SrcB     uint16
	WeightID uint16
	MinQ16   int32
	MaxQ16   int32
	Shift    uint8
}

// Program defines the architecture-agnostic executable bytecode of a brain.
type Program struct {
	VocabSize    uint32
	RegisterDims []uint32
	StateRegs    []uint16
	OutputReg    uint16
	Instructions []Instruction
}

// Clone returns a deep copy of Program so callers cannot mutate consensus state.
func (p *Program) Clone() *Program {
	if p == nil {
		return nil
	}
	cp := *p
	if p.RegisterDims != nil {
		cp.RegisterDims = append([]uint32(nil), p.RegisterDims...)
	}
	if p.StateRegs != nil {
		cp.StateRegs = append([]uint16(nil), p.StateRegs...)
	}
	if p.Instructions != nil {
		cp.Instructions = append([]Instruction(nil), p.Instructions...)
	}
	return &cp
}

// Encode serializes the Program into its canonical consensus byte representation.
func (p *Program) Encode() []byte {
	size := 4 + 4 + len(p.RegisterDims)*4 + 4 + len(p.StateRegs)*2 + 2 + 4 + len(p.Instructions)*18
	buf := make([]byte, 0, size)
	buf = binary.BigEndian.AppendUint32(buf, p.VocabSize)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(p.RegisterDims)))
	for _, d := range p.RegisterDims {
		buf = binary.BigEndian.AppendUint32(buf, d)
	}
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(p.StateRegs)))
	for _, r := range p.StateRegs {
		buf = binary.BigEndian.AppendUint16(buf, r)
	}
	buf = binary.BigEndian.AppendUint16(buf, p.OutputReg)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(p.Instructions)))
	for _, inst := range p.Instructions {
		buf = append(buf, byte(inst.Op))
		buf = binary.BigEndian.AppendUint16(buf, inst.Dst)
		buf = binary.BigEndian.AppendUint16(buf, inst.SrcA)
		buf = binary.BigEndian.AppendUint16(buf, inst.SrcB)
		buf = binary.BigEndian.AppendUint16(buf, inst.WeightID)
		buf = binary.LittleEndian.AppendUint32(buf, uint32(inst.MinQ16))
		buf = binary.LittleEndian.AppendUint32(buf, uint32(inst.MaxQ16))
		buf = append(buf, inst.Shift)
	}
	return buf
}

// ArchHash computes SHA256("noegesis/v0/arch" || 0x00 || canonical_bytecode).
func (p *Program) ArchHash() ncrypto.Hash {
	return ncrypto.DomainHash(DomainArch, p.Encode())
}

// RegisterBytes returns total memory consumed by all registers (4 bytes per Q16.16 int32).
func (p *Program) RegisterBytes() uint64 {
	var total uint64
	for _, d := range p.RegisterDims {
		total += uint64(d) * 4
	}
	return total
}

// WeightTensor is an immutable row-major weight vector or matrix with an
// explicit SPEC-006 §6.1 storage format (DENSE_Q16, Q8_B32, or Q4_B32).
type WeightTensor struct {
	Rows   uint32
	Cols   uint32
	Format TensorFormat
	Values []int32
}

// ByteSize returns the byte footprint of this tensor's LE int32 payload words.
func (w WeightTensor) ByteSize() uint64 {
	return uint64(len(w.Values)) * 4
}

// Weights is the ordered collection of quantized tensors belonging to a brain.
type Weights struct {
	Tensors []WeightTensor
}

// Clone returns a deep copy of Weights including every tensor's Values slice.
func (ws *Weights) Clone() *Weights {
	if ws == nil {
		return nil
	}
	out := &Weights{Tensors: make([]WeightTensor, len(ws.Tensors))}
	for i, t := range ws.Tensors {
		cp := t
		if t.Values != nil {
			cp.Values = append([]int32(nil), t.Values...)
		}
		out.Tensors[i] = cp
	}
	return out
}

// TotalBytes returns total weight memory footprint in bytes.
func (ws *Weights) TotalBytes() uint64 {
	var total uint64
	for _, t := range ws.Tensors {
		total += t.ByteSize()
	}
	return total
}

// WeightRoot computes the binary SHA-256 Merkle root over all weight tensor leaves.
func (ws *Weights) WeightRoot() ncrypto.Hash {
	leaves := make([]ncrypto.Hash, len(ws.Tensors))
	for i, t := range ws.Tensors {
		leaves[i] = t.LeafHash(uint32(i))
	}
	return ncrypto.ComputeMerkleRoot(leaves)
}

// Brain packages an evolvable architecture program with its quantized weights.
type Brain struct {
	Name    string
	Program *Program
	Weights *Weights
}

// Clone returns a deep copy of Brain so callers cannot mutate consensus state.
func (b *Brain) Clone() *Brain {
	if b == nil {
		return nil
	}
	return &Brain{
		Name:    b.Name,
		Program: b.Program.Clone(),
		Weights: b.Weights.Clone(),
	}
}

// ArchHash returns the canonical hash of the brain's architecture program.
func (b *Brain) ArchHash() ncrypto.Hash {
	return b.Program.ArchHash()
}

// WeightRoot returns the canonical Merkle root of the brain's quantized weights.
func (b *Brain) WeightRoot() ncrypto.Hash {
	return b.Weights.WeightRoot()
}

// Validate checks structural soundness, tensor dimension compatibility, and
// static resource budgets against TierLimits before execution.
func (b *Brain) Validate(limits TierLimits) (uint64, error) {
	return b.validate(limits, false)
}

// ValidateForV11 includes SPEC-001 §4 per-step overhead. Only tests call this
// entry point until the Wire v11 cutover (plan item 22).
func (b *Brain) ValidateForV11(limits TierLimits) (uint64, error) {
	return b.validate(limits, true)
}

func (b *Brain) validate(limits TierLimits, chargeOverhead bool) (uint64, error) {
	if b == nil || b.Program == nil || b.Weights == nil {
		return 0, ErrNilBrain
	}
	p := b.Program
	ws := b.Weights

	if p.VocabSize < 2 {
		return 0, fmt.Errorf("%w: vocab size must be >= 2", ErrInvalidProgram)
	}
	if len(p.RegisterDims) == 0 {
		return 0, fmt.Errorf("%w: at least one register required", ErrInvalidProgram)
	}
	if uint32(len(p.Instructions)) > limits.MaxProgramOps {
		return 0, fmt.Errorf("%w: %d > %d", ErrProgramOpsExceed, len(p.Instructions), limits.MaxProgramOps)
	}
	if int(p.OutputReg) >= len(p.RegisterDims) {
		return 0, fmt.Errorf("%w: output register %d out of range", ErrInvalidProgram, p.OutputReg)
	}
	if p.RegisterDims[p.OutputReg] != p.VocabSize {
		return 0, fmt.Errorf("%w: output register dim %d != vocab size %d", ErrInvalidProgram, p.RegisterDims[p.OutputReg], p.VocabSize)
	}
	for r, d := range p.RegisterDims {
		if d == 0 {
			return 0, fmt.Errorf("%w: register %d has zero dimension", ErrInvalidProgram, r)
		}
	}

	seenState := make(map[uint16]bool, len(p.StateRegs))
	for _, r := range p.StateRegs {
		if int(r) >= len(p.RegisterDims) {
			return 0, fmt.Errorf("%w: state register %d out of range", ErrInvalidProgram, r)
		}
		if seenState[r] {
			return 0, fmt.Errorf("%w: duplicate state register %d", ErrInvalidProgram, r)
		}
		seenState[r] = true
	}

	for i, t := range ws.Tensors {
		if !t.Format.Valid() {
			return 0, fmt.Errorf("%w: tensor %d has invalid format %s", ErrInvalidTensorFormat, i, t.Format)
		}
		expected := uint64(t.Rows) * uint64(t.Cols)
		if t.Rows == 0 || t.Cols == 0 || len(t.Values) == 0 || uint64(len(t.Values)) != expected {
			return 0, fmt.Errorf("%w: tensor %d shape %dx%d does not match len %d", ErrInvalidWeights, i, t.Rows, t.Cols, len(t.Values))
		}
	}

	totalMem := p.RegisterBytes() + ws.TotalBytes()
	if totalMem > limits.MaxMemoryBytes {
		return 0, fmt.Errorf("%w: %d > %d bytes", ErrMemoryLimitExceed, totalMem, limits.MaxMemoryBytes)
	}

	var gasPerToken uint64
	if chargeOverhead {
		var err error
		gasPerToken, err = stepOverheadGas(p)
		if err != nil {
			return 0, err
		}
		if gasPerToken > limits.MaxGasPerToken {
			return 0, fmt.Errorf("%w: %d > %d gas/token", ErrGasLimitExceed, gasPerToken, limits.MaxGasPerToken)
		}
	}
	numRegs := len(p.RegisterDims)
	numWeights := len(ws.Tensors)

	for idx, inst := range p.Instructions {
		if int(inst.Dst) >= numRegs {
			return 0, fmt.Errorf("%w: op %d dst reg %d out of range", ErrInvalidProgram, idx, inst.Dst)
		}
		dstDim := p.RegisterDims[inst.Dst]
		var opGas uint64

		switch inst.Op {
		case OpEmbedLookup:
			if int(inst.WeightID) >= numWeights {
				return 0, fmt.Errorf("%w: op %d weight %d out of range", ErrInvalidProgram, idx, inst.WeightID)
			}
			w := ws.Tensors[inst.WeightID]
			if w.Format != TensorFormatDenseQ16 {
				return 0, fmt.Errorf("%w: op %d EMBED_LOOKUP requires DENSE_Q16, got %s", ErrInvalidTensorFormat, idx, w.Format)
			}
			if w.Rows != p.VocabSize || w.Cols != dstDim {
				return 0, fmt.Errorf("%w: op %d EMBED_LOOKUP weight shape %dx%d != %dx%d", ErrInvalidProgram, idx, w.Rows, w.Cols, p.VocabSize, dstDim)
			}
			opGas = uint64(dstDim)

		case OpMatVec:
			if int(inst.SrcA) >= numRegs || int(inst.WeightID) >= numWeights {
				return 0, fmt.Errorf("%w: op %d MATVEC reg/weight out of range", ErrInvalidProgram, idx)
			}
			srcDim := p.RegisterDims[inst.SrcA]
			w := ws.Tensors[inst.WeightID]
			if w.Format != TensorFormatDenseQ16 {
				return 0, fmt.Errorf("%w: op %d MATVEC requires DENSE_Q16, got %s", ErrInvalidTensorFormat, idx, w.Format)
			}
			if w.Rows != dstDim || w.Cols != srcDim {
				return 0, fmt.Errorf("%w: op %d MATVEC weight shape %dx%d != %dx%d", ErrInvalidProgram, idx, w.Rows, w.Cols, dstDim, srcDim)
			}
			opGas = uint64(dstDim) * uint64(srcDim)

		case OpAddBias:
			if int(inst.WeightID) >= numWeights {
				return 0, fmt.Errorf("%w: op %d ADD_BIAS weight out of range", ErrInvalidProgram, idx)
			}
			w := ws.Tensors[inst.WeightID]
			if w.Format != TensorFormatDenseQ16 {
				return 0, fmt.Errorf("%w: op %d ADD_BIAS requires DENSE_Q16, got %s", ErrInvalidTensorFormat, idx, w.Format)
			}
			if uint64(len(w.Values)) != uint64(dstDim) {
				return 0, fmt.Errorf("%w: op %d ADD_BIAS len %d != dst dim %d", ErrInvalidProgram, idx, len(w.Values), dstDim)
			}
			opGas = uint64(dstDim)

		case OpVecAdd:
			if int(inst.SrcA) >= numRegs || int(inst.SrcB) >= numRegs {
				return 0, fmt.Errorf("%w: op %d VEC_ADD reg out of range", ErrInvalidProgram, idx)
			}
			if p.RegisterDims[inst.SrcA] != dstDim || p.RegisterDims[inst.SrcB] != dstDim {
				return 0, fmt.Errorf("%w: op %d VEC_ADD dim mismatch", ErrInvalidProgram, idx)
			}
			opGas = uint64(dstDim)

		case OpVecMul:
			if int(inst.SrcA) >= numRegs || int(inst.SrcB) >= numRegs {
				return 0, fmt.Errorf("%w: op %d VEC_MUL reg out of range", ErrInvalidProgram, idx)
			}
			if p.RegisterDims[inst.SrcA] != dstDim || p.RegisterDims[inst.SrcB] != dstDim {
				return 0, fmt.Errorf("%w: op %d VEC_MUL dim mismatch", ErrInvalidProgram, idx)
			}
			opGas = 2 * uint64(dstDim)

		case OpReLU:
			opGas = uint64(dstDim)

		case OpClamp:
			if inst.MinQ16 > inst.MaxQ16 {
				return 0, fmt.Errorf("%w: op %d CLAMP min > max", ErrInvalidProgram, idx)
			}
			opGas = uint64(dstDim)

		case OpScaleShift:
			if inst.Shift > 15 {
				return 0, fmt.Errorf("%w: op %d SCALE_SHIFT shift %d > 15", ErrInvalidProgram, idx, inst.Shift)
			}
			opGas = uint64(dstDim)

		case OpCopy:
			if int(inst.SrcA) >= numRegs || p.RegisterDims[inst.SrcA] != dstDim {
				return 0, fmt.Errorf("%w: op %d COPY reg out of range or dim mismatch", ErrInvalidProgram, idx)
			}
			opGas = uint64(dstDim)

		case OpQMatVecQ8:
			if int(inst.SrcA) >= numRegs || int(inst.WeightID) >= numWeights {
				return 0, fmt.Errorf("%w: op %d QMATVEC_Q8 reg/weight out of range", ErrInvalidProgram, idx)
			}
			srcDim := p.RegisterDims[inst.SrcA]
			if srcDim%BlockSize32 != 0 {
				return 0, fmt.Errorf("%w: op %d QMATVEC_Q8 srcDim %d not multiple of 32", ErrBadBlockDim, idx, srcDim)
			}
			w := ws.Tensors[inst.WeightID]
			if w.Format != TensorFormatQ8B32 {
				return 0, fmt.Errorf("%w: op %d QMATVEC_Q8 requires Q8_B32, got %s", ErrInvalidTensorFormat, idx, w.Format)
			}
			wantCols := (srcDim / BlockSize32) * Q8BlockWords
			if w.Rows != dstDim || w.Cols != wantCols {
				return 0, fmt.Errorf("%w: op %d QMATVEC_Q8 weight shape %dx%d != %dx%d", ErrInvalidProgram, idx, w.Rows, w.Cols, dstDim, wantCols)
			}
			opGas = (uint64(dstDim) * uint64(srcDim)) / 4

		case OpQMatVecQ4:
			if int(inst.SrcA) >= numRegs || int(inst.WeightID) >= numWeights {
				return 0, fmt.Errorf("%w: op %d QMATVEC_Q4 reg/weight out of range", ErrInvalidProgram, idx)
			}
			srcDim := p.RegisterDims[inst.SrcA]
			if srcDim%BlockSize32 != 0 {
				return 0, fmt.Errorf("%w: op %d QMATVEC_Q4 srcDim %d not multiple of 32", ErrBadBlockDim, idx, srcDim)
			}
			w := ws.Tensors[inst.WeightID]
			if w.Format != TensorFormatQ4B32 {
				return 0, fmt.Errorf("%w: op %d QMATVEC_Q4 requires Q4_B32, got %s", ErrInvalidTensorFormat, idx, w.Format)
			}
			wantCols := (srcDim / BlockSize32) * Q4BlockWords
			if w.Rows != dstDim || w.Cols != wantCols {
				return 0, fmt.Errorf("%w: op %d QMATVEC_Q4 weight shape %dx%d != %dx%d", ErrInvalidProgram, idx, w.Rows, w.Cols, dstDim, wantCols)
			}
			opGas = (uint64(dstDim) * uint64(srcDim)) / 6

		case OpRMSNormQ16:
			if int(inst.SrcA) >= numRegs || int(inst.WeightID) >= numWeights {
				return 0, fmt.Errorf("%w: op %d RMS_NORM_Q16 reg/weight out of range", ErrInvalidProgram, idx)
			}
			w := ws.Tensors[inst.WeightID]
			if w.Format != TensorFormatDenseQ16 {
				return 0, fmt.Errorf("%w: op %d RMS_NORM_Q16 requires DENSE_Q16, got %s", ErrInvalidTensorFormat, idx, w.Format)
			}
			if p.RegisterDims[inst.SrcA] != dstDim || uint64(len(w.Values)) != uint64(dstDim) {
				return 0, fmt.Errorf("%w: op %d RMS_NORM_Q16 dim mismatch", ErrInvalidProgram, idx)
			}
			opGas = 4 * uint64(dstDim)

		case OpSSMScanStep:
			if int(inst.SrcA) >= numRegs || int(inst.SrcB) >= numRegs || int(inst.WeightID) >= numWeights {
				return 0, fmt.Errorf("%w: op %d SSM_SCAN_STEP reg/weight out of range", ErrInvalidProgram, idx)
			}
			w := ws.Tensors[inst.WeightID]
			if w.Format != TensorFormatDenseQ16 {
				return 0, fmt.Errorf("%w: op %d SSM_SCAN_STEP requires DENSE_Q16, got %s", ErrInvalidTensorFormat, idx, w.Format)
			}
			if p.RegisterDims[inst.SrcA] != dstDim || p.RegisterDims[inst.SrcB] != dstDim || uint64(len(w.Values)) != uint64(dstDim) {
				return 0, fmt.Errorf("%w: op %d SSM_SCAN_STEP dim mismatch", ErrInvalidProgram, idx)
			}
			opGas = 4 * uint64(dstDim)

		case OpSiLULUT:
			opGas = 2 * uint64(dstDim)

		case OpRoPEQ16:
			if int(inst.SrcA) >= numRegs || int(inst.WeightID) >= numWeights {
				return 0, fmt.Errorf("%w: op %d ROPE_Q16 reg/weight out of range", ErrInvalidProgram, idx)
			}
			if dstDim%2 != 0 || p.RegisterDims[inst.SrcA] != dstDim {
				return 0, fmt.Errorf("%w: op %d ROPE_Q16 requires even matching dim", ErrInvalidProgram, idx)
			}
			w := ws.Tensors[inst.WeightID]
			if w.Format != TensorFormatDenseQ16 {
				return 0, fmt.Errorf("%w: op %d ROPE_Q16 requires DENSE_Q16, got %s", ErrInvalidTensorFormat, idx, w.Format)
			}
			if w.Rows == 0 || w.Cols != dstDim {
				return 0, fmt.Errorf("%w: op %d ROPE_Q16 table cols %d != %d", ErrInvalidProgram, idx, w.Cols, dstDim)
			}
			opGas = 4 * uint64(dstDim)

		case OpRingWrite:
			if int(inst.SrcA) >= numRegs {
				return 0, fmt.Errorf("%w: op %d RING_WRITE src reg out of range", ErrInvalidProgram, idx)
			}
			srcDim := p.RegisterDims[inst.SrcA]
			if srcDim == 0 || dstDim%srcDim != 0 {
				return 0, fmt.Errorf("%w: op %d RING_WRITE ring dim %d not multiple of %d", ErrInvalidProgram, idx, dstDim, srcDim)
			}
			opGas = uint64(srcDim)

		case OpCausalAttnQ16:
			vRingReg := int(inst.MinQ16)
			if int(inst.SrcA) >= numRegs || int(inst.SrcB) >= numRegs || vRingReg < 0 || vRingReg >= numRegs {
				return 0, fmt.Errorf("%w: op %d CAUSAL_ATTN_Q16 reg out of range", ErrInvalidProgram, idx)
			}
			if p.RegisterDims[inst.SrcA] != dstDim {
				return 0, fmt.Errorf("%w: op %d CAUSAL_ATTN_Q16 Q dim mismatch", ErrInvalidProgram, idx)
			}
			if inst.Shift > 1 && dstDim%uint32(inst.Shift) != 0 {
				return 0, fmt.Errorf("%w: op %d CAUSAL_ATTN_Q16 dim %d not divisible by %d heads", ErrInvalidProgram, idx, dstDim, inst.Shift)
			}
			kRingDim := p.RegisterDims[inst.SrcB]
			vRingDim := p.RegisterDims[vRingReg]
			if kRingDim == 0 || kRingDim != vRingDim || kRingDim%dstDim != 0 {
				return 0, fmt.Errorf("%w: op %d CAUSAL_ATTN_Q16 KV ring shape mismatch", ErrInvalidProgram, idx)
			}
			capSlots := uint64(kRingDim / dstDim)
			opGas = capSlots * uint64(dstDim) * 2

		case OpTopKRoute:
			if int(inst.SrcA) >= numRegs || p.RegisterDims[inst.SrcA] != dstDim {
				return 0, fmt.Errorf("%w: op %d TOPK_ROUTE reg mismatch", ErrInvalidProgram, idx)
			}
			if inst.Shift == 0 || uint32(inst.Shift) > dstDim {
				return 0, fmt.Errorf("%w: op %d TOPK_ROUTE invalid K=%d for E=%d", ErrInvalidProgram, idx, inst.Shift, dstDim)
			}
			opGas = uint64(dstDim)*uint64(inst.Shift) + 16

		default:
			return 0, fmt.Errorf("%w: op %d unknown opcode 0x%02x", ErrInvalidProgram, idx, uint8(inst.Op))
		}

		sum, ok := addCheckedU64(gasPerToken, opGas)
		if chargeOverhead && !ok {
			return 0, fmt.Errorf("%w: gas overflow at op %d", ErrInvalidProgram, idx)
		}
		gasPerToken = sum
		if gasPerToken > limits.MaxGasPerToken {
			return 0, fmt.Errorf("%w: %d > %d gas/token", ErrGasLimitExceed, gasPerToken, limits.MaxGasPerToken)
		}
	}

	if len(ws.Tensors) == 0 {
		return 0, fmt.Errorf("%w: brain must contain at least 1 weight tensor", ErrEmptyTensor)
	}

	return gasPerToken, nil
}
