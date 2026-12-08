package miner

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/noegesis/noegesis/evalvm"
)

var (
	brainFileMagic = []byte("NOEBRAIN")
	ErrBadBrainBin = errors.New("miner: invalid or corrupted .noe brain binary")
)

const (
	brainFormatVersion uint32 = 1
	MaxBrainFileBytes         = 64 * 1024 * 1024 // 64 MiB hard cap against OOM bombs
	MaxProgramBytes           = 4 * 1024 * 1024  // 4 MiB max bytecode size
	MaxBrainTensors           = 65536
)

// EncodeBrain serializes a complete SPEC-001 Brain (name, architecture bytecode,
// and quantized Q16.16 weight tensors) into a deterministic binary blob.
func EncodeBrain(b *evalvm.Brain) ([]byte, error) {
	if b == nil || b.Program == nil || b.Weights == nil {
		return nil, evalvm.ErrNilBrain
	}
	var buf bytes.Buffer
	buf.Write(brainFileMagic)
	_ = binary.Write(&buf, binary.BigEndian, brainFormatVersion)

	nameBytes := []byte(b.Name)
	_ = binary.Write(&buf, binary.BigEndian, uint32(len(nameBytes)))
	buf.Write(nameBytes)

	// Canonical program bytecode (matches evalvm.Program.Encode())
	progBytes := b.Program.Encode()
	_ = binary.Write(&buf, binary.BigEndian, uint32(len(progBytes)))
	buf.Write(progBytes)

	// Quantized Q16.16 weights
	_ = binary.Write(&buf, binary.BigEndian, uint32(len(b.Weights.Tensors)))
	for _, t := range b.Weights.Tensors {
		_ = binary.Write(&buf, binary.BigEndian, t.Rows)
		_ = binary.Write(&buf, binary.BigEndian, t.Cols)
		_ = binary.Write(&buf, binary.BigEndian, uint32(len(t.Values)))
		for _, v := range t.Values {
			_ = binary.Write(&buf, binary.LittleEndian, v)
		}
	}
	return buf.Bytes(), nil
}

// DecodeBrain reconstructs a SPEC-001 Brain from its canonical binary blob.
// All length prefixes are bounds-checked against remaining bytes BEFORE any
// slice allocation to defeat crafted OOM / memory-bomb .noe payloads.
func DecodeBrain(data []byte) (*evalvm.Brain, error) {
	if len(data) > MaxBrainFileBytes {
		return nil, fmt.Errorf("%w: file size %d exceeds max %d", ErrBadBrainBin, len(data), MaxBrainFileBytes)
	}
	r := bytes.NewReader(data)
	magic := make([]byte, len(brainFileMagic))
	if _, err := io.ReadFull(r, magic); err != nil || !bytes.Equal(magic, brainFileMagic) {
		return nil, fmt.Errorf("%w: bad magic", ErrBadBrainBin)
	}
	var ver uint32
	if err := binary.Read(r, binary.BigEndian, &ver); err != nil || ver != brainFormatVersion {
		return nil, fmt.Errorf("%w: unsupported version %d", ErrBadBrainBin, ver)
	}

	var nameLen uint32
	if err := binary.Read(r, binary.BigEndian, &nameLen); err != nil || nameLen > 1024 || int(nameLen) > r.Len() {
		return nil, fmt.Errorf("%w: invalid name len", ErrBadBrainBin)
	}
	nameBytes := make([]byte, nameLen)
	if _, err := io.ReadFull(r, nameBytes); err != nil {
		return nil, fmt.Errorf("%w: truncated name", ErrBadBrainBin)
	}

	var progLen uint32
	if err := binary.Read(r, binary.BigEndian, &progLen); err != nil || progLen == 0 || progLen > MaxProgramBytes || int(progLen) > r.Len() {
		return nil, fmt.Errorf("%w: invalid program len", ErrBadBrainBin)
	}
	progBytes := make([]byte, progLen)
	if _, err := io.ReadFull(r, progBytes); err != nil {
		return nil, fmt.Errorf("%w: truncated program", ErrBadBrainBin)
	}
	prog, err := decodeProgram(progBytes)
	if err != nil {
		return nil, err
	}

	var numTensors uint32
	if err := binary.Read(r, binary.BigEndian, &numTensors); err != nil || numTensors > MaxBrainTensors || uint64(numTensors)*12 > uint64(r.Len()) {
		return nil, fmt.Errorf("%w: invalid tensor count", ErrBadBrainBin)
	}
	tensors := make([]evalvm.WeightTensor, numTensors)
	for i := uint32(0); i < numTensors; i++ {
		var rows, cols, valLen uint32
		if err := binary.Read(r, binary.BigEndian, &rows); err != nil {
			return nil, fmt.Errorf("%w: tensor %d rows", ErrBadBrainBin, i)
		}
		if err := binary.Read(r, binary.BigEndian, &cols); err != nil {
			return nil, fmt.Errorf("%w: tensor %d cols", ErrBadBrainBin, i)
		}
		if err := binary.Read(r, binary.BigEndian, &valLen); err != nil {
			return nil, fmt.Errorf("%w: tensor %d len", ErrBadBrainBin, i)
		}
		if uint64(valLen) != uint64(rows)*uint64(cols) {
			return nil, fmt.Errorf("%w: tensor %d shape mismatch", ErrBadBrainBin, i)
		}
		if uint64(valLen)*4 > uint64(r.Len()) {
			return nil, fmt.Errorf("%w: tensor %d payload truncated", ErrBadBrainBin, i)
		}
		vals := make([]int32, valLen)
		if err := binary.Read(r, binary.LittleEndian, vals); err != nil {
			return nil, fmt.Errorf("%w: tensor %d values", ErrBadBrainBin, i)
		}
		tensors[i] = evalvm.WeightTensor{
			Rows:   rows,
			Cols:   cols,
			Values: vals,
		}
	}

	return &evalvm.Brain{
		Name:    string(nameBytes),
		Program: prog,
		Weights: &evalvm.Weights{Tensors: tensors},
	}, nil
}

func decodeProgram(b []byte) (*evalvm.Program, error) {
	r := bytes.NewReader(b)
	var p evalvm.Program
	if err := binary.Read(r, binary.BigEndian, &p.VocabSize); err != nil {
		return nil, fmt.Errorf("%w: vocab", ErrBadBrainBin)
	}
	var regCount uint32
	if err := binary.Read(r, binary.BigEndian, &regCount); err != nil || uint64(regCount)*4 > uint64(r.Len()) {
		return nil, fmt.Errorf("%w: reg count", ErrBadBrainBin)
	}
	p.RegisterDims = make([]uint32, regCount)
	if err := binary.Read(r, binary.BigEndian, p.RegisterDims); err != nil {
		return nil, fmt.Errorf("%w: reg dims", ErrBadBrainBin)
	}
	var stateCount uint32
	if err := binary.Read(r, binary.BigEndian, &stateCount); err != nil || uint64(stateCount)*2 > uint64(r.Len()) {
		return nil, fmt.Errorf("%w: state count", ErrBadBrainBin)
	}
	p.StateRegs = make([]uint16, stateCount)
	if err := binary.Read(r, binary.BigEndian, p.StateRegs); err != nil {
		return nil, fmt.Errorf("%w: state regs", ErrBadBrainBin)
	}
	if err := binary.Read(r, binary.BigEndian, &p.OutputReg); err != nil {
		return nil, fmt.Errorf("%w: output reg", ErrBadBrainBin)
	}
	var instCount uint32
	if err := binary.Read(r, binary.BigEndian, &instCount); err != nil || uint64(instCount)*18 > uint64(r.Len()) {
		return nil, fmt.Errorf("%w: inst count", ErrBadBrainBin)
	}
	p.Instructions = make([]evalvm.Instruction, instCount)
	for i := uint32(0); i < instCount; i++ {
		var op uint8
		var inst evalvm.Instruction
		if err := binary.Read(r, binary.BigEndian, &op); err != nil {
			return nil, fmt.Errorf("%w: inst %d op", ErrBadBrainBin, i)
		}
		inst.Op = evalvm.Opcode(op)
		if err := binary.Read(r, binary.BigEndian, &inst.Dst); err != nil {
			return nil, fmt.Errorf("%w: inst %d dst", ErrBadBrainBin, i)
		}
		if err := binary.Read(r, binary.BigEndian, &inst.SrcA); err != nil {
			return nil, fmt.Errorf("%w: inst %d srcA", ErrBadBrainBin, i)
		}
		if err := binary.Read(r, binary.BigEndian, &inst.SrcB); err != nil {
			return nil, fmt.Errorf("%w: inst %d srcB", ErrBadBrainBin, i)
		}
		if err := binary.Read(r, binary.BigEndian, &inst.WeightID); err != nil {
			return nil, fmt.Errorf("%w: inst %d weightID", ErrBadBrainBin, i)
		}
		if err := binary.Read(r, binary.LittleEndian, &inst.MinQ16); err != nil {
			return nil, fmt.Errorf("%w: inst %d minQ16", ErrBadBrainBin, i)
		}
		if err := binary.Read(r, binary.LittleEndian, &inst.MaxQ16); err != nil {
			return nil, fmt.Errorf("%w: inst %d maxQ16", ErrBadBrainBin, i)
		}
		if err := binary.Read(r, binary.BigEndian, &inst.Shift); err != nil {
			return nil, fmt.Errorf("%w: inst %d shift", ErrBadBrainBin, i)
		}
		p.Instructions[i] = inst
	}
	if r.Len() != 0 {
		return nil, fmt.Errorf("%w: trailing program bytes (%d)", ErrBadBrainBin, r.Len())
	}
	return &p, nil
}

// SaveBrain writes a compiled SPEC-001 brain to path.
func SaveBrain(path string, b *evalvm.Brain) error {
	raw, err := EncodeBrain(b)
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o644)
}

// LoadBrain reads a compiled SPEC-001 brain from path.
func LoadBrain(path string) (*evalvm.Brain, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return DecodeBrain(raw)
}
