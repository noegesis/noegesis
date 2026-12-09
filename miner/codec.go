package miner

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"unicode/utf8"

	"github.com/noegesis/noegesis/evalvm"
)

var (
	brainFileMagic = []byte("NOEBRAIN")
	ErrBadBrainBin = errors.New("miner: invalid or corrupted .noe brain binary")
)

const (
	brainFormatVersion        uint32 = 2                      // V2: adds explicit 1-byte TensorFormat per tensor (SPEC-006 §6.1 WeightRootV2)
	MaxBrainNameBytes                = 1024                   // SPEC-006 §6.1.1: NameLen <= 1024 valid UTF-8 bytes
	MaxBrainFileBytes                = 64 * 1024 * 1024       // 64 MiB hard cap for untrusted P2P/HTTP payloads
	MaxFlagshipBrainFileBytes int64  = 2 * 1024 * 1024 * 1024 // 2 GiB cap for local flagship SPEC-002 models
	MaxProgramBytes                  = 4 * 1024 * 1024        // 4 MiB max bytecode size
	MaxBrainTensors                  = 65536
)

// WriteBrain streams a complete SPEC-001/002 Brain into w using canonical binary encoding.
func WriteBrain(w io.Writer, b *evalvm.Brain) error {
	if b == nil || b.Program == nil || b.Weights == nil {
		return evalvm.ErrNilBrain
	}
	bw := bufio.NewWriterSize(w, 256*1024)
	if _, err := bw.Write(brainFileMagic); err != nil {
		return err
	}
	var hdr4 [4]byte
	writeU32 := func(v uint32) error {
		binary.BigEndian.PutUint32(hdr4[:], v)
		_, err := bw.Write(hdr4[:])
		return err
	}
	if err := writeU32(brainFormatVersion); err != nil {
		return err
	}
	nameBytes := []byte(b.Name)
	if len(nameBytes) > MaxBrainNameBytes {
		return fmt.Errorf("%w: name length %d exceeds max %d", ErrBadBrainBin, len(nameBytes), MaxBrainNameBytes)
	}
	if !utf8.Valid(nameBytes) {
		return fmt.Errorf("%w: invalid UTF-8 name", ErrBadBrainBin)
	}
	if hasUTF8BOM(nameBytes) {
		return fmt.Errorf("%w: leading UTF-8 BOM is forbidden in name", ErrBadBrainBin)
	}
	if err := writeU32(uint32(len(nameBytes))); err != nil {
		return err
	}
	if _, err := bw.Write(nameBytes); err != nil {
		return err
	}
	progBytes := b.Program.Encode()
	if err := writeU32(uint32(len(progBytes))); err != nil {
		return err
	}
	if _, err := bw.Write(progBytes); err != nil {
		return err
	}
	if err := writeU32(uint32(len(b.Weights.Tensors))); err != nil {
		return err
	}
	var chunk [16384]byte
	for i, t := range b.Weights.Tensors {
		if !t.Format.Valid() {
			return fmt.Errorf("%w: tensor %d has invalid format %s", evalvm.ErrInvalidTensorFormat, i, t.Format)
		}
		if len(t.Values) == 0 {
			return fmt.Errorf("%w: tensor %d", evalvm.ErrEmptyTensor, i)
		}
		if err := writeU32(t.Rows); err != nil {
			return err
		}
		if err := writeU32(t.Cols); err != nil {
			return err
		}
		if err := bw.WriteByte(byte(t.Format)); err != nil {
			return err
		}
		if err := writeU32(uint32(len(t.Values))); err != nil {
			return err
		}
		vals := t.Values
		for len(vals) > 0 {
			n := len(vals)
			if n > len(chunk)/4 {
				n = len(chunk) / 4
			}
			for i := 0; i < n; i++ {
				binary.LittleEndian.PutUint32(chunk[4*i:4*i+4], uint32(vals[i]))
			}
			if _, err := bw.Write(chunk[:4*n]); err != nil {
				return err
			}
			vals = vals[n:]
		}
	}
	return bw.Flush()
}

// EncodeBrain serializes a complete SPEC-001/002 Brain (name, architecture bytecode,
// and quantized weight tensors) into a deterministic binary blob.
func EncodeBrain(b *evalvm.Brain) ([]byte, error) {
	var buf bytes.Buffer
	if err := WriteBrain(&buf, b); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeBrain reconstructs a SPEC-001/002 Brain from its canonical binary blob
// under the default 64 MiB untrusted network cap.
func DecodeBrain(data []byte) (*evalvm.Brain, error) {
	return DecodeBrainWithLimit(data, MaxBrainFileBytes)
}

// DecodeBrainWithLimit reconstructs a Brain from data with an explicit maxBytes cap.
func DecodeBrainWithLimit(data []byte, maxBytes int64) (*evalvm.Brain, error) {
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: file size %d exceeds max %d", ErrBadBrainBin, len(data), maxBytes)
	}
	return DecodeBrainReader(bytes.NewReader(data), int64(len(data)), maxBytes)
}

// DecodeBrainReader streams a canonical .noe binary of known totalBytes from r
// without duplicating the payload in memory. All length prefixes are bounds-checked
// against remaining bytes BEFORE slice allocation to defeat OOM bombs.
func DecodeBrainReader(r io.Reader, totalBytes int64, maxBytes int64) (*evalvm.Brain, error) {
	if totalBytes < 0 || totalBytes > maxBytes {
		return nil, fmt.Errorf("%w: file size %d exceeds max %d", ErrBadBrainBin, totalBytes, maxBytes)
	}
	br := bufio.NewReaderSize(r, 256*1024)
	rem := totalBytes
	readFull := func(dst []byte) error {
		if int64(len(dst)) > rem {
			return io.ErrUnexpectedEOF
		}
		if _, err := io.ReadFull(br, dst); err != nil {
			return err
		}
		rem -= int64(len(dst))
		return nil
	}
	var u32Buf [4]byte
	readU32 := func() (uint32, error) {
		if err := readFull(u32Buf[:]); err != nil {
			return 0, err
		}
		return binary.BigEndian.Uint32(u32Buf[:]), nil
	}

	magic := make([]byte, len(brainFileMagic))
	if err := readFull(magic); err != nil || !bytes.Equal(magic, brainFileMagic) {
		return nil, fmt.Errorf("%w: bad magic", ErrBadBrainBin)
	}
	ver, err := readU32()
	if err != nil {
		return nil, fmt.Errorf("%w: truncated version", ErrBadBrainBin)
	}
	if ver == 1 {
		return nil, fmt.Errorf("%w: v0 .noe 需要用 noegesis-import 重新编译 (legacy version %d)", ErrBadBrainBin, ver)
	}
	if ver != brainFormatVersion {
		return nil, fmt.Errorf("%w: unsupported version %d", ErrBadBrainBin, ver)
	}

	nameLen, err := readU32()
	if err != nil || nameLen > MaxBrainNameBytes || int64(nameLen) > rem {
		return nil, fmt.Errorf("%w: invalid name len", ErrBadBrainBin)
	}
	nameBytes := make([]byte, nameLen)
	if err := readFull(nameBytes); err != nil {
		return nil, fmt.Errorf("%w: truncated name", ErrBadBrainBin)
	}
	if !utf8.Valid(nameBytes) {
		return nil, fmt.Errorf("%w: invalid UTF-8 name", ErrBadBrainBin)
	}
	if hasUTF8BOM(nameBytes) {
		return nil, fmt.Errorf("%w: leading UTF-8 BOM is forbidden in name", ErrBadBrainBin)
	}

	progLen, err := readU32()
	if err != nil || progLen == 0 || progLen > MaxProgramBytes || int64(progLen) > rem {
		return nil, fmt.Errorf("%w: invalid program len", ErrBadBrainBin)
	}
	progBytes := make([]byte, progLen)
	if err := readFull(progBytes); err != nil {
		return nil, fmt.Errorf("%w: truncated program", ErrBadBrainBin)
	}
	prog, err := decodeProgram(progBytes)
	if err != nil {
		return nil, err
	}

	numTensors, err := readU32()
	if err != nil || numTensors == 0 || numTensors > MaxBrainTensors || int64(numTensors)*13 > rem {
		return nil, fmt.Errorf("%w: invalid tensor count", ErrBadBrainBin)
	}
	tensors := make([]evalvm.WeightTensor, numTensors)
	var chunk [16384]byte
	var fmtBuf [1]byte
	for i := uint32(0); i < numTensors; i++ {
		rows, err := readU32()
		if err != nil {
			return nil, fmt.Errorf("%w: tensor %d rows", ErrBadBrainBin, i)
		}
		cols, err := readU32()
		if err != nil {
			return nil, fmt.Errorf("%w: tensor %d cols", ErrBadBrainBin, i)
		}
		if err := readFull(fmtBuf[:]); err != nil {
			return nil, fmt.Errorf("%w: tensor %d format", ErrBadBrainBin, i)
		}
		format := evalvm.TensorFormat(fmtBuf[0])
		if !format.Valid() {
			return nil, fmt.Errorf("%w: tensor %d invalid format 0x%02x", ErrBadBrainBin, i, fmtBuf[0])
		}
		valLen, err := readU32()
		if err != nil {
			return nil, fmt.Errorf("%w: tensor %d len", ErrBadBrainBin, i)
		}
		if valLen == 0 || uint64(valLen) != uint64(rows)*uint64(cols) {
			return nil, fmt.Errorf("%w: tensor %d shape mismatch or empty", ErrBadBrainBin, i)
		}
		if int64(valLen)*4 > rem {
			return nil, fmt.Errorf("%w: tensor %d payload truncated", ErrBadBrainBin, i)
		}
		vals := make([]int32, valLen)
		off := 0
		for off < len(vals) {
			n := len(vals) - off
			if n > len(chunk)/4 {
				n = len(chunk) / 4
			}
			if err := readFull(chunk[:4*n]); err != nil {
				return nil, fmt.Errorf("%w: tensor %d values", ErrBadBrainBin, i)
			}
			for k := 0; k < n; k++ {
				vals[off+k] = int32(binary.LittleEndian.Uint32(chunk[4*k : 4*k+4]))
			}
			off += n
		}
		tensors[i] = evalvm.WeightTensor{
			Rows:   rows,
			Cols:   cols,
			Format: format,
			Values: vals,
		}
	}
	if rem != 0 {
		return nil, fmt.Errorf("%w: trailing bytes (%d)", ErrBadBrainBin, rem)
	}
	for idx, inst := range prog.Instructions {
		if opcodeUsesWeight(inst.Op) && uint32(inst.WeightID) >= numTensors {
			return nil, fmt.Errorf("%w: instruction %d weightID %d out of range [0, %d)", ErrBadBrainBin, idx, inst.WeightID, numTensors)
		}
	}

	return &evalvm.Brain{
		Name:    string(nameBytes),
		Program: prog,
		Weights: &evalvm.Weights{Tensors: tensors},
	}, nil
}

func hasUTF8BOM(b []byte) bool {
	return len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF
}

func opcodeUsesWeight(op evalvm.Opcode) bool {
	switch op {
	case evalvm.OpEmbedLookup,
		evalvm.OpMatVec,
		evalvm.OpAddBias,
		evalvm.OpQMatVecQ8,
		evalvm.OpQMatVecQ4,
		evalvm.OpRMSNormQ16,
		evalvm.OpRoPEQ16,
		evalvm.OpSSMScanStep:
		return true
	default:
		return false
	}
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

// SaveBrain writes a compiled SPEC-001/002 brain to path using buffered streaming I/O.
func SaveBrain(path string, b *evalvm.Brain) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if err := WriteBrain(f, b); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// LoadBrain reads a compiled SPEC-001/002 brain from path under the default 64 MiB cap.
func LoadBrain(path string) (*evalvm.Brain, error) {
	return LoadBrainWithLimit(path, MaxBrainFileBytes)
}

// LoadBrainWithLimit streams a compiled .noe brain from path with an explicit byte limit
// (e.g. MaxFlagshipBrainFileBytes = 2 GiB for local flagship SPEC-002 models).
func LoadBrainWithLimit(path string, maxBytes int64) (*evalvm.Brain, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	return DecodeBrainReader(f, info.Size(), maxBytes)
}
