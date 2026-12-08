package evalvm

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"sync"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

const (
	// SPEC-006 §6.1 domain tags and chunk geometry for WeightRootV2.
	DomainWeightChunk  = "noegesis/v1/wchunk"
	DomainWeightTensor = "noegesis/v1/tensor"
	WeightChunkBytes   = 4096 // 4 KiB
	WeightChunkWords   = WeightChunkBytes / 4

	// SPEC-006 §8 maximum serialized proof size for one-step / row openings (8 MiB).
	MaxProofBytes = 8 * 1024 * 1024
)

// TensorFormat identifies the explicit storage/quantization format of a WeightTensor
// per SPEC-006 §6.1.
type TensorFormat uint8

const (
	TensorFormatDenseQ16 TensorFormat = 0x01 // DENSE_Q16 (Q16.16 int32 words)
	TensorFormatQ8B32    TensorFormat = 0x02 // Q8_B32 (9 int32 words per 32-lane block)
	TensorFormatQ4B32    TensorFormat = 0x03 // Q4_B32 (5 int32 words per 32-lane block)
)

// Valid reports whether f is one of the normative SPEC-006 §6.1 tensor formats.
func (f TensorFormat) Valid() bool {
	return f == TensorFormatDenseQ16 || f == TensorFormatQ8B32 || f == TensorFormatQ4B32
}

// String returns the canonical SPEC-006 name of f.
func (f TensorFormat) String() string {
	switch f {
	case TensorFormatDenseQ16:
		return "DENSE_Q16"
	case TensorFormatQ8B32:
		return "Q8_B32"
	case TensorFormatQ4B32:
		return "Q4_B32"
	default:
		return fmt.Sprintf("UNKNOWN(0x%02x)", uint8(f))
	}
}

var (
	ErrInvalidTensorFormat = errors.New("evalvm: invalid or mismatched tensor format")
	ErrEmptyTensor         = errors.New("evalvm: empty weight tensor is illegal under WeightRootV2")
	ErrInvalidRowRange     = errors.New("evalvm: row opening range out of bounds")
	ErrInvalidRowOpening   = errors.New("evalvm: invalid WeightRootV2 row/chunk opening proof")
)

// TensorLeafFields holds the tensor metadata committed inside a SPEC-006 §6.1 TensorLeaf.
type TensorLeafFields struct {
	Index   uint32
	Rows    uint32
	Cols    uint32
	Format  TensorFormat
	ByteLen uint64
}

// ChunkOpening carries one raw 4 KiB (or shorter final, never padded) payload
// chunk and its Merkle inclusion proof into the tensor's ChunkRoot.
type ChunkOpening struct {
	ChunkIndex uint64
	Data       []byte
	Proof      *ncrypto.MerkleProof
}

// RowOpening proves the exact contents of rows [RowStart, RowStart+RowCount)
// of tensor Tensor.Index against a committed WeightRootV2.
type RowOpening struct {
	Tensor      TensorLeafFields
	RowStart    uint32
	RowCount    uint32
	ChunkRoot   ncrypto.Hash
	TensorProof *ncrypto.MerkleProof
	Chunks      []ChunkOpening
}

// EstimatedProofBytes returns the canonical wire size in bytes of the opening
// (metadata header + chunk payloads + chunk Merkle sibling hashes + tensor Merkle sibling hashes).
func (r *RowOpening) EstimatedProofBytes() int {
	if r == nil {
		return 0
	}
	const hashBytes = 32
	// TensorLeafFields (4+4+4+1+8=21) + rowStart(4) + rowCount(4) + chunkRoot(32)
	size := 21 + 4 + 4 + hashBytes
	if r.TensorProof != nil {
		size += 4 + len(r.TensorProof.Siblings)*(hashBytes+1)
	}
	for _, ch := range r.Chunks {
		size += 8 + 4 + len(ch.Data)
		if ch.Proof != nil {
			size += 4 + len(ch.Proof.Siblings)*(hashBytes+1)
		}
	}
	return size
}

// HashWeightChunk computes SPEC-006 §6.1:
//
//	ChunkLeaf(c) = DomainHash("noegesis/v1/wchunk", be64(c), chunkBytes)
func HashWeightChunk(chunkIndex uint64, chunkBytes []byte) ncrypto.Hash {
	var idxBuf [8]byte
	binary.BigEndian.PutUint64(idxBuf[:], chunkIndex)
	return ncrypto.DomainHash(DomainWeightChunk, idxBuf[:], chunkBytes)
}

// ComputeTensorLeaf computes SPEC-006 §6.1:
//
//	TensorLeaf(idx) = DomainHash("noegesis/v1/tensor",
//	    be32(idx) || be32(rows) || be32(cols) || be8(format) || be64(byte_len) || chunkRoot)
func ComputeTensorLeaf(fields TensorLeafFields, chunkRoot ncrypto.Hash) ncrypto.Hash {
	var hdr [21]byte
	binary.BigEndian.PutUint32(hdr[0:4], fields.Index)
	binary.BigEndian.PutUint32(hdr[4:8], fields.Rows)
	binary.BigEndian.PutUint32(hdr[8:12], fields.Cols)
	hdr[12] = byte(fields.Format)
	binary.BigEndian.PutUint64(hdr[13:21], fields.ByteLen)
	return ncrypto.DomainHash(DomainWeightTensor, hdr[:], chunkRoot[:])
}

// NumChunks returns the number of 4 KiB payload chunks for this tensor (0 if empty).
func (w WeightTensor) NumChunks() int {
	if len(w.Values) == 0 {
		return 0
	}
	return (len(w.Values) + WeightChunkWords - 1) / WeightChunkWords
}

// ChunkBytes serializes chunk index c of w into its raw little-endian int32
// byte slice (up to 4096 bytes; final chunk may be short and is never padded).
func (w WeightTensor) ChunkBytes(chunkIdx uint64) ([]byte, error) {
	if len(w.Values) == 0 {
		return nil, ErrEmptyTensor
	}
	numChunks := uint64(w.NumChunks())
	if chunkIdx >= numChunks {
		return nil, fmt.Errorf("%w: chunk %d >= %d", ErrInvalidRowRange, chunkIdx, numChunks)
	}
	startWord := int(chunkIdx) * WeightChunkWords
	endWord := startWord + WeightChunkWords
	if endWord > len(w.Values) {
		endWord = len(w.Values)
	}
	out := make([]byte, (endWord-startWord)*4)
	for i, v := range w.Values[startWord:endWord] {
		binary.LittleEndian.PutUint32(out[4*i:4*i+4], uint32(v))
	}
	return out, nil
}

// ChunkLeaves computes all 4 KiB ChunkLeaf digests for w deterministically.
// For large tensors (>= 64 chunks = 256 KiB), independent chunk hashes are
// computed across GOMAXPROCS workers writing into disjoint slice slots.
func (w WeightTensor) ChunkLeaves() []ncrypto.Hash {
	nChunks := w.NumChunks()
	if nChunks == 0 {
		return nil
	}
	leaves := make([]ncrypto.Hash, nChunks)

	hashRange := func(lo, hi int) {
		var buf [WeightChunkBytes]byte
		for c := lo; c < hi; c++ {
			startWord := c * WeightChunkWords
			endWord := startWord + WeightChunkWords
			if endWord > len(w.Values) {
				endWord = len(w.Values)
			}
			nBytes := (endWord - startWord) * 4
			for i, v := range w.Values[startWord:endWord] {
				binary.LittleEndian.PutUint32(buf[4*i:4*i+4], uint32(v))
			}
			leaves[c] = HashWeightChunk(uint64(c), buf[:nBytes])
		}
	}

	workers := runtime.GOMAXPROCS(0)
	if workers <= 1 || nChunks < 64 {
		hashRange(0, nChunks)
		return leaves
	}
	if workers > nChunks {
		workers = nChunks
	}
	var wg sync.WaitGroup
	step := (nChunks + workers - 1) / workers
	for start := 0; start < nChunks; start += step {
		end := start + step
		if end > nChunks {
			end = nChunks
		}
		wg.Add(1)
		go func(lo, hi int) {
			defer wg.Done()
			hashRange(lo, hi)
		}(start, end)
	}
	wg.Wait()
	return leaves
}

// ChunkRoot computes the SPEC-003 §1.2 Merkle root over all 4 KiB ChunkLeaves of w.
func (w WeightTensor) ChunkRoot() ncrypto.Hash {
	return ncrypto.ComputeMerkleRoot(w.ChunkLeaves())
}

// LeafFields returns the TensorLeafFields header for this tensor at index idx.
func (w WeightTensor) LeafFields(idx uint32) TensorLeafFields {
	return TensorLeafFields{
		Index:   idx,
		Rows:    w.Rows,
		Cols:    w.Cols,
		Format:  w.Format,
		ByteLen: uint64(len(w.Values)) * 4,
	}
}

// LeafHash computes SPEC-006 §6.1 TensorLeaf(idx) for this tensor.
func (w WeightTensor) LeafHash(idx uint32) ncrypto.Hash {
	return ComputeTensorLeaf(w.LeafFields(idx), w.ChunkRoot())
}

// OpenChunk builds a standalone 4 KiB chunk opening (with both chunk proof and
// tensor proof against WeightRootV2) for chunkIdx of tensor tensorIdx.
func (ws *Weights) OpenChunk(tensorIdx uint32, chunkIdx uint64) (TensorLeafFields, ChunkOpening, *ncrypto.MerkleProof, error) {
	if ws == nil || int(tensorIdx) >= len(ws.Tensors) {
		return TensorLeafFields{}, ChunkOpening{}, nil, fmt.Errorf("%w: tensor index %d out of range", ErrInvalidRowRange, tensorIdx)
	}
	t := ws.Tensors[tensorIdx]
	if !t.Format.Valid() {
		return TensorLeafFields{}, ChunkOpening{}, nil, fmt.Errorf("%w: tensor %d format %s", ErrInvalidTensorFormat, tensorIdx, t.Format)
	}
	if t.Rows == 0 || t.Cols == 0 || len(t.Values) == 0 || uint64(len(t.Values)) != uint64(t.Rows)*uint64(t.Cols) {
		return TensorLeafFields{}, ChunkOpening{}, nil, fmt.Errorf("%w: tensor %d", ErrEmptyTensor, tensorIdx)
	}

	chunkLeaves := t.ChunkLeaves()
	if chunkIdx >= uint64(len(chunkLeaves)) {
		return TensorLeafFields{}, ChunkOpening{}, nil, fmt.Errorf("%w: chunk %d >= %d", ErrInvalidRowRange, chunkIdx, len(chunkLeaves))
	}
	chunkData, err := t.ChunkBytes(chunkIdx)
	if err != nil {
		return TensorLeafFields{}, ChunkOpening{}, nil, err
	}
	chunkProof, err := ncrypto.BuildMerkleProof(chunkLeaves, int(chunkIdx))
	if err != nil {
		return TensorLeafFields{}, ChunkOpening{}, nil, err
	}

	tensorLeaves := make([]ncrypto.Hash, len(ws.Tensors))
	for i, wt := range ws.Tensors {
		if uint32(i) == tensorIdx {
			tensorLeaves[i] = ComputeTensorLeaf(t.LeafFields(tensorIdx), ncrypto.ComputeMerkleRoot(chunkLeaves))
		} else {
			tensorLeaves[i] = wt.LeafHash(uint32(i))
		}
	}
	tensorProof, err := ncrypto.BuildMerkleProof(tensorLeaves, int(tensorIdx))
	if err != nil {
		return TensorLeafFields{}, ChunkOpening{}, nil, err
	}
	return t.LeafFields(tensorIdx), ChunkOpening{
		ChunkIndex: chunkIdx,
		Data:       chunkData,
		Proof:      chunkProof,
	}, tensorProof, nil
}

// OpenRows returns a WeightRootV2 opening covering rows [rowStart, rowStart+rowCount)
// of tensor tensorIdx, including every 4 KiB chunk intersecting that byte range
// and all required Merkle inclusion paths.
func (ws *Weights) OpenRows(tensorIdx, rowStart, rowCount uint32) (*RowOpening, error) {
	if ws == nil || int(tensorIdx) >= len(ws.Tensors) {
		return nil, fmt.Errorf("%w: tensor index %d out of range", ErrInvalidRowRange, tensorIdx)
	}
	t := ws.Tensors[tensorIdx]
	if !t.Format.Valid() {
		return nil, fmt.Errorf("%w: tensor %d format %s", ErrInvalidTensorFormat, tensorIdx, t.Format)
	}
	if t.Rows == 0 || t.Cols == 0 || len(t.Values) == 0 || uint64(len(t.Values)) != uint64(t.Rows)*uint64(t.Cols) {
		return nil, fmt.Errorf("%w: tensor %d", ErrEmptyTensor, tensorIdx)
	}
	if rowCount == 0 || uint64(rowStart)+uint64(rowCount) > uint64(t.Rows) {
		return nil, fmt.Errorf("%w: rows [%d, %d) out of %d", ErrInvalidRowRange, rowStart, uint64(rowStart)+uint64(rowCount), t.Rows)
	}

	rowBytes := uint64(t.Cols) * 4
	startByte := uint64(rowStart) * rowBytes
	endByte := uint64(rowStart+rowCount) * rowBytes
	firstChunk := startByte / WeightChunkBytes
	lastChunk := (endByte - 1) / WeightChunkBytes

	chunkLeaves := t.ChunkLeaves()
	chunkRoot := ncrypto.ComputeMerkleRoot(chunkLeaves)

	chunks := make([]ChunkOpening, 0, lastChunk-firstChunk+1)
	for c := firstChunk; c <= lastChunk; c++ {
		data, err := t.ChunkBytes(c)
		if err != nil {
			return nil, err
		}
		proof, err := ncrypto.BuildMerkleProof(chunkLeaves, int(c))
		if err != nil {
			return nil, err
		}
		chunks = append(chunks, ChunkOpening{
			ChunkIndex: c,
			Data:       data,
			Proof:      proof,
		})
	}

	tensorLeaves := make([]ncrypto.Hash, len(ws.Tensors))
	for i, wt := range ws.Tensors {
		if uint32(i) == tensorIdx {
			tensorLeaves[i] = ComputeTensorLeaf(t.LeafFields(tensorIdx), chunkRoot)
		} else {
			tensorLeaves[i] = wt.LeafHash(uint32(i))
		}
	}
	tensorProof, err := ncrypto.BuildMerkleProof(tensorLeaves, int(tensorIdx))
	if err != nil {
		return nil, err
	}

	return &RowOpening{
		Tensor:      t.LeafFields(tensorIdx),
		RowStart:    rowStart,
		RowCount:    rowCount,
		ChunkRoot:   chunkRoot,
		TensorProof: tensorProof,
		Chunks:      chunks,
	}, nil
}

// OpenRows is a convenience wrapper around b.Weights.OpenRows.
func (b *Brain) OpenRows(tensorIdx, rowStart, rowCount uint32) (*RowOpening, error) {
	if b == nil || b.Weights == nil {
		return nil, ErrNilBrain
	}
	return b.Weights.OpenRows(tensorIdx, rowStart, rowCount)
}

func reconstructMerkleRoot(leaf ncrypto.Hash, proof *ncrypto.MerkleProof, expectedIndex uint64, numLeaves uint64) (ncrypto.Hash, error) {
	if proof == nil || len(proof.Siblings) != len(proof.IsRight) {
		return ncrypto.Hash{}, fmt.Errorf("%w: malformed merkle proof", ErrInvalidRowOpening)
	}
	if proof.Index < 0 || uint64(proof.Index) != expectedIndex {
		return ncrypto.Hash{}, fmt.Errorf("%w: proof index %d != expected %d", ErrInvalidRowOpening, proof.Index, expectedIndex)
	}
	cur := ncrypto.HashMerkleLeaf(leaf)
	idx := expectedIndex
	if numLeaves > 0 {
		if expectedIndex >= numLeaves {
			return ncrypto.Hash{}, fmt.Errorf("%w: proof index %d >= numLeaves %d", ErrInvalidRowOpening, expectedIndex, numLeaves)
		}
		n := numLeaves
		step := 0
		for n > 1 {
			if (idx&1) == 0 && idx+1 == n {
				// Odd trailing node promoted without a sibling.
			} else {
				if step >= len(proof.Siblings) {
					return ncrypto.Hash{}, fmt.Errorf("%w: proof truncated at step %d", ErrInvalidRowOpening, step)
				}
				wantRight := (idx & 1) == 0
				if proof.IsRight[step] != wantRight {
					return ncrypto.Hash{}, fmt.Errorf("%w: proof direction mismatch at step %d", ErrInvalidRowOpening, step)
				}
				if proof.IsRight[step] {
					cur = ncrypto.HashMerkleNode(cur, proof.Siblings[step])
				} else {
					cur = ncrypto.HashMerkleNode(proof.Siblings[step], cur)
				}
				step++
			}
			n = (n + 1) / 2
			idx >>= 1
		}
		if step != len(proof.Siblings) {
			return ncrypto.Hash{}, fmt.Errorf("%w: proof length %d != expected %d", ErrInvalidRowOpening, len(proof.Siblings), step)
		}
		return cur, nil
	}

	// Unbounded leaf-count verification under odd-node promotion: any skipped
	// promoted level shifts a trailing 0-bit out of idx before a left-sibling step.
	for i := range proof.Siblings {
		for !proof.IsRight[i] && (idx&1) == 0 && idx > 0 {
			idx >>= 1
		}
		wantRight := (idx & 1) == 0
		if proof.IsRight[i] != wantRight {
			return ncrypto.Hash{}, fmt.Errorf("%w: proof direction mismatch at level %d", ErrInvalidRowOpening, i)
		}
		if proof.IsRight[i] {
			cur = ncrypto.HashMerkleNode(cur, proof.Siblings[i])
		} else {
			cur = ncrypto.HashMerkleNode(proof.Siblings[i], cur)
		}
		idx >>= 1
	}
	if idx != 0 {
		return ncrypto.Hash{}, fmt.Errorf("%w: proof too short for index %d", ErrInvalidRowOpening, expectedIndex)
	}
	return cur, nil
}

func validateTensorFields(fields TensorLeafFields) error {
	if !fields.Format.Valid() {
		return fmt.Errorf("%w: invalid tensor format %s", ErrInvalidTensorFormat, fields.Format)
	}
	if fields.Rows == 0 || fields.Cols == 0 || fields.ByteLen == 0 {
		return fmt.Errorf("%w: zero shape or byte_len", ErrEmptyTensor)
	}
	expectedBytes := uint64(fields.Rows) * uint64(fields.Cols) * 4
	if fields.ByteLen != expectedBytes {
		return fmt.Errorf("%w: byte_len %d != rows*cols*4 (%d)", ErrInvalidRowOpening, fields.ByteLen, expectedBytes)
	}
	return nil
}

func expectedChunkLen(byteLen, chunkIdx, numChunks uint64) uint64 {
	if chunkIdx+1 < numChunks {
		return WeightChunkBytes
	}
	return byteLen - chunkIdx*WeightChunkBytes
}

// VerifyChunkOpening verifies a single 4 KiB chunk opening against weightRootV2.
func VerifyChunkOpening(
	weightRootV2 ncrypto.Hash,
	fields TensorLeafFields,
	chunk ChunkOpening,
	tensorProof *ncrypto.MerkleProof,
) error {
	if err := validateTensorFields(fields); err != nil {
		return err
	}
	numChunks := (fields.ByteLen + WeightChunkBytes - 1) / WeightChunkBytes
	if chunk.ChunkIndex >= numChunks {
		return fmt.Errorf("%w: chunk %d >= %d", ErrInvalidRowOpening, chunk.ChunkIndex, numChunks)
	}
	wantLen := expectedChunkLen(fields.ByteLen, chunk.ChunkIndex, numChunks)
	if uint64(len(chunk.Data)) != wantLen {
		return fmt.Errorf("%w: chunk %d byte len %d != expected %d", ErrInvalidRowOpening, chunk.ChunkIndex, len(chunk.Data), wantLen)
	}
	chunkLeaf := HashWeightChunk(chunk.ChunkIndex, chunk.Data)
	chunkRoot, err := reconstructMerkleRoot(chunkLeaf, chunk.Proof, chunk.ChunkIndex, numChunks)
	if err != nil {
		return err
	}
	tensorLeaf := ComputeTensorLeaf(fields, chunkRoot)
	root, err := reconstructMerkleRoot(tensorLeaf, tensorProof, uint64(fields.Index), 0)
	if err != nil {
		return err
	}
	if root != weightRootV2 {
		return fmt.Errorf("%w: WeightRootV2 mismatch", ErrInvalidRowOpening)
	}
	return nil
}

// VerifyRowOpening cryptographically verifies that chunks and proofs open rows
// [rowStart, rowStart+rowCount) of the tensor described by fields under weightRootV2,
// returning the decoded row-major int32 values on success.
func VerifyRowOpening(
	weightRootV2 ncrypto.Hash,
	fields TensorLeafFields,
	rowStart, rowCount uint32,
	chunks []ChunkOpening,
	tensorProof *ncrypto.MerkleProof,
) ([]int32, error) {
	if err := validateTensorFields(fields); err != nil {
		return nil, err
	}
	if rowCount == 0 || uint64(rowStart)+uint64(rowCount) > uint64(fields.Rows) {
		return nil, fmt.Errorf("%w: rows [%d, %d) out of %d", ErrInvalidRowRange, rowStart, uint64(rowStart)+uint64(rowCount), fields.Rows)
	}

	rowBytes := uint64(fields.Cols) * 4
	startByte := uint64(rowStart) * rowBytes
	endByte := uint64(rowStart+rowCount) * rowBytes
	numChunks := (fields.ByteLen + WeightChunkBytes - 1) / WeightChunkBytes
	firstChunk := startByte / WeightChunkBytes
	lastChunk := (endByte - 1) / WeightChunkBytes
	wantCount := lastChunk - firstChunk + 1
	if uint64(len(chunks)) != wantCount {
		return nil, fmt.Errorf("%w: got %d chunks, want %d covering [%d..%d]", ErrInvalidRowOpening, len(chunks), wantCount, firstChunk, lastChunk)
	}

	var chunkRoot ncrypto.Hash
	for i, ch := range chunks {
		wantIdx := firstChunk + uint64(i)
		if ch.ChunkIndex != wantIdx {
			return nil, fmt.Errorf("%w: chunk[%d] index %d != expected %d", ErrInvalidRowOpening, i, ch.ChunkIndex, wantIdx)
		}
		wantLen := expectedChunkLen(fields.ByteLen, wantIdx, numChunks)
		if uint64(len(ch.Data)) != wantLen {
			return nil, fmt.Errorf("%w: chunk %d len %d != expected %d", ErrInvalidRowOpening, wantIdx, len(ch.Data), wantLen)
		}
		leaf := HashWeightChunk(wantIdx, ch.Data)
		derivedRoot, err := reconstructMerkleRoot(leaf, ch.Proof, wantIdx, numChunks)
		if err != nil {
			return nil, err
		}
		if i == 0 {
			chunkRoot = derivedRoot
		} else if derivedRoot != chunkRoot {
			return nil, fmt.Errorf("%w: chunk %d ChunkRoot disagrees with chunk %d", ErrInvalidRowOpening, wantIdx, firstChunk)
		}
	}

	tensorLeaf := ComputeTensorLeaf(fields, chunkRoot)
	derivedWeightRoot, err := reconstructMerkleRoot(tensorLeaf, tensorProof, uint64(fields.Index), 0)
	if err != nil {
		return nil, err
	}
	if derivedWeightRoot != weightRootV2 {
		return nil, fmt.Errorf("%w: derived WeightRootV2 %s != committed %s", ErrInvalidRowOpening, derivedWeightRoot.Short(), weightRootV2.Short())
	}

	// Stitch exact verified byte range [startByte, endByte) and decode LE int32 words.
	outWords := int((endByte - startByte) / 4)
	out := make([]int32, outWords)
	raw := make([]byte, 0, endByte-startByte)
	baseOff := firstChunk * WeightChunkBytes
	for i, ch := range chunks {
		chunkStart := baseOff + uint64(i)*WeightChunkBytes
		chunkEnd := chunkStart + uint64(len(ch.Data))
		lo := startByte
		if lo < chunkStart {
			lo = chunkStart
		}
		hi := endByte
		if hi > chunkEnd {
			hi = chunkEnd
		}
		raw = append(raw, ch.Data[lo-chunkStart:hi-chunkStart]...)
	}
	for i := 0; i < outWords; i++ {
		out[i] = int32(binary.LittleEndian.Uint32(raw[4*i : 4*i+4]))
	}
	return out, nil
}
