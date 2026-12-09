package evalvm

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

type weightRootV2GoldenTensorSpec struct {
	ID          string   `json:"id"`
	Index       uint32   `json:"index"`
	Rows        uint32   `json:"rows"`
	Cols        uint32   `json:"cols"`
	Format      uint8    `json:"format"`
	FormatName  string   `json:"format_name"`
	ByteLen     uint64   `json:"byte_len"`
	NumChunks   int      `json:"num_chunks"`
	Seed        uint32   `json:"seed"`
	ChunkLeaves []string `json:"chunk_leaves"`
	ChunkRoot   string   `json:"chunk_root"`
	TensorLeaf  string   `json:"tensor_leaf"`
}

type weightRootV2GoldenFile struct {
	Spec         string                         `json:"spec"`
	Version      string                         `json:"version"`
	Description  string                         `json:"description"`
	ValueRule    string                         `json:"value_rule"`
	WeightRootV2 string                         `json:"weight_root_v2"`
	Tensors      []weightRootV2GoldenTensorSpec `json:"tensors"`
}

// deterministicGoldenValues generates exact cross-language reproducible int32
// values matching the rule documented in weight_root_v2_golden_vectors.json:
//
//	val[i] = int32(((uint32(seed)*2654435761 + uint32(i)*2246822519) & 0xFFFFFFFF))
//
// Using 32-bit unsigned wrapping arithmetic guarantees identical int32 values
// in Go, Python, and JavaScript across all platforms.
func deterministicGoldenValues(seed uint32, count int) []int32 {
	out := make([]int32, count)
	for i := 0; i < count; i++ {
		u := seed*2654435761 + uint32(i)*2246822519
		out[i] = int32(u)
	}
	return out
}

func buildWeightRootV2GoldenWeights() *Weights {
	return &Weights{
		Tensors: []WeightTensor{
			// Tensor 0: DENSE_Q16 (0x01), exact 4096 bytes (16x64 = 1024 int32 words = 1 full chunk)
			{
				Rows:   16,
				Cols:   64,
				Format: TensorFormatDenseQ16,
				Values: deterministicGoldenValues(101, 16*64),
			},
			// Tensor 1: Q8_B32 (0x02), 25x90 = 2250 words = 9000 bytes (3 chunks: 4096, 4096, 808)
			// Row 11 spans bytes [3960, 4320), crossing the 4096-byte chunk boundary; final chunk is short (808 B).
			{
				Rows:   25,
				Cols:   90,
				Format: TensorFormatQ8B32,
				Values: deterministicGoldenValues(202, 25*90),
			},
			// Tensor 2: Q4_B32 (0x03), 27x50 = 1350 words = 5400 bytes (2 chunks: 4096, 1304)
			// Row 20 spans bytes [4000, 4200), crossing the 4096-byte chunk boundary; final chunk is short (1304 B).
			{
				Rows:   27,
				Cols:   50,
				Format: TensorFormatQ4B32,
				Values: deterministicGoldenValues(303, 27*50),
			},
		},
	}
}

func TestWeightRootV2GoldenVectorsAndRowOpenings(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "weight_root_v2_golden_vectors.json"))
	if err != nil {
		t.Fatalf("read weight_root_v2_golden_vectors.json: %v", err)
	}
	var gf weightRootV2GoldenFile
	if err := json.Unmarshal(raw, &gf); err != nil {
		t.Fatalf("parse weight_root_v2_golden_vectors.json: %v", err)
	}

	ws := buildWeightRootV2GoldenWeights()
	root := ws.WeightRoot()
	if root.Hex() != gf.WeightRootV2 {
		t.Fatalf("WeightRootV2 mismatch:\n  got:  %s\n  want: %s", root.Hex(), gf.WeightRootV2)
	}
	if len(gf.Tensors) != len(ws.Tensors) {
		t.Fatalf("tensor count mismatch: got %d want %d", len(ws.Tensors), len(gf.Tensors))
	}

	for i, spec := range gf.Tensors {
		wt := ws.Tensors[i]
		if wt.Rows != spec.Rows || wt.Cols != spec.Cols || uint8(wt.Format) != spec.Format || wt.ByteSize() != spec.ByteLen {
			t.Fatalf("tensor %d metadata mismatch", i)
		}
		if wt.NumChunks() != spec.NumChunks {
			t.Fatalf("tensor %d numChunks got %d want %d", i, wt.NumChunks(), spec.NumChunks)
		}
		gotLeaves := wt.ChunkLeaves()
		if len(gotLeaves) != len(spec.ChunkLeaves) {
			t.Fatalf("tensor %d chunk_leaves len got %d want %d", i, len(gotLeaves), len(spec.ChunkLeaves))
		}
		for c, leaf := range gotLeaves {
			if leaf.Hex() != spec.ChunkLeaves[c] {
				t.Fatalf("tensor %d chunk %d leaf mismatch: got %s want %s", i, c, leaf.Hex(), spec.ChunkLeaves[c])
			}
		}
		if wt.ChunkRoot().Hex() != spec.ChunkRoot {
			t.Fatalf("tensor %d ChunkRoot mismatch: got %s want %s", i, wt.ChunkRoot().Hex(), spec.ChunkRoot)
		}
		if wt.LeafHash(uint32(i)).Hex() != spec.TensorLeaf {
			t.Fatalf("tensor %d TensorLeaf mismatch: got %s want %s", i, wt.LeafHash(uint32(i)).Hex(), spec.TensorLeaf)
		}
	}

	// Verify OpenRows + VerifyRowOpening across all 3 boundary regimes:
	//  1. Exact 4096-byte tensor (1 chunk)
	//  2. Single row crossing 4096-byte boundary (Q8_B32 row 11: bytes [3960, 4320) -> 2 chunks)
	//  3. Final row in short unpadded trailing chunk (Q8_B32 row 24, Q4_B32 row 26)
	//  4. Multi-row range spanning all 3 chunks of Q8_B32
	cases := []struct {
		name       string
		tensorIdx  uint32
		rowStart   uint32
		rowCount   uint32
		wantChunks int
	}{
		{"dense-exact-4096-row0", 0, 0, 1, 1},
		{"dense-exact-4096-last-row", 0, 15, 1, 1},
		{"q8-cross-boundary-row11", 1, 11, 1, 2},
		{"q8-short-final-chunk-row24", 1, 24, 1, 1},
		{"q8-span-all-3-chunks", 1, 0, 25, 3},
		{"q4-cross-boundary-row20", 2, 20, 1, 2},
		{"q4-short-final-chunk-row26", 2, 26, 1, 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			op, err := ws.OpenRows(tc.tensorIdx, tc.rowStart, tc.rowCount)
			if err != nil {
				t.Fatalf("OpenRows failed: %v", err)
			}
			if len(op.Chunks) != tc.wantChunks {
				t.Fatalf("got %d chunks, want %d", len(op.Chunks), tc.wantChunks)
			}
			if op.EstimatedProofBytes() > MaxProofBytes {
				t.Fatalf("proof size %d exceeds MaxProofBytes %d", op.EstimatedProofBytes(), MaxProofBytes)
			}

			gotVals, err := VerifyRowOpening(root, uint32(len(ws.Tensors)), op.Tensor, tc.rowStart, tc.rowCount, op.Chunks, op.TensorProof)
			if err != nil {
				t.Fatalf("VerifyRowOpening failed: %v", err)
			}

			wt := ws.Tensors[tc.tensorIdx]
			lo := int(tc.rowStart) * int(wt.Cols)
			hi := int(tc.rowStart+tc.rowCount) * int(wt.Cols)
			wantVals := wt.Values[lo:hi]
			if len(gotVals) != len(wantVals) {
				t.Fatalf("decoded len %d != want %d", len(gotVals), len(wantVals))
			}
			for k := range wantVals {
				if gotVals[k] != wantVals[k] {
					t.Fatalf("word[%d] mismatch: got %d want %d", k, gotVals[k], wantVals[k])
				}
			}
		})
	}
}

func TestWeightRootV2AdversarialRowOpeningsAndFormatValidation(t *testing.T) {
	ws := buildWeightRootV2GoldenWeights()
	root := ws.WeightRoot()

	// Open boundary-crossing row 11 of tensor 1 (Q8_B32)
	validOp, err := ws.OpenRows(1, 11, 1)
	if err != nil {
		t.Fatalf("OpenRows: %v", err)
	}

	cloneOpening := func(src *RowOpening) *RowOpening {
		cp := *src
		if src.TensorProof != nil {
			tp := *src.TensorProof
			tp.Siblings = append([]ncrypto.Hash(nil), src.TensorProof.Siblings...)
			tp.IsRight = append([]bool(nil), src.TensorProof.IsRight...)
			cp.TensorProof = &tp
		}
		cp.Chunks = make([]ChunkOpening, len(src.Chunks))
		for i, ch := range src.Chunks {
			c := ChunkOpening{
				ChunkIndex: ch.ChunkIndex,
				Data:       append([]byte(nil), ch.Data...),
			}
			if ch.Proof != nil {
				p := *ch.Proof
				p.Siblings = append([]ncrypto.Hash(nil), ch.Proof.Siblings...)
				p.IsRight = append([]bool(nil), ch.Proof.IsRight...)
				c.Proof = &p
			}
			cp.Chunks[i] = c
		}
		return &cp
	}

	// Attack 1: Tamper 1 byte in chunk row data -> MUST reject!
	t.Run("tamper-1-byte-row-data", func(t *testing.T) {
		atk := cloneOpening(validOp)
		atk.Chunks[0].Data[len(atk.Chunks[0].Data)-1] ^= 0x01
		if _, err := VerifyRowOpening(root, uint32(len(ws.Tensors)), atk.Tensor, atk.RowStart, atk.RowCount, atk.Chunks, atk.TensorProof); !errors.Is(err, ErrInvalidRowOpening) {
			t.Fatalf("expected ErrInvalidRowOpening for 1-byte tamper, got %v", err)
		}
	})

	// Attack 2: Tamper chunk Merkle sibling path -> MUST reject!
	t.Run("tamper-chunk-merkle-path", func(t *testing.T) {
		atk := cloneOpening(validOp)
		atk.Chunks[0].Proof.Siblings[0][0] ^= 0x80
		if _, err := VerifyRowOpening(root, uint32(len(ws.Tensors)), atk.Tensor, atk.RowStart, atk.RowCount, atk.Chunks, atk.TensorProof); !errors.Is(err, ErrInvalidRowOpening) {
			t.Fatalf("expected ErrInvalidRowOpening for tampered chunk proof, got %v", err)
		}
	})

	// Attack 3: Tamper tensor Merkle sibling path -> MUST reject!
	t.Run("tamper-tensor-merkle-path", func(t *testing.T) {
		atk := cloneOpening(validOp)
		atk.TensorProof.Siblings[0][0] ^= 0x40
		if _, err := VerifyRowOpening(root, uint32(len(ws.Tensors)), atk.Tensor, atk.RowStart, atk.RowCount, atk.Chunks, atk.TensorProof); !errors.Is(err, ErrInvalidRowOpening) {
			t.Fatalf("expected ErrInvalidRowOpening for tampered tensor proof, got %v", err)
		}
	})

	// Attack 4: Substitute another tensor's valid chunk & proof as this tensor's chunk -> MUST reject!
	t.Run("cross-tensor-chunk-substitution", func(t *testing.T) {
		otherOp, err := ws.OpenRows(2, 20, 1) // chunks 0 and 1 of tensor 2
		if err != nil {
			t.Fatal(err)
		}
		atk := cloneOpening(validOp)
		atk.Chunks[0] = otherOp.Chunks[0]
		if _, err := VerifyRowOpening(root, uint32(len(ws.Tensors)), atk.Tensor, atk.RowStart, atk.RowCount, atk.Chunks, atk.TensorProof); !errors.Is(err, ErrInvalidRowOpening) {
			t.Fatalf("expected ErrInvalidRowOpening for cross-tensor chunk substitution, got %v", err)
		}
	})

	// Attack 5: Lie about tensor Format -> MUST reject!
	t.Run("lie-about-format", func(t *testing.T) {
		atk := cloneOpening(validOp)
		atk.Tensor.Format = TensorFormatQ4B32 // true format is Q8_B32
		if _, err := VerifyRowOpening(root, uint32(len(ws.Tensors)), atk.Tensor, atk.RowStart, atk.RowCount, atk.Chunks, atk.TensorProof); !errors.Is(err, ErrInvalidRowOpening) {
			t.Fatalf("expected ErrInvalidRowOpening for lied format, got %v", err)
		}
	})

	// Attack 6: Lie about byte_len or zero-pad short final chunk -> MUST reject!
	t.Run("lie-about-byte-len-and-padding", func(t *testing.T) {
		shortOp, err := ws.OpenRows(1, 24, 1) // final chunk is 808 B
		if err != nil {
			t.Fatal(err)
		}
		// 6a: Lie about byte_len directly
		atkLen := cloneOpening(shortOp)
		atkLen.Tensor.ByteLen += 4
		if _, err := VerifyRowOpening(root, uint32(len(ws.Tensors)), atkLen.Tensor, atkLen.RowStart, atkLen.RowCount, atkLen.Chunks, atkLen.TensorProof); !errors.Is(err, ErrInvalidRowOpening) {
			t.Fatalf("expected ErrInvalidRowOpening for lied byte_len, got %v", err)
		}
		// 6b: Zero-pad the short final chunk to 4096 bytes
		atkPad := cloneOpening(shortOp)
		padded := make([]byte, WeightChunkBytes)
		copy(padded, atkPad.Chunks[0].Data)
		atkPad.Chunks[0].Data = padded
		if _, err := VerifyRowOpening(root, uint32(len(ws.Tensors)), atkPad.Tensor, atkPad.RowStart, atkPad.RowCount, atkPad.Chunks, atkPad.TensorProof); !errors.Is(err, ErrInvalidRowOpening) {
			t.Fatalf("expected ErrInvalidRowOpening for zero-padded final chunk, got %v", err)
		}
	})

	// Attack 7: Empty tensor is illegal in Brain.Validate, OpenRows, and VerifyRowOpening!
	t.Run("empty-tensor-illegal", func(t *testing.T) {
		emptyWS := &Weights{Tensors: []WeightTensor{{Rows: 0, Cols: 4, Format: TensorFormatDenseQ16, Values: nil}}}
		if _, err := emptyWS.OpenRows(0, 0, 1); !errors.Is(err, ErrEmptyTensor) {
			t.Fatalf("expected ErrEmptyTensor from OpenRows, got %v", err)
		}
		if _, err := VerifyRowOpening(root, uint32(len(ws.Tensors)), TensorLeafFields{Index: 0, Rows: 0, Cols: 4, Format: TensorFormatDenseQ16, ByteLen: 0}, 0, 1, nil, nil); !errors.Is(err, ErrEmptyTensor) {
			t.Fatalf("expected ErrEmptyTensor from VerifyRowOpening, got %v", err)
		}
	})

	// Attack 7b (Round-7 P1 #6): numTensors == 0 or mismatched committed numTensors MUST fail
	// (no numLeaves==0 unbounded fallback; delegates directly to RFC 6962 VerifyMerkleProofAt).
	t.Run("num-tensors-zero-or-mismatched", func(t *testing.T) {
		if _, err := VerifyRowOpening(root, 0, validOp.Tensor, validOp.RowStart, validOp.RowCount, validOp.Chunks, validOp.TensorProof); !errors.Is(err, ErrInvalidRowOpening) {
			t.Fatalf("expected ErrInvalidRowOpening when numTensors=0, got %v", err)
		}
		if err := VerifyChunkOpening(root, 0, validOp.Tensor, validOp.Chunks[0], validOp.TensorProof); !errors.Is(err, ErrInvalidRowOpening) {
			t.Fatalf("expected ErrInvalidRowOpening from VerifyChunkOpening when numTensors=0, got %v", err)
		}
		// Inflating numTensors from 3 to 4 changes RFC 6962 audit path semantics -> MUST fail!
		if _, err := VerifyRowOpening(root, uint32(len(ws.Tensors)+1), validOp.Tensor, validOp.RowStart, validOp.RowCount, validOp.Chunks, validOp.TensorProof); !errors.Is(err, ErrInvalidRowOpening) {
			t.Fatalf("expected ErrInvalidRowOpening for wrong committed numTensors=4 (want 3), got %v", err)
		}
		if err := VerifyChunkOpening(root, uint32(len(ws.Tensors)+1), validOp.Tensor, validOp.Chunks[0], validOp.TensorProof); !errors.Is(err, ErrInvalidRowOpening) {
			t.Fatalf("expected ErrInvalidRowOpening from VerifyChunkOpening for wrong numTensors=4, got %v", err)
		}
	})

	// Attack 8: Brain.Validate rejects QMATVEC_Q8 reading Q4_B32, QMATVEC_Q4 reading Q8_B32,
	// and DENSE_Q16 ops reading Q8_B32!
	t.Run("opcode-tensor-format-mismatch", func(t *testing.T) {
		// QMATVEC_Q8 pointing at Q4_B32 tensor (even if cols matched Q8BlockWords!)
		q8BadBrain := &Brain{
			Name: "bad-q8-reads-q4",
			Program: &Program{
				VocabSize:    4,
				RegisterDims: []uint32{32, 4},
				OutputReg:    1,
				Instructions: []Instruction{
					{Op: OpQMatVecQ8, Dst: 1, SrcA: 0, WeightID: 0},
				},
			},
			Weights: &Weights{
				Tensors: []WeightTensor{
					{Rows: 4, Cols: Q8BlockWords, Format: TensorFormatQ4B32, Values: make([]int32, 4*Q8BlockWords)},
				},
			},
		}
		if _, err := q8BadBrain.Validate(TierEdge()); !errors.Is(err, ErrInvalidTensorFormat) {
			t.Fatalf("QMATVEC_Q8 reading Q4_B32 MUST fail with ErrInvalidTensorFormat, got %v", err)
		}

		// QMATVEC_Q4 pointing at Q8_B32 tensor
		q4BadBrain := &Brain{
			Name: "bad-q4-reads-q8",
			Program: &Program{
				VocabSize:    4,
				RegisterDims: []uint32{32, 4},
				OutputReg:    1,
				Instructions: []Instruction{
					{Op: OpQMatVecQ4, Dst: 1, SrcA: 0, WeightID: 0},
				},
			},
			Weights: &Weights{
				Tensors: []WeightTensor{
					{Rows: 4, Cols: Q4BlockWords, Format: TensorFormatQ8B32, Values: make([]int32, 4*Q4BlockWords)},
				},
			},
		}
		if _, err := q4BadBrain.Validate(TierEdge()); !errors.Is(err, ErrInvalidTensorFormat) {
			t.Fatalf("QMATVEC_Q4 reading Q8_B32 MUST fail with ErrInvalidTensorFormat, got %v", err)
		}

		// MATVEC pointing at Q8_B32 tensor
		denseBadBrain := &Brain{
			Name: "bad-matvec-reads-q8",
			Program: &Program{
				VocabSize:    4,
				RegisterDims: []uint32{4, 4},
				OutputReg:    1,
				Instructions: []Instruction{
					{Op: OpMatVec, Dst: 1, SrcA: 0, WeightID: 0},
				},
			},
			Weights: &Weights{
				Tensors: []WeightTensor{
					{Rows: 4, Cols: 4, Format: TensorFormatQ8B32, Values: make([]int32, 16)},
				},
			},
		}
		if _, err := denseBadBrain.Validate(TierEdge()); !errors.Is(err, ErrInvalidTensorFormat) {
			t.Fatalf("MATVEC reading Q8_B32 MUST fail with ErrInvalidTensorFormat, got %v", err)
		}

		// Unset Format=0 MUST be rejected
		unsetFmtBrain := &Brain{
			Name: "bad-unset-format",
			Program: &Program{
				VocabSize:    4,
				RegisterDims: []uint32{4},
				OutputReg:    0,
				Instructions: []Instruction{
					{Op: OpAddBias, Dst: 0, WeightID: 0},
				},
			},
			Weights: &Weights{
				Tensors: []WeightTensor{
					{Rows: 1, Cols: 4, Format: 0, Values: make([]int32, 4)},
				},
			},
		}
		if _, err := unsetFmtBrain.Validate(TierEdge()); !errors.Is(err, ErrInvalidTensorFormat) {
			t.Fatalf("Format=0 MUST fail with ErrInvalidTensorFormat, got %v", err)
		}
	})
}
