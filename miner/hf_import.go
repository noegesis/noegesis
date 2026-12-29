package miner

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/noegesis/noegesis/evalvm"
)

// HFLlamaImportOptions configures zero-dependency Safetensors -> SPEC-002 .noe compilation.
type HFLlamaImportOptions struct {
	CompactGQA bool // Offline only: share each KV head across its queries without shortening the ring.
	Name       string
	ModelDir   string // Directory containing config.json + model.safetensors (or model.safetensors.index.json)
	Safetensor string // Explicit .safetensors file (overrides ModelDir auto-discovery)
	ConfigPath string // Optional explicit config.json path
	LayerQuant string // "q8" (default) or "q4" for Transformer layer projections
	HeadQuant  string // "q8" (default) or "q4" for lm_head projection
	KVCap      int    // Per-layer KV ring buffer capacity in tokens (default 256)
	MaxSeq     int    // Precomputed RoPE table length in tokens (default 512)
	VocabLimit int    // Optional vocab truncation (0 = full model vocab)
}

type hfConfigJSON struct {
	HiddenSize        int     `json:"hidden_size"`
	IntermediateSize  int     `json:"intermediate_size"`
	NumHiddenLayers   int     `json:"num_hidden_layers"`
	NumAttentionHeads int     `json:"num_attention_heads"`
	NumKeyValueHeads  int     `json:"num_key_value_heads"`
	RopeTheta         float64 `json:"rope_theta"`
	RMSNormEps        float64 `json:"rms_norm_eps"`
	VocabSize         int     `json:"vocab_size"`
	TieWordEmbeddings bool    `json:"tie_word_embeddings"`
}

type sfTensorMeta struct {
	DType       string   `json:"dtype"`
	Shape       []int    `json:"shape"`
	DataOffsets [2]int64 `json:"data_offsets"`
}

type sfShardStore struct {
	shards map[string]*sfShard
	index  map[string]sfTensorRef
}

type sfShard struct {
	path       string
	dataOffset int64
}

type sfTensorRef struct {
	shard *sfShard
	meta  sfTensorMeta
}

func openSafetensorsStore(modelDir, explicitSF string) (*sfShardStore, error) {
	store := &sfShardStore{
		shards: make(map[string]*sfShard),
		index:  make(map[string]sfTensorRef),
	}

	var files []string
	if explicitSF != "" {
		files = []string{explicitSF}
	} else {
		indexPath := filepath.Join(modelDir, "model.safetensors.index.json")
		if rawIdx, err := os.ReadFile(indexPath); err == nil {
			var idx struct {
				WeightMap map[string]string `json:"weight_map"`
			}
			if err := json.Unmarshal(rawIdx, &idx); err != nil {
				return nil, fmt.Errorf("parse %s: %w", indexPath, err)
			}
			seen := make(map[string]bool)
			for _, shardFile := range idx.WeightMap {
				if !seen[shardFile] {
					seen[shardFile] = true
					files = append(files, filepath.Join(modelDir, shardFile))
				}
			}
		} else {
			single := filepath.Join(modelDir, "model.safetensors")
			if _, err := os.Stat(single); err != nil {
				return nil, fmt.Errorf("no model.safetensors or model.safetensors.index.json found in %s", modelDir)
			}
			files = []string{single}
		}
	}

	for _, path := range files {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("open safetensors %s: %w", path, err)
		}
		var hdrLen uint64
		if err := binary.Read(f, binary.LittleEndian, &hdrLen); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("read safetensors header len %s: %w", path, err)
		}
		if hdrLen == 0 || hdrLen > 64*1024*1024 {
			_ = f.Close()
			return nil, fmt.Errorf("invalid safetensors header len %d in %s", hdrLen, path)
		}
		hdrBytes := make([]byte, hdrLen)
		if _, err := io.ReadFull(f, hdrBytes); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("read safetensors header %s: %w", path, err)
		}
		_ = f.Close()

		var rawMap map[string]json.RawMessage
		if err := json.Unmarshal(hdrBytes, &rawMap); err != nil {
			return nil, fmt.Errorf("parse safetensors header json %s: %w", path, err)
		}
		shard := &sfShard{
			path:       path,
			dataOffset: 8 + int64(hdrLen),
		}
		store.shards[path] = shard
		for name, rawMeta := range rawMap {
			if name == "__metadata__" {
				continue
			}
			var meta sfTensorMeta
			if err := json.Unmarshal(rawMeta, &meta); err != nil {
				return nil, fmt.Errorf("parse tensor %q metadata: %w", name, err)
			}
			store.index[name] = sfTensorRef{shard: shard, meta: meta}
		}
	}
	return store, nil
}

func (s *sfShardStore) Has(name string) bool {
	_, ok := s.index[name]
	return ok
}

func (s *sfShardStore) Shape(name string) ([]int, bool) {
	ref, ok := s.index[name]
	if !ok {
		return nil, false
	}
	return ref.meta.Shape, true
}

func float16ToFloat32(h uint16) float32 {
	sign := uint32(h>>15) & 1
	exp := uint32(h>>10) & 0x1F
	frac := uint32(h) & 0x3FF
	switch exp {
	case 0:
		if frac == 0 {
			return math.Float32frombits(sign << 31)
		}
		// Subnormal
		for (frac & 0x400) == 0 {
			frac <<= 1
			exp--
		}
		exp++
		frac &= 0x3FF
		return math.Float32frombits((sign << 31) | ((exp + 112) << 23) | (frac << 13))
	case 0x1F:
		return math.Float32frombits((sign << 31) | (0xFF << 23) | (frac << 13))
	default:
		return math.Float32frombits((sign << 31) | ((exp + 112) << 23) | (frac << 13))
	}
}

func (s *sfShardStore) ReadFloat32(name string) ([]int, []float32, error) {
	ref, ok := s.index[name]
	if !ok {
		return nil, nil, fmt.Errorf("tensor %q not found in safetensors", name)
	}
	count := 1
	for _, d := range ref.meta.Shape {
		count *= d
	}
	start := ref.meta.DataOffsets[0]
	end := ref.meta.DataOffsets[1]
	rawLen := end - start
	f, err := os.Open(ref.shard.path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()

	raw := make([]byte, rawLen)
	if _, err := f.ReadAt(raw, ref.shard.dataOffset+start); err != nil {
		return nil, nil, fmt.Errorf("read tensor %q: %w", name, err)
	}

	out := make([]float32, count)
	switch ref.meta.DType {
	case "F32":
		if len(raw) != count*4 {
			return nil, nil, fmt.Errorf("tensor %q F32 byte len %d != %d", name, len(raw), count*4)
		}
		for i := 0; i < count; i++ {
			out[i] = math.Float32frombits(binary.LittleEndian.Uint32(raw[4*i : 4*i+4]))
		}
	case "BF16":
		if len(raw) != count*2 {
			return nil, nil, fmt.Errorf("tensor %q BF16 byte len %d != %d", name, len(raw), count*2)
		}
		for i := 0; i < count; i++ {
			u16 := binary.LittleEndian.Uint16(raw[2*i : 2*i+2])
			out[i] = math.Float32frombits(uint32(u16) << 16)
		}
	case "F16":
		if len(raw) != count*2 {
			return nil, nil, fmt.Errorf("tensor %q F16 byte len %d != %d", name, len(raw), count*2)
		}
		for i := 0; i < count; i++ {
			u16 := binary.LittleEndian.Uint16(raw[2*i : 2*i+2])
			out[i] = float16ToFloat32(u16)
		}
	default:
		return nil, nil, fmt.Errorf("unsupported dtype %q for tensor %q", ref.meta.DType, name)
	}
	return ref.meta.Shape, out, nil
}

func quantizeQ16Float64(v float64) int32 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return evalvm.Sat32(int64(math.Round(v * float64(evalvm.Scale))))
}

func pad32Int(n int) int {
	return ((n + evalvm.BlockSize32 - 1) / evalvm.BlockSize32) * evalvm.BlockSize32
}

func padMatrixF32(vals []float32, rows, cols, targetRows, targetCols int) []float32 {
	if rows == targetRows && cols == targetCols {
		return vals
	}
	out := make([]float32, targetRows*targetCols)
	copyR := rows
	if targetRows < copyR {
		copyR = targetRows
	}
	copyC := cols
	if targetCols < copyC {
		copyC = targetCols
	}
	for r := 0; r < copyR; r++ {
		copy(out[r*targetCols:r*targetCols+copyC], vals[r*cols:r*cols+copyC])
	}
	return out
}

func padVecF32(vals []float32, targetDim int, fill float32) []float32 {
	if len(vals) >= targetDim {
		return vals[:targetDim]
	}
	out := make([]float32, targetDim)
	copy(out, vals)
	for i := len(vals); i < targetDim; i++ {
		out[i] = fill
	}
	return out
}

// expandGQAByHeads repeats each KV head block (headDim consecutive rows)
// numQHeads/numKVHeads times to match HuggingFace Llama/SmolLM2/Qwen2 GQA layout.
func expandGQAByHeads(vals []float32, kvRows, cols, qRows, numKVHeads, headDim int) ([]float32, error) {
	if kvRows == qRows {
		return vals, nil
	}
	if qRows%kvRows != 0 {
		return nil, fmt.Errorf("GQA qRows %d not divisible by kvRows %d", qRows, kvRows)
	}
	if numKVHeads <= 0 || headDim <= 0 || numKVHeads*headDim != kvRows {
		// Fallback to single-head block repeat if head metadata is absent
		numKVHeads = kvRows
		headDim = 1
	}
	rep := qRows / kvRows
	out := make([]float32, 0, qRows*cols)
	headElems := headDim * cols
	for h := 0; h < numKVHeads; h++ {
		blk := vals[h*headElems : (h+1)*headElems]
		for r := 0; r < rep; r++ {
			out = append(out, blk...)
		}
	}
	return out, nil
}

// permuteLlamaHalfSplitRoPERows reorders each head's output rows from HuggingFace
// half-split layout [0, 1, ..., H/2-1, H/2, ..., H-1] into SPEC-002 interleaved
// pair layout [0, H/2, 1, H/2+1, ..., H/2-1, H-1] so ApplyRoPEQ16 computes the
// exact same Q·K attention scores without modifying the VM opcode.
func permuteLlamaHalfSplitRoPERows(vals []float32, rows, cols, numHeads, headDim int) []float32 {
	if numHeads <= 0 || headDim <= 2 || headDim%2 != 0 || numHeads*headDim != rows {
		return vals
	}
	out := make([]float32, rows*cols)
	half := headDim / 2
	for h := 0; h < numHeads; h++ {
		base := h * headDim
		for k := 0; k < half; k++ {
			srcEven := (base + k) * cols
			srcOdd := (base + half + k) * cols
			dstEven := (base + 2*k) * cols
			dstOdd := (base + 2*k + 1) * cols
			copy(out[dstEven:dstEven+cols], vals[srcEven:srcEven+cols])
			copy(out[dstOdd:dstOdd+cols], vals[srcOdd:srcOdd+cols])
		}
	}
	return out
}

// buildMultiHeadRoPETableQ16 builds the canonical interleaved Q16.16 RoPE table
// repeating headDim rotary frequencies across all numHeads heads for each position.
func buildMultiHeadRoPETableQ16(maxSeq, dim, numHeads, headDim int, theta float64) evalvm.WeightTensor {
	if theta <= 0 {
		theta = 10000.0
	}
	if numHeads <= 0 || headDim <= 0 || numHeads*headDim > dim {
		numHeads = 1
		headDim = dim
	}
	half := headDim / 2
	invFreq := make([]float64, half)
	for k := 0; k < half; k++ {
		invFreq[k] = 1.0 / math.Pow(theta, (2.0*float64(k))/float64(headDim))
	}
	vals := make([]int32, maxSeq*dim)
	for pos := 0; pos < maxSeq; pos++ {
		rowOff := pos * dim
		for h := 0; h < numHeads; h++ {
			hOff := rowOff + h*headDim
			for k := 0; k < half; k++ {
				ang := float64(pos) * invFreq[k]
				vals[hOff+2*k] = quantizeQ16Float64(math.Cos(ang))
				vals[hOff+2*k+1] = quantizeQ16Float64(math.Sin(ang))
			}
		}
		// Zero-padded tail dimensions (if raw_D wasn't a multiple of 32) get identity rotation (cos=1, sin=0)
		for j := numHeads * headDim; j+1 < dim; j += 2 {
			vals[rowOff+j] = evalvm.Scale
			vals[rowOff+j+1] = 0
		}
	}
	return evalvm.WeightTensor{
		Rows:   uint32(maxSeq),
		Cols:   uint32(dim),
		Format: evalvm.TensorFormatDenseQ16,
		Values: vals,
	}
}

// quantizeMatrixQ8Calibrated packs a (rows x cols) float32 matrix into SPEC-002 Q8_B32
// using parallel row workers and exact SPEC-002 dequantization scale calibration:
//
//	evalvm BDot32Q8 computes: ((dot * ((wScale * (xMax/127)) >> 16)) >> 14)
//	=> exact scale: wScale = round(wMax * (16384 / 127) * 65536).
func quantizeMatrixQ8Calibrated(rows, cols int, vals []float32) evalvm.WeightTensor {
	const q8ScaleFactor = (16384.0 / 127.0) * float64(evalvm.Scale)
	blocksPerRow := cols / evalvm.BlockSize32
	wordsPerRow := blocksPerRow * evalvm.Q8BlockWords
	out := make([]int32, rows*wordsPerRow)

	workers := runtime.GOMAXPROCS(0)
	if workers > rows {
		workers = rows
	}
	if workers < 1 {
		workers = 1
	}

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		start := (w * rows) / workers
		end := ((w + 1) * rows) / workers
		go func(s, e int) {
			defer wg.Done()
			var qs [evalvm.BlockSize32]int8
			for r := s; r < e; r++ {
				inRow := vals[r*cols : (r+1)*cols]
				outOff := r * wordsPerRow
				for b := 0; b < blocksPerRow; b++ {
					seg := inRow[b*evalvm.BlockSize32 : (b+1)*evalvm.BlockSize32]
					var amax float64
					for _, v := range seg {
						av := math.Abs(float64(v))
						if av > amax {
							amax = av
						}
					}
					if amax == 0 {
						outOff += evalvm.Q8BlockWords
						continue
					}
					wScale := evalvm.Sat32(int64(math.Round(amax * q8ScaleFactor)))
					if wScale < 1 {
						wScale = 1
					}
					out[outOff] = wScale
					invAmax := 127.0 / amax
					for j := 0; j < evalvm.BlockSize32; j++ {
						q := int(math.Round(float64(seg[j]) * invAmax))
						if q > 127 {
							q = 127
						} else if q < -127 {
							q = -127
						}
						qs[j] = int8(q)
					}
					for k := 0; k < 8; k++ {
						b0 := uint32(uint8(qs[4*k]))
						b1 := uint32(uint8(qs[4*k+1]))
						b2 := uint32(uint8(qs[4*k+2]))
						b3 := uint32(uint8(qs[4*k+3]))
						out[outOff+1+k] = int32(b0 | (b1 << 8) | (b2 << 16) | (b3 << 24))
					}
					outOff += evalvm.Q8BlockWords
				}
			}
		}(start, end)
	}
	wg.Wait()

	return evalvm.WeightTensor{
		Rows:   uint32(rows),
		Cols:   uint32(wordsPerRow),
		Format: evalvm.TensorFormatQ8B32,
		Values: out,
	}
}

// quantizeMatrixQ4Calibrated packs a (rows x cols) float32 matrix into SPEC-002 Q4_B32
// using parallel row workers and exact SPEC-002 dequantization scale calibration:
//
//	evalvm BDot32Q4 computes: ((dot * ((wScale * (xMax/127)) >> 16)) >> 10)
//	=> exact scale: wScale = round(wMax * (1024 / 7) * 65536).
func quantizeMatrixQ4Calibrated(rows, cols int, vals []float32) evalvm.WeightTensor {
	const q4ScaleFactor = (1024.0 / 7.0) * float64(evalvm.Scale)
	blocksPerRow := cols / evalvm.BlockSize32
	wordsPerRow := blocksPerRow * evalvm.Q4BlockWords
	out := make([]int32, rows*wordsPerRow)

	workers := runtime.GOMAXPROCS(0)
	if workers > rows {
		workers = rows
	}
	if workers < 1 {
		workers = 1
	}

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		start := (w * rows) / workers
		end := ((w + 1) * rows) / workers
		go func(s, e int) {
			defer wg.Done()
			var nibs [evalvm.BlockSize32 / 2]uint8
			for r := s; r < e; r++ {
				inRow := vals[r*cols : (r+1)*cols]
				outOff := r * wordsPerRow
				for b := 0; b < blocksPerRow; b++ {
					seg := inRow[b*evalvm.BlockSize32 : (b+1)*evalvm.BlockSize32]
					var amax float64
					for _, v := range seg {
						av := math.Abs(float64(v))
						if av > amax {
							amax = av
						}
					}
					if amax == 0 {
						outOff += evalvm.Q4BlockWords
						continue
					}
					wScale := evalvm.Sat32(int64(math.Round(amax * q4ScaleFactor)))
					if wScale < 1 {
						wScale = 1
					}
					out[outOff] = wScale
					invAmax := 7.0 / amax
					for i := 0; i < evalvm.BlockSize32/2; i++ {
						q0 := int(math.Round(float64(seg[2*i]) * invAmax))
						q1 := int(math.Round(float64(seg[2*i+1]) * invAmax))
						if q0 > 7 {
							q0 = 7
						} else if q0 < -8 {
							q0 = -8
						}
						if q1 > 7 {
							q1 = 7
						} else if q1 < -8 {
							q1 = -8
						}
						nibs[i] = uint8(q0&0x0F) | (uint8(q1&0x0F) << 4)
					}
					for k := 0; k < 4; k++ {
						b0 := uint32(nibs[4*k])
						b1 := uint32(nibs[4*k+1])
						b2 := uint32(nibs[4*k+2])
						b3 := uint32(nibs[4*k+3])
						out[outOff+1+k] = int32(b0 | (b1 << 8) | (b2 << 16) | (b3 << 24))
					}
					outOff += evalvm.Q4BlockWords
				}
			}
		}(start, end)
	}
	wg.Wait()

	return evalvm.WeightTensor{
		Rows:   uint32(rows),
		Cols:   uint32(wordsPerRow),
		Format: evalvm.TensorFormatQ4B32,
		Values: out,
	}
}

func quantizeLinear(rows, cols int, vals []float32, mode string) (evalvm.WeightTensor, evalvm.Opcode) {
	if mode == "q4" {
		return quantizeMatrixQ4Calibrated(rows, cols, vals), evalvm.OpQMatVecQ4
	}
	return quantizeMatrixQ8Calibrated(rows, cols, vals), evalvm.OpQMatVecQ8
}

// CompileHFLlamaToNOE compiles a real HuggingFace LlamaForCausalLM / SmolLM2 /
// Qwen2ForCausalLM checkpoint (single-file or multi-shard .safetensors + optional
// config.json) into a deterministic pure-integer SPEC-002 Brain.
func CompileHFLlamaToNOE(opts HFLlamaImportOptions) (*evalvm.Brain, error) {
	if opts.KVCap <= 0 {
		opts.KVCap = 256
	}
	if opts.MaxSeq <= 0 {
		opts.MaxSeq = 512
	}
	if opts.LayerQuant == "" {
		opts.LayerQuant = "q8"
	}
	if opts.HeadQuant == "" {
		opts.HeadQuant = "q8"
	}
	if opts.Name == "" {
		opts.Name = "HF-Llama-SPEC002"
	}

	store, err := openSafetensorsStore(opts.ModelDir, opts.Safetensor)
	if err != nil {
		return nil, err
	}

	// Load optional config.json for exact head count, GQA heads, RoPE theta, RMS eps.
	var cfg hfConfigJSON
	cfgPath := opts.ConfigPath
	if cfgPath == "" {
		if opts.ModelDir != "" {
			cfgPath = filepath.Join(opts.ModelDir, "config.json")
		} else if opts.Safetensor != "" {
			cfgPath = filepath.Join(filepath.Dir(opts.Safetensor), "config.json")
		}
	}
	if rawCfg, err := os.ReadFile(cfgPath); err == nil {
		_ = json.Unmarshal(rawCfg, &cfg)
	}

	embShape, embVals, err := store.ReadFloat32("model.embed_tokens.weight")
	if err != nil {
		return nil, err
	}
	if len(embShape) != 2 {
		return nil, fmt.Errorf("unexpected embed_tokens shape %v", embShape)
	}
	rawV, rawD := embShape[0], embShape[1]
	V := rawV
	if opts.VocabLimit > 0 && opts.VocabLimit < rawV {
		V = opts.VocabLimit
	}
	D := pad32Int(rawD)

	numLayers := 0
	for store.Has(fmt.Sprintf("model.layers.%d.input_layernorm.weight", numLayers)) {
		numLayers++
	}
	if numLayers == 0 {
		return nil, fmt.Errorf("no model.layers.0.input_layernorm.weight found in checkpoint")
	}

	gate0Shape, ok := store.Shape("model.layers.0.mlp.gate_proj.weight")
	if !ok || len(gate0Shape) != 2 {
		return nil, fmt.Errorf("missing model.layers.0.mlp.gate_proj.weight")
	}
	rawI := gate0Shape[0]
	I := pad32Int(rawI)

	numHeads := cfg.NumAttentionHeads
	if numHeads <= 0 || numHeads > 255 || rawD%numHeads != 0 || D%numHeads != 0 {
		numHeads = 1
	}
	numKVHeads := cfg.NumKeyValueHeads
	if numKVHeads <= 0 || numHeads%numKVHeads != 0 {
		numKVHeads = numHeads
	}
	headDim := rawD / numHeads
	ropeTheta := cfg.RopeTheta
	if ropeTheta <= 0 {
		ropeTheta = 10000.0
	}
	epsQ16 := int32(1)
	if cfg.RMSNormEps > 0 {
		if e := quantizeQ16Float64(cfg.RMSNormEps); e > 1 {
			epsQ16 = e
		}
	}

	var tensors []evalvm.WeightTensor
	addTensor := func(t evalvm.WeightTensor) uint16 {
		id := uint16(len(tensors))
		tensors = append(tensors, t)
		return id
	}

	embPadded := padMatrixF32(embVals[:V*rawD], V, rawD, V, D)
	embQ16 := make([]int32, len(embPadded))
	for i, v := range embPadded {
		embQ16[i] = quantizeQ16Float64(float64(v))
	}
	wEmbed := addTensor(evalvm.WeightTensor{Rows: uint32(V), Cols: uint32(D), Format: evalvm.TensorFormatDenseQ16, Values: embQ16})
	var compact *compactGQA
	attnWidth, attnHeads := D, numHeads
	if opts.CompactGQA {
		compact, err = newCompactGQA(store, opts, rawD, numLayers, cfg.NumAttentionHeads, cfg.NumKeyValueHeads, addTensor)
		if err != nil {
			return nil, err
		}
		attnWidth, attnHeads = numKVHeads*headDim, numKVHeads
	}
	wRoPE := addTensor(buildMultiHeadRoPETableQ16(opts.MaxSeq, attnWidth, attnHeads, headDim, ropeTheta))

	// Register layout:
	//  r0: x (D), r1: norm (D), r2..r4: Q, K, V (attnWidth),
	//  r5: attn/o scratch (D), r6: mlp_gate (I), r7: mlp_up (I), r8: logits (V)
	//  Per-layer persistent KV rings start at r9:
	//    layer l -> k_ring = 9 + 2*l, v_ring = 10 + 2*l
	regDims := []uint32{
		uint32(D), uint32(D), uint32(attnWidth), uint32(attnWidth), uint32(attnWidth),
		uint32(D), uint32(I), uint32(I), uint32(V),
	}
	stateRegs := make([]uint16, 0, numLayers*2)
	for l := 0; l < numLayers; l++ {
		kReg := uint16(len(regDims))
		regDims = append(regDims, uint32(opts.KVCap*attnWidth))
		vReg := uint16(len(regDims))
		regDims = append(regDims, uint32(opts.KVCap*attnWidth))
		stateRegs = append(stateRegs, kReg, vReg)
	}

	if compact != nil {
		regDims = append(regDims, uint32(D))
	}
	invSqrtHeadD := quantizeQ16Float64(1.0 / math.Sqrt(float64(headDim)))
	if invSqrtHeadD <= 0 {
		invSqrtHeadD = 1
	}

	insts := make([]evalvm.Instruction, 0, 1+numLayers*18+2)
	insts = append(insts, evalvm.Instruction{
		Op: evalvm.OpEmbedLookup, Dst: 0, WeightID: wEmbed,
	})

	for l := 0; l < numLayers; l++ {
		pfx := fmt.Sprintf("model.layers.%d", l)
		kRingReg := uint16(9 + 2*l)
		vRingReg := uint16(10 + 2*l)

		_, inNormRaw, err := store.ReadFloat32(pfx + ".input_layernorm.weight")
		if err != nil {
			return nil, err
		}
		inNorm := padVecF32(inNormRaw, D, 1.0)
		inNormQ16 := make([]int32, D)
		for i, v := range inNorm {
			inNormQ16[i] = quantizeQ16Float64(float64(v))
		}
		wInNorm := addTensor(evalvm.WeightTensor{Rows: 1, Cols: uint32(D), Format: evalvm.TensorFormatDenseQ16, Values: inNormQ16})

		qSh, qV, err := store.ReadFloat32(pfx + ".self_attn.q_proj.weight")
		if err != nil {
			return nil, err
		}
		kSh, kV, err := store.ReadFloat32(pfx + ".self_attn.k_proj.weight")
		if err != nil {
			return nil, err
		}
		vSh, vV, err := store.ReadFloat32(pfx + ".self_attn.v_proj.weight")
		if err != nil {
			return nil, err
		}
		oSh, oV, err := store.ReadFloat32(pfx + ".self_attn.o_proj.weight")
		if err != nil {
			return nil, err
		}

		kvRows := qSh[0]
		if compact != nil {
			kvRows = attnWidth
		}
		kExp, err := expandGQAByHeads(kV, kSh[0], kSh[1], kvRows, numKVHeads, headDim)
		if err != nil {
			return nil, fmt.Errorf("layer %d k_proj GQA: %w", l, err)
		}
		vExp, err := expandGQAByHeads(vV, vSh[0], vSh[1], kvRows, numKVHeads, headDim)
		if err != nil {
			return nil, fmt.Errorf("layer %d v_proj GQA: %w", l, err)
		}

		// Permute Q & K output rows from Llama half-split RoPE layout to interleaved pair layout
		qPerm := permuteLlamaHalfSplitRoPERows(qV, qSh[0], qSh[1], numHeads, headDim)
		kPerm := permuteLlamaHalfSplitRoPERows(kExp, kvRows, kSh[1], attnHeads, headDim)

		tQ, opQ := quantizeLinear(D, D, padMatrixF32(qPerm, qSh[0], qSh[1], D, D), opts.LayerQuant)
		tK, opK := quantizeLinear(attnWidth, D, padMatrixF32(kPerm, kvRows, kSh[1], attnWidth, D), opts.LayerQuant)
		tV, opV := quantizeLinear(attnWidth, D, padMatrixF32(vExp, kvRows, vSh[1], attnWidth, D), opts.LayerQuant)
		tO, opO := quantizeLinear(D, D, padMatrixF32(oV, oSh[0], oSh[1], D, D), opts.LayerQuant)
		wQ := addTensor(tQ)
		wK := addTensor(tK)
		wV := addTensor(tV)
		wO := addTensor(tO)

		// Optional Attention Q/K/V/O biases (critical for Qwen2 / Qwen2.5 accuracy!).
		// K/V biases follow the same head layout as the projections, and Q/K biases
		// undergo the exact same Llama half-split RoPE permutation before OpRoPEQ16.
		addVecBias := func(vals []float32, width int) uint16 {
			padded := padVecF32(vals, width, 0.0)
			q16 := make([]int32, width)
			for i, v := range padded {
				q16[i] = quantizeQ16Float64(float64(v))
			}
			return addTensor(evalvm.WeightTensor{Rows: 1, Cols: uint32(width), Format: evalvm.TensorFormatDenseQ16, Values: q16})
		}
		var hasQB, hasKB, hasVB, hasOB bool
		var wQB, wKB, wVB, wOB uint16
		readBias := func(proj string, rows int) ([]float32, error) {
			name := pfx + ".self_attn." + proj + "_proj.bias"
			if !store.Has(name) {
				return nil, nil
			}
			_, v, e := store.ReadFloat32(name)
			if e != nil || len(v) != rows {
				if compact != nil {
					return nil, fmt.Errorf("compact GQA: invalid %s", name)
				}
				return nil, nil
			}
			return v, nil
		}
		qb, err := readBias("q", qSh[0])
		if err != nil {
			return nil, err
		}
		if qb != nil {
			wQB = addVecBias(permuteLlamaHalfSplitRoPERows(qb, qSh[0], 1, numHeads, headDim), D)
			hasQB = true
		}
		kb, err := readBias("k", kSh[0])
		if err != nil {
			return nil, err
		}
		if kb != nil {
			if expanded, e := expandGQAByHeads(kb, kSh[0], 1, kvRows, numKVHeads, headDim); e == nil {
				wKB = addVecBias(permuteLlamaHalfSplitRoPERows(expanded, kvRows, 1, attnHeads, headDim), attnWidth)
				hasKB = true
			}
		}
		vb, err := readBias("v", vSh[0])
		if err != nil {
			return nil, err
		}
		if vb != nil {
			if expanded, e := expandGQAByHeads(vb, vSh[0], 1, kvRows, numKVHeads, headDim); e == nil {
				wVB = addVecBias(expanded, attnWidth)
				hasVB = true
			}
		}
		ob, err := readBias("o", oSh[0])
		if err != nil {
			return nil, err
		}
		if ob != nil {
			wOB = addVecBias(ob, D)
			hasOB = true
		}

		_, postNormRaw, err := store.ReadFloat32(pfx + ".post_attention_layernorm.weight")
		if err != nil {
			return nil, err
		}
		postNorm := padVecF32(postNormRaw, D, 1.0)
		postNormQ16 := make([]int32, D)
		for i, v := range postNorm {
			postNormQ16[i] = quantizeQ16Float64(float64(v))
		}
		wPostNorm := addTensor(evalvm.WeightTensor{Rows: 1, Cols: uint32(D), Format: evalvm.TensorFormatDenseQ16, Values: postNormQ16})

		gSh, gV, err := store.ReadFloat32(pfx + ".mlp.gate_proj.weight")
		if err != nil {
			return nil, err
		}
		uSh, uV, err := store.ReadFloat32(pfx + ".mlp.up_proj.weight")
		if err != nil {
			return nil, err
		}
		dSh, dV, err := store.ReadFloat32(pfx + ".mlp.down_proj.weight")
		if err != nil {
			return nil, err
		}

		tGate, opGate := quantizeLinear(I, D, padMatrixF32(gV, gSh[0], gSh[1], I, D), opts.LayerQuant)
		tUp, opUp := quantizeLinear(I, D, padMatrixF32(uV, uSh[0], uSh[1], I, D), opts.LayerQuant)
		tDown, opDown := quantizeLinear(D, I, padMatrixF32(dV, dSh[0], dSh[1], D, I), opts.LayerQuant)
		wGate := addTensor(tGate)
		wUp := addTensor(tUp)
		wDown := addTensor(tDown)

		attnShift := uint8(0)
		if attnHeads > 1 {
			attnShift = uint8(attnHeads)
		}
		insts = append(insts, evalvm.Instruction{Op: evalvm.OpRMSNormQ16, Dst: 1, SrcA: 0, WeightID: wInNorm, MinQ16: epsQ16})
		query := evalvm.Instruction{Op: opQ, Dst: 2, SrcA: 1, WeightID: wQ}
		rotate := evalvm.Instruction{Op: evalvm.OpRoPEQ16, Dst: 2, SrcA: 2, WeightID: wRoPE}
		if compact == nil {
			insts = append(insts, query)
			if hasQB {
				insts = append(insts, evalvm.Instruction{Op: evalvm.OpAddBias, Dst: 2, WeightID: wQB})
			}
			insts = append(insts, rotate)
		}
		insts = append(insts, evalvm.Instruction{Op: opK, Dst: 3, SrcA: 1, WeightID: wK})
		if hasKB {
			insts = append(insts, evalvm.Instruction{Op: evalvm.OpAddBias, Dst: 3, WeightID: wKB})
		}
		insts = append(insts,
			evalvm.Instruction{Op: evalvm.OpRoPEQ16, Dst: 3, SrcA: 3, WeightID: wRoPE},
			evalvm.Instruction{Op: evalvm.OpRingWrite, Dst: kRingReg, SrcA: 3},
			evalvm.Instruction{Op: opV, Dst: 4, SrcA: 1, WeightID: wV},
		)
		if hasVB {
			insts = append(insts, evalvm.Instruction{Op: evalvm.OpAddBias, Dst: 4, WeightID: wVB})
		}
		insts = append(insts, evalvm.Instruction{Op: evalvm.OpRingWrite, Dst: vRingReg, SrcA: 4})
		attn := evalvm.Instruction{Op: evalvm.OpCausalAttnQ16, Dst: 5, SrcA: 2, SrcB: kRingReg, MinQ16: int32(vRingReg), MaxQ16: invSqrtHeadD, Shift: attnShift}
		if compact == nil {
			insts = append(insts, attn)
		} else {
			insts = compact.emit(insts, &tensors, query, rotate, attn, wQB, hasQB)
		}
		insts = append(insts, evalvm.Instruction{Op: opO, Dst: 5, SrcA: 5, WeightID: wO})
		if hasOB {
			insts = append(insts, evalvm.Instruction{Op: evalvm.OpAddBias, Dst: 5, WeightID: wOB})
		}
		insts = append(insts,
			evalvm.Instruction{Op: evalvm.OpVecAdd, Dst: 0, SrcA: 0, SrcB: 5},
			evalvm.Instruction{Op: evalvm.OpRMSNormQ16, Dst: 1, SrcA: 0, WeightID: wPostNorm, MinQ16: epsQ16},
			evalvm.Instruction{Op: opGate, Dst: 6, SrcA: 1, WeightID: wGate},
			evalvm.Instruction{Op: evalvm.OpSiLULUT, Dst: 6},
			evalvm.Instruction{Op: opUp, Dst: 7, SrcA: 1, WeightID: wUp},
			evalvm.Instruction{Op: evalvm.OpVecMul, Dst: 6, SrcA: 6, SrcB: 7},
			evalvm.Instruction{Op: opDown, Dst: 5, SrcA: 6, WeightID: wDown},
			evalvm.Instruction{Op: evalvm.OpVecAdd, Dst: 0, SrcA: 0, SrcB: 5},
		)
	}

	_, finalNormRaw, err := store.ReadFloat32("model.norm.weight")
	if err != nil {
		return nil, err
	}
	finalNorm := padVecF32(finalNormRaw, D, 1.0)
	finalNormQ16 := make([]int32, D)
	for i, v := range finalNorm {
		finalNormQ16[i] = quantizeQ16Float64(float64(v))
	}
	wFinalNorm := addTensor(evalvm.WeightTensor{Rows: 1, Cols: uint32(D), Format: evalvm.TensorFormatDenseQ16, Values: finalNormQ16})

	var headPadded []float32
	if store.Has("lm_head.weight") {
		hSh, hV, err := store.ReadFloat32("lm_head.weight")
		if err != nil {
			return nil, err
		}
		headPadded = padMatrixF32(hV[:V*hSh[1]], V, hSh[1], V, D)
	} else {
		headPadded = embPadded
	}
	tHead, opHead := quantizeLinear(V, D, headPadded, opts.HeadQuant)
	wHead := addTensor(tHead)

	insts = append(insts,
		evalvm.Instruction{Op: evalvm.OpRMSNormQ16, Dst: 1, SrcA: 0, WeightID: wFinalNorm, MinQ16: epsQ16},
		evalvm.Instruction{Op: opHead, Dst: 8, SrcA: 1, WeightID: wHead},
	)

	return &evalvm.Brain{
		Name: opts.Name,
		Program: &evalvm.Program{
			VocabSize:    uint32(V),
			RegisterDims: regDims,
			StateRegs:    stateRegs,
			OutputReg:    8,
			Instructions: insts,
		},
		Weights: &evalvm.Weights{Tensors: tensors},
	}, nil
}
