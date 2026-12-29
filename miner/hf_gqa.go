package miner

import (
	"fmt"

	"github.com/noegesis/noegesis/evalvm"
)

// The compact layout emits one attention operation per query within a KV
// group. Each operation handles one head from every group, in KV head order.
// Only the importer needs to know this layout. All instructions are SPEC-002.
type compactGQA struct {
	heads, repeats, headDim int
	scatter                 []uint16
	tmp                     uint16
}

func newCompactGQA(store *sfShardStore, opts HFLlamaImportOptions, d, layers, heads, kvHeads int, add func(evalvm.WeightTensor) uint16) (*compactGQA, error) {
	if d <= 0 || d%32 != 0 || heads <= 0 || heads > 255 || d%heads != 0 || (d/heads)%2 != 0 || kvHeads <= 0 || kvHeads >= heads || heads%kvHeads != 0 {
		return nil, fmt.Errorf("compact GQA requires unpadded, even head dimensions and fewer KV heads dividing the query head count")
	}
	g := &compactGQA{heads: kvHeads, repeats: heads / kvHeads, headDim: d / heads}
	narrow := kvHeads * g.headDim
	// All scatter maps together have d*d entries. Check before allocating.
	// Per layer, up to 13 original tensors plus extra Q and bias slices.
	const maxWords = MaxFlagshipBrainFileBytes / 4
	if int64(d) > maxWords/int64(d) || int64(opts.MaxSeq) > maxWords/int64(narrow) ||
		int64(opts.KVCap) > maxWords/(2*int64(layers)*int64(narrow)) ||
		layers > (MaxBrainTensors-4-g.repeats)/(13+2*(g.repeats-1)) {
		return nil, fmt.Errorf("compact GQA dimensions exceed importer limits")
	}
	for l := 0; l < layers; l++ {
		for _, proj := range []string{"q", "k", "v", "o"} {
			rows := d
			if proj == "k" || proj == "v" {
				rows = narrow
			}
			prefix := fmt.Sprintf("model.layers.%d.self_attn.%s_proj.", l, proj)
			shape, ok := store.Shape(prefix + "weight")
			if !ok || len(shape) != 2 || shape[0] != rows || shape[1] != d {
				return nil, fmt.Errorf("compact GQA: expected %sweight shape [%d,%d]", prefix, rows, d)
			}
			if b, ok := store.Shape(prefix + "bias"); ok && (len(b) != 1 || b[0] != rows) {
				return nil, fmt.Errorf("compact GQA: expected %sbias length %d", prefix, rows)
			}
		}
	}
	g.tmp = uint16(9 + 2*layers)
	for r := 0; r < g.repeats; r++ {
		// Place the attended slices back in the original query order BEFORE
		// the single quantized output projection. Each output row has at most
		// one exact Q16 unit. The maps have disjoint support, so no sum clips.
		vals := make([]int32, d*narrow)
		for i := 0; i < narrow; i++ {
			vals[g.source(i, r)*narrow+i] = evalvm.Scale
		}
		g.scatter = append(g.scatter, add(evalvm.WeightTensor{Rows: uint32(d), Cols: uint32(narrow), Format: evalvm.TensorFormatDenseQ16, Values: vals}))
	}
	return g, nil
}

func (g *compactGQA) source(i, r int) int {
	return (i/g.headDim*g.repeats+r)*g.headDim + i%g.headDim
}

// Row packing and scale calibration are independent per row. Copy packed
// words verbatim, applying the same permutation to the dense query bias.
func (g *compactGQA) split(tensors *[]evalvm.WeightTensor, id uint16, bias bool) []uint16 {
	t := (*tensors)[id]
	n := g.heads * g.headDim
	stride := int(t.Cols)
	if bias {
		stride = 1
	}
	ids := make([]uint16, g.repeats)
	for r := range ids {
		part := t
		if bias {
			part.Cols = uint32(n)
		} else {
			part.Rows = uint32(n)
		}
		part.Values = make([]int32, n*stride)
		for i := 0; i < n; i++ {
			off := g.source(i, r) * stride
			copy(part.Values[i*stride:], t.Values[off:off+stride])
		}
		if r == 0 {
			(*tensors)[id] = part
			ids[r] = id
		} else {
			ids[r] = uint16(len(*tensors))
			*tensors = append(*tensors, part)
		}
	}
	return ids
}

func (g *compactGQA) emit(insts []evalvm.Instruction, tensors *[]evalvm.WeightTensor, q, rope, attn evalvm.Instruction, bias uint16, hasBias bool) []evalvm.Instruction {
	qs := g.split(tensors, q.WeightID, false)
	var biases []uint16
	if hasBias {
		biases = g.split(tensors, bias, true)
	}
	attn.Dst = q.Dst // Reuse Q after the attention operation has consumed it.
	for r, id := range qs {
		q.WeightID = id
		insts = append(insts, q)
		if hasBias {
			insts = append(insts, evalvm.Instruction{Op: evalvm.OpAddBias, Dst: q.Dst, WeightID: biases[r]})
		}
		dst := g.tmp
		if r == 0 {
			dst = 5
		}
		insts = append(insts, rope, attn, evalvm.Instruction{Op: evalvm.OpMatVec, Dst: dst, SrcA: q.Dst, WeightID: g.scatter[r]})
		if r > 0 {
			insts = append(insts, evalvm.Instruction{Op: evalvm.OpVecAdd, Dst: 5, SrcA: 5, SrcB: g.tmp})
		}
	}
	return insts
}
