package evalvm

import (
	"slices"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

// Oracle: run every instruction even on masked steps. Rebuild large-state
// roots from scratch independently of the incremental execution path.
func TestMaskedProjectionFullReplay(t *testing.T) {
	persistent := makeStatefulRecurrentTestBrain()
	persistent.Program.StateRegs = append(persistent.Program.StateRegs, 2)
	consumer := makeStatefulRecurrentTestBrain()
	consumer.Program.Instructions = append(consumer.Program.Instructions, Instruction{Op: OpCopy, Dst: 1, SrcA: 2})
	for _, tc := range []struct {
		name string
		b    *Brain
		skip bool
	}{
		{"transient", makeStatefulRecurrentTestBrain(), true},
		{"persistent-output", persistent, false},
		{"later-consumer", consumer, false},
		{"kv-merkle", makeLargeKVRingBrain(2, 32, 256), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := tc.b
			p := b.Program
			original := slices.Clone(p.Instructions)
			limits := TierDesktop()
			gas, err := b.Validate(limits)
			if err != nil {
				t.Fatal(err)
			}
			_, state := allocRegisters(p)
			view := unscoredProgram(p, state)
			want := len(original)
			if tc.skip {
				want--
			}
			if !slices.Equal(view.Instructions, original[:want]) {
				t.Fatal("unexpected execution view")
			}
			tokens := []uint32{2, 1, 0, 3, 1, 2}
			var docs []ExamDocument
			for bits := 1; bits < 1<<(len(tokens)-1); bits++ {
				mask := make([]bool, len(tokens)-1)
				for i := range mask {
					mask[i] = bits&(1<<i) != 0
				}
				docs = append(docs, ExamDocument{Tokens: tokens, ScoreMask: mask, StepByteLens: []uint64{1, 3, 2, 4, 1}, BatchBytes: 3})
			}
			got, err := EvaluateDocuments(b, docs, limits)
			if err != nil {
				t.Fatal(err)
			}
			for i, doc := range docs {
				regs, isState := allocRegisters(p)
				scratch := make([]int32, slices.Max(p.RegisterDims))
				attn := newAttnScratch(p)
				h := initCheckpoint(b, (&Exam{Tokens: tokens}).Hash())
				var total int64
				var width uint64
				for j, score := range doc.ScoreMask {
					step := uint64(j)
					zeroTransientRegisters(regs, isState)
					executeTokenStep(b, regs, scratch, attn, tokens[j], step, nil)
					if score {
						loss, err := CrossEntropyMicroNats(regs[p.OutputReg], tokens[j+1])
						if err != nil {
							t.Fatal(err)
						}
						total += loss
						width += doc.StepByteLens[j]
					}
					if useStateMerkle(p) {
						h = stepCheckpointMerkle(h, step, total, computeStateMerkleRootFromScratch(p, regs))
					} else {
						h = stepCheckpoint(h, step, total, serializeStateRegsInto(p, regs, make([]byte, stateRegsByteLen(p))))
					}
				}
				steps := uint64(len(doc.ScoreMask))
				lens := HashStepByteLens(steps, doc.StepByteLens)
				trace := ncrypto.DomainHash(DomainDocTrace, h[:], lens[:])
				r := got.Docs[i]
				if r.TraceRoot != trace || r.TotalGas != steps*gas || r.ScoredBytes != width || r.TotalMicroNats != total {
					t.Fatalf("mask %v differs from full replay: %+v", doc.ScoreMask, r)
				}
			}
			if !slices.Equal(p.Instructions, original) {
				t.Fatal("modified shared program")
			}
		})
	}
}

func TestMaskedProjectionGuards(t *testing.T) {
	b := makeStatefulRecurrentTestBrain()
	p := b.Program
	_, state := allocRegisters(p)
	last := &p.Instructions[len(p.Instructions)-1]
	for _, op := range []Opcode{OpMatVec, OpQMatVecQ4, OpQMatVecQ8, OpCopy} {
		last.Op = op
		for _, dst := range []uint16{0, 1, 2} {
			last.Dst = dst
			want := len(p.Instructions)
			if op != OpCopy && dst == p.OutputReg {
				want--
			}
			if len(unscoredProgram(p, state).Instructions) != want {
				t.Fatal(op, dst)
			}
		}
	}
	// A proposer cannot reduce admission cost by masking the prompt.
	b = makeStatefulRecurrentTestBrain()
	docs := []ExamDocument{{Tokens: []uint32{0, 1, 2}, ScoreMask: []bool{false, true}}}
	limits := TierEdge()
	gas, err := b.Validate(limits)
	if err != nil {
		t.Fatal(err)
	}
	limits.MaxGasPerToken = gas - 1
	if _, err = EvaluateDocuments(b, docs, limits); err == nil {
		t.Fatal("undercharged masked projection")
	}
	b.Weights.Tensors[2].Values = nil
	if _, err = EvaluateDocuments(b, docs, TierEdge()); err == nil {
		t.Fatal("admitted malformed final matrix")
	}
}
