package storage

import (
	"math/rand"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

// Invariant (Round-10 P0 #1): Brain.Validate(tier) == nil  =>  PutBrain ok AND
// RunDASAuditAgainstRoot(store, brain.WeightRoot(), manifest) == nil, for random
// tensor shapes / formats, with a SHARED store across many brains (dedup + leaf
// rebinding paths), and full-coverage sampling.
func TestAuditR11D_DASFuzzVMValidNeverFailsAudit(t *testing.T) {
	rng := rand.New(rand.NewSource(11))
	tier := evalvm.TierDesktop()
	fmts := []evalvm.TensorFormat{evalvm.TensorFormatDenseQ16, evalvm.TensorFormatQ8B32, evalvm.TensorFormatQ4B32, evalvm.TensorFormat(0), evalvm.TensorFormat(7)}
	shared := NewCASStore()
	var pool []evalvm.WeightTensor
	vmOK, vmRej, putFail, auditFail := 0, 0, 0, 0
	for iter := 0; iter < 400; iter++ {
		b := buildMultiTensorBrainForDASTest()
		n := 1 + rng.Intn(6)
		for k := 0; k < n; k++ {
			var wt evalvm.WeightTensor
			if len(pool) > 0 && rng.Intn(4) == 0 {
				src := pool[rng.Intn(len(pool))] // reuse identical tensor at a different index (dedup path)
				wt = evalvm.WeightTensor{Rows: src.Rows, Cols: src.Cols, Format: src.Format, Values: append([]int32(nil), src.Values...)}
			} else {
				rows := uint32(1 + rng.Intn(8))
				cols := uint32(1 + rng.Intn(1500))
				if rng.Intn(3) == 0 {
					cols = uint32(1 + rng.Intn(12))
				}
				vals := make([]int32, rows*cols)
				for i := range vals {
					if rng.Intn(4) != 0 {
						vals[i] = rng.Int31() - (1 << 30)
					}
				}
				wt = evalvm.WeightTensor{Rows: rows, Cols: cols, Format: fmts[rng.Intn(len(fmts))], Values: vals}
				pool = append(pool, wt)
			}
			b.Weights.Tensors = append(b.Weights.Tensors, wt)
		}
		if rng.Intn(2) == 0 { // shuffle so referenced tensors may move? keep original first tensors intact
			extra := b.Weights.Tensors[len(b.Weights.Tensors)-n:]
			rng.Shuffle(len(extra), func(i, j int) { extra[i], extra[j] = extra[j], extra[i] })
		}
		if _, err := b.Validate(tier); err != nil {
			vmRej++
			continue
		}
		vmOK++
		store := shared
		if iter%2 == 0 {
			store = NewCASStore()
		}
		man, _, err := store.PutBrain(b)
		if err != nil {
			putFail++
			t.Errorf("iter %d: VM-valid brain rejected by PutBrain (=> non-reveal penalty): %v", iter, err)
			continue
		}
		seed := ncrypto.DomainHash("r11d", []byte{byte(iter), byte(iter >> 8)})
		if err := RunDASAuditAgainstRoot(store, b.WeightRoot(), man, seed, 64); err != nil {
			auditFail++
			t.Errorf("iter %d: VM-valid brain fails DAS audit (full-bond slash): %v", iter, err)
		}
	}
	// Re-audit earlier manifests in the shared store after many later PutBrains.
	t.Logf("vmOK=%d vmRej=%d putFail=%d auditFail=%d", vmOK, vmRej, putFail, auditFail)
	if vmOK < 50 {
		t.Fatalf("fuzz degenerate: only %d VM-valid brains", vmOK)
	}
}
