package ledger

import (
	"errors"
	"runtime"
	"sort"
	"testing"
)

// TestAuditR11FSubmitTxAllocRatioUninstrumentedWork: the PR's "TotalWork" is the
// sum of four self-instrumented counters, so O(N) work that does not touch
// crypto.Verify / (*Tx).ID / crypto.DomainHash* / evictionTouched is invisible
// (raw sha256, sorting the pool keys, size scans). Heap bytes allocated per
// SubmitTx is measured by the runtime, not by the code under test, and is
// deterministic. Red = SubmitTx allocation grows > 2x from N=512 to N=4096 on a
// path (pending evict, duplicate resubmit, queued fee-too-low reject).
func TestAuditR11FSubmitTxAllocRatioUninstrumentedWork(t *testing.T) {
	const samples = 9
	measure := func(f func() error) uint64 {
		var a, b runtime.MemStats
		runtime.ReadMemStats(&a)
		if err := f(); err != nil {
			t.Fatal(err)
		}
		runtime.ReadMemStats(&b)
		return b.TotalAlloc - a.TotalAlloc
	}
	median := func(xs []uint64) uint64 {
		sort.Slice(xs, func(i, j int) bool { return xs[i] < xs[j] })
		return xs[len(xs)/2]
	}
	pendingEvict := func(n int) uint64 {
		chain, recipient, whale, _ := seedSyntheticPendingPool(t, n, n, 1)
		var xs []uint64
		for i := 0; i < samples; i++ {
			tx, err := NewTransferTx(whale, recipient.Address, 1_000, 1_000_000+uint64(i), uint64(i))
			if err != nil {
				t.Fatal(err)
			}
			xs = append(xs, measure(func() error { return chain.SubmitTx(tx) }))
		}
		return median(xs)
	}
	dupResubmit := func(n int) uint64 {
		chain, recipient, whale, _ := seedSyntheticPendingPool(t, n, n, 1)
		tx, err := NewTransferTx(whale, recipient.Address, 1_000, 1_000_000, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := chain.SubmitTx(tx); err != nil {
			t.Fatal(err)
		}
		var xs []uint64
		for i := 0; i < samples; i++ {
			xs = append(xs, measure(func() error { return chain.SubmitTx(tx) }))
		}
		return median(xs)
	}
	queuedReject := func(n int) uint64 {
		chain, recipient, whale := seedSyntheticQueuedPool(t, n, n, 1)
		var xs []uint64
		for i := 0; i < samples; i++ {
			tx, err := NewTransferTx(whale, recipient.Address, 1_000, DefaultMinMempoolFeeNoets, uint64(i+1))
			if err != nil {
				t.Fatal(err)
			}
			xs = append(xs, measure(func() error {
				if err := chain.SubmitTx(tx); !errors.Is(err, ErrMempoolFull) {
					return errors.New("expected ErrMempoolFull, got " + errString(err))
				}
				return nil
			}))
		}
		return median(xs)
	}
	for _, c := range []struct {
		name string
		f    func(int) uint64
	}{{"pending_evict", pendingEvict}, {"duplicate_resubmit", dupResubmit}, {"queued_fee_reject", queuedReject}} {
		a, b := c.f(512), c.f(4096)
		t.Logf("%s: alloc bytes/SubmitTx N=512 -> %d, N=4096 -> %d (ratio %.2fx)", c.name, a, b, float64(b)/float64(a))
		if b > 2*a {
			t.Errorf("%s: SubmitTx allocation scaled O(N): N=512 %d B -> N=4096 %d B", c.name, a, b)
		}
	}
}

func errString(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}
