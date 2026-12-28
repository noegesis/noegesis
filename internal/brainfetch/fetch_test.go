package brainfetch

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"sync/atomic"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

type key struct {
	root   ncrypto.Hash
	tensor uint32
	idx    uint64
}
type memory struct {
	data             map[key][]byte
	pinned           bool
	synced           int
	beforePut        func(key) error
	readErr, syncErr error
}

func (s *memory) Pin(_ ncrypto.Hash) (func(), error) {
	if s.pinned {
		panic("double pin")
	}
	s.pinned = true
	return func() { s.pinned = false }, nil
}
func (s *memory) Sync() error {
	if !s.pinned {
		panic("sync outside pin")
	}
	s.synced++
	return s.syncErr
}
func (s *memory) Get(r ncrypto.Hash, i uint32, c uint64) ([]byte, error) {
	if !s.pinned {
		panic("read outside pin")
	}
	if s.readErr != nil {
		return nil, s.readErr
	}
	b, ok := s.data[key{r, i, c}]
	if !ok {
		return nil, os.ErrNotExist
	}
	return bytes.Clone(b), nil
}
func (s *memory) Put(r ncrypto.Hash, i uint32, c uint64, b []byte) error {
	if !s.pinned {
		panic("write outside pin")
	}
	k := key{r, i, c}
	if s.beforePut != nil {
		if err := s.beforePut(k); err != nil {
			return err
		}
	}
	if s.data == nil {
		s.data = make(map[key][]byte)
	}
	if _, ok := s.data[k]; ok {
		panic("wrote an existing chunk")
	}
	s.data[k] = bytes.Clone(b)
	return nil
}

type testSource struct {
	*fixture
	weights    []WeightRequest
	faultCount int
	before     func(context.Context) error
	modify     func(*WeightNode)
}

func (s *testSource) Weight(ctx context.Context, q WeightRequest) (WeightNode, error) {
	s.weights = append(s.weights, q)
	if s.before != nil {
		if err := s.before(ctx); err != nil {
			return WeightNode{}, err
		}
	}
	r, err := s.fixture.Weight(ctx, q)
	if s.modify != nil {
		s.modify(&r)
	}
	return r, err
}
func (s *testSource) Penalize() { s.faultCount++ }

func TestResumeOnlyGapsAndRecheckPersistedData(t *testing.T) {
	f := goldenFixture()
	storage := new(memory)
	source := &testSource{fixture: f}
	run := func() error {
		_, err := Fetch(t.Context(), f.m, storage, []Peer{{Source: source}}, Config{})
		if storage.pinned {
			t.Fatal("pin leaked")
		}
		return err
	}
	storage.beforePut = func(k key) error {
		if k.tensor == 1 && k.idx == 1 {
			return io.ErrShortWrite
		}
		return nil
	}
	if err := run(); !errors.Is(err, io.ErrShortWrite) || source.faultCount != 0 || len(storage.data) != 2 || storage.synced != 0 {
		t.Fatal(err, source.faultCount, len(storage.data))
	}
	source.weights = nil
	storage.beforePut = nil
	if err := run(); err != nil {
		t.Fatal(err)
	}
	if storage.synced != 1 || len(storage.data) != 6 {
		t.Fatal("incomplete download")
	}
	var received int
	for _, q := range source.weights {
		start, count := span(q.Level, q.Index, uint64(f.tensors[q.TensorIndex].NumChunks()))
		if q.TensorIndex == 0 || (q.TensorIndex == 1 && start == 0) {
			t.Fatalf("re-fetched verified chunks: %+v", q)
		}
		received += count
	}
	if received != 4 {
		t.Fatalf("expected 4 missing chunks, got %d", received)
	}
	source.weights = nil
	if err := run(); err != nil || len(source.weights) != 0 {
		t.Fatal("complete download re-fetched", err)
	}
	storage.data[key{f.m.WeightRoot, 1, 0}][0] ^= 1
	if err := run(); !errors.Is(err, ErrLocal) || source.faultCount != 0 {
		t.Fatal(err)
	}
	storage.readErr = io.ErrClosedPipe
	if err := run(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	storage.readErr = nil
	storage.syncErr = io.ErrShortWrite
	if err := run(); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal(err)
	}
}

func TestVerifyWholeNodeBeforeWriteAndReplaceSource(t *testing.T) {
	f := goldenFixture()
	f = newFixture(f.tensors[1])
	for _, tc := range []struct {
		name      string
		modify    func(*WeightNode)
		wantFault int
	}{
		{"tail corruption", func(r *WeightNode) { r.Chunks[2][0] ^= 1 }, 1},
		{"wrong echo", func(r *WeightNode) { r.Index++ }, 1},
		{"missing", func(r *WeightNode) { r.Found = false; r.Chunks = nil }, 0},
		{"false with body", func(r *WeightNode) { r.Found = false }, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := &testSource{fixture: f, modify: tc.modify}
			storage := new(memory)
			_, err := Fetch(t.Context(), f.m, storage, []Peer{{Source: bad}}, Config{})
			if !errors.Is(err, ErrUnavailable) || len(storage.data) != 0 || bad.faultCount != tc.wantFault {
				t.Fatal(err, len(storage.data), bad.faultCount)
			}
			// The first peer handles the table. The next wave starts on the second.
			good := &testSource{fixture: f}
			peers := []Peer{{ID: ncrypto.Address{1}, Source: good}, {ID: ncrypto.Address{2}, Source: bad}}
			_, err = Fetch(t.Context(), f.m, storage, peers, Config{})
			if err != nil || len(storage.data) != 3 || bad.faultCount != 2*tc.wantFault || len(good.weights) != 1 {
				t.Fatal(err, len(storage.data), bad.faultCount, len(good.weights))
			}
		})
	}
}

func TestSlowAndCancelledPeers(t *testing.T) {
	f := goldenFixture()
	slow := &testSource{fixture: f, before: func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }}
	good := &testSource{fixture: f}
	peers := []Peer{{ID: ncrypto.Address{1}, Source: slow}, {ID: ncrypto.Address{2}, Source: good, Attester: true}}
	if _, err := Fetch(t.Context(), f.m, new(memory), peers, Config{Timeout: 250 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	if len(slow.weights) != 1 || len(good.weights) != 3 || slow.faultCount != 0 {
		t.Fatal(slow.weights, good.weights)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	slow.before = func(ctx context.Context) error { cancel(); <-ctx.Done(); return ctx.Err() }
	s := new(memory)
	if _, err := Fetch(ctx, f.m, s, peers[:1], Config{}); !errors.Is(err, context.Canceled) || s.pinned || slow.faultCount != 0 {
		t.Fatal(err)
	}
}

func TestBoundedParallelism(t *testing.T) {
	f := goldenFixture()
	// The same tensor shape in 24 different positions has distinct leaves.
	tensors := make([]evalvm.WeightTensor, 24)
	for i := range tensors {
		tensors[i] = f.tensors[0]
	}
	f = newFixture(tensors...)
	const width = 4
	var active, peak atomic.Int32
	gate := make(chan struct{})
	var peers []Peer
	for i := range 6 {
		src := &testSource{fixture: f}
		var busy atomic.Bool
		src.before = func(ctx context.Context) error {
			if busy.Swap(true) {
				t.Error("overlapping requests on one connection")
			}
			defer busy.Store(false)
			now := active.Add(1)
			defer active.Add(-1)
			for old := peak.Load(); now > old && !peak.CompareAndSwap(old, now); old = peak.Load() {
			}
			if now == width {
				select {
				case <-gate:
				default:
					close(gate)
				}
			}
			select {
			case <-gate:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		peers = append(peers, Peer{ID: ncrypto.Address{byte(i)}, Source: src})
	}
	if _, err := Fetch(t.Context(), f.m, new(memory), peers, Config{Parallel: width, Timeout: 5 * time.Second}); err != nil {
		t.Fatal(err)
	}
	if peak.Load() != width || active.Load() != 0 {
		t.Fatal("parallelism", peak.Load(), active.Load())
	}
	for _, p := range peers {
		if len(p.Source.(*testSource).weights) == 0 {
			t.Fatal("did not spread requests")
		}
	}
	if _, err := Fetch(t.Context(), f.m, new(memory), append(peers, peers[0]), Config{}); err == nil {
		t.Fatal("duplicate connection")
	}
	if _, err := Fetch(t.Context(), f.m, new(memory), peers, Config{Parallel: 17}); err == nil {
		t.Fatal("unbounded concurrency")
	}
}

func TestCommittedTotalsAndAlignment(t *testing.T) {
	f := goldenFixture()
	for _, bad := range []func(*Manifest){
		func(m *Manifest) { m.TotalPayloadBytes += 4 }, func(m *Manifest) { m.TotalChunks-- }, func(m *Manifest) { m.NumTensors = 65537 },
		func(m *Manifest) { m.TotalPayloadBytes = 1 << 40 }, func(m *Manifest) { m.TotalChunks = 0 },
	} {
		m := f.m
		bad(&m)
		s := new(memory)
		if _, err := Fetch(t.Context(), m, s, []Peer{{Source: f}}, Config{}); !errors.Is(err, ErrManifest) || len(s.data) != 0 {
			t.Fatal(err, len(s.data))
		}
	}
	f = newFixture(evalvm.WeightTensor{Rows: 1, Cols: 1, Values: []int32{1}, Format: evalvm.TensorFormatQ8B32})
	if _, err := Fetch(t.Context(), f.m, new(memory), []Peer{{Source: f}}, Config{}); !errors.Is(err, ErrManifest) {
		t.Fatal(err)
	}
}

func TestLargeTensorAndMultipleTableNodes(t *testing.T) {
	small := evalvm.WeightTensor{Rows: 1, Cols: 1, Values: []int32{1}, Format: evalvm.TensorFormatDenseQ16}
	ts := make([]evalvm.WeightTensor, 1025)
	for i := range ts {
		ts[i] = small
	}
	ts[0].Cols = 1024*1024 + 3
	ts[0].Values = make([]int32, ts[0].Cols)
	f := newFixture(ts...)
	src := &testSource{fixture: f}
	if _, err := Fetch(t.Context(), f.m, new(memory), []Peer{{Source: src}}, Config{}); err != nil {
		t.Fatal(err)
	}
	if len(src.weights) != 1026 || src.weights[0].Level != 10 || src.weights[1].Index != 1 {
		t.Fatal("did not batch 1025 chunks into two nodes")
	}
}
