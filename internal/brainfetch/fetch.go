package brainfetch

import (
	"context"
	"errors"
	"fmt"
	"math/bits"
	"os"
	"slices"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

// Store only receives chunks from nodes whose complete proof passed. Missing
// or locally damaged chunks must return an error matching os.ErrNotExist.
type Store interface {
	Get(root ncrypto.Hash, tensor uint32, index uint64) ([]byte, error)
	Put(root ncrypto.Hash, tensor uint32, index uint64, data []byte) error
}

// Source owns a connection, honors cancellation, and transfers ownership of
// responses to the caller. Penalize applies §4.6 scoring on this connection.
type Source interface {
	Table(context.Context, TableRequest) (TableNode, error)
	Weight(context.Context, WeightRequest) (WeightNode, error)
	Penalize()
}

type Peer struct {
	ID             ncrypto.Address
	Attester, Have bool
	Source         Source
}
type Config struct {
	Timeout  time.Duration // per request, defaults to 15 s
	Parallel int           // concurrent nodes (one per peer), defaults to four
}

const (
	maxParallel = 8
	maxPeers    = 64
)

// A wave holds at most eight verified nodes and does not queue future work.
// Network failures are distinct from local commit failures.
type commit func() error
type request func(context.Context, Source) (commit, error)
type pool struct {
	peers                    []Peer
	width, cursor, preferred int
	timeout                  time.Duration
	work                     []request
}

func newPool(peers []Peer, cfg Config) (*pool, error) {
	if len(peers) == 0 || len(peers) > maxPeers || cfg.Timeout < 0 || cfg.Parallel < 0 || cfg.Parallel > maxParallel {
		return nil, ErrUnavailable
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 15 * time.Second
	}
	if cfg.Parallel == 0 {
		cfg.Parallel = 4
	}
	seen := make(map[ncrypto.Address]bool)
	for _, p := range peers {
		if p.Source == nil || seen[p.ID] {
			return nil, fmt.Errorf("brainfetch: duplicate or missing peer")
		}
		seen[p.ID] = true
	}
	peers = slices.Clone(peers)
	rank := func(p Peer) int {
		if p.Attester {
			return 0
		}
		if p.Have {
			return 1
		}
		return 2
	}
	slices.SortStableFunc(peers, func(a, b Peer) int { return rank(a) - rank(b) })
	preferred := 0
	for _, peer := range peers {
		if peer.Attester || peer.Have {
			preferred++
		}
	}
	return &pool{peers: peers, width: min(cfg.Parallel, len(peers)), timeout: cfg.Timeout, preferred: preferred}, nil
}

func (p *pool) add(ctx context.Context, job request) error {
	p.work = append(p.work, job)
	if len(p.work) == p.width {
		return p.flush(ctx)
	}
	return nil
}

func (p *pool) flush(ctx context.Context) error {
	if len(p.work) == 0 {
		return ctx.Err()
	}
	type result struct {
		job, peer int
		write     commit
		err       error
	}
	// At most one request in flight per connection. Rotate after misses
	// without repeating a (job, peer) pair, even on an all-missing network.
	n := len(p.peers)
	pending := len(p.work)
	done := make(chan result, p.width)
	for pass := 0; pass < n && pending > 0; pass++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		active := 0
		for j, job := range p.work {
			k := (p.cursor + j + pass) % n
			source := p.peers[k].Source
			if job == nil || source == nil {
				continue
			}
			active++
			go func() {
				timed, cancel := context.WithTimeout(ctx, p.timeout)
				defer cancel()
				put, err := job(timed, source)
				if timed.Err() != nil {
					err = timed.Err()
				}
				done <- result{j, k, put, err}
			}()
		}
		var fatal error
		for range active {
			r := <-done
			if fatal != nil || ctx.Err() != nil {
				continue
			}
			switch {
			case r.err == nil:
				fatal = r.write()
				p.work[r.job] = nil
				pending--
			case errors.Is(r.err, ErrManifest):
				fatal = r.err
			case errors.Is(r.err, ErrUnavailable):
				// Found=false is not a fault, and the peer may have other nodes.
			default:
				if errors.Is(r.err, ErrInvalidNode) {
					p.peers[r.peer].Source.Penalize()
				}
				// Do not keep assigning this download to slow or bad peers.
				p.peers[r.peer].Source = nil
			}
		}
		if fatal != nil {
			return fatal
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if pending != 0 {
		return ErrUnavailable
	}
	// Start each full wave with a known holder when possible. Free
	// slots and fallbacks still reach ordinary peers.
	if p.preferred > 0 {
		n = p.preferred
	}
	p.cursor = (p.cursor + len(p.work)) % n
	p.work = p.work[:0]
	return nil
}

func (p *pool) table(ctx context.Context, m Manifest) ([]Tensor, error) {
	table := make([]Tensor, m.NumTensors)
	for start := uint32(0); start < m.NumTensors; start += 1 << maxLevel {
		q := TableRequest{m.WeightRoot, maxLevel, start >> maxLevel}
		if err := p.add(ctx, func(ctx context.Context, s Source) (commit, error) {
			r, err := s.Table(ctx, q)
			if err != nil {
				return nil, err
			}
			entries, err := verifyTable(m, q, r)
			if err != nil {
				return nil, err
			}
			return func() error { copy(table[start:], entries); return nil }, nil
		}); err != nil {
			return nil, err
		}
	}
	if err := p.flush(ctx); err != nil {
		return nil, err
	}
	var size, count uint64
	for _, t := range table {
		size += t.ByteLen
		count += t.count()
	}
	if size != m.TotalPayloadBytes || count != m.TotalChunks {
		return nil, ErrManifest
	}
	return table, nil
}

// missing splits each gap into aligned subtrees, including a short final
// subtree. Already persisted chunks are never requested again.
func missing(ctx context.Context, store Store, root ncrypto.Hash, t Tensor, emit func(WeightRequest) error) error {
	n := t.count()
	var start uint64
	for c := uint64(0); c <= n; c++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if c < n {
			_, err := store.Get(root, t.Index, c)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
		}
		for start < c {
			level := min(maxLevel, bits.TrailingZeros64(start))
			if c < n {
				level = min(level, bits.Len64(c-start)-1)
			}
			if err := emit(WeightRequest{root, t.Index, uint8(level), uint32(start >> level)}); err != nil {
				return err
			}
			start += 1 << level
		}
		start = c + 1
	}
	return nil
}

// Check persisted data independently, including resumed chunks. Reduce
// aligned subtrees in a fixed-size frontier with odd-last promotion.
func checkStored(ctx context.Context, store Store, root ncrypto.Hash, t Tensor) error {
	var stack [23]ncrypto.Hash
	n := t.count()
	for c := uint64(0); c < n; c++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		b, err := store.Get(root, t.Index, c)
		if err != nil {
			return err
		}
		if len(b) != t.size(c) {
			return ErrLocal
		}
		cur := ncrypto.HashMerkleLeaf(evalvm.HashWeightChunk(c, b))
		level := 0
		for idx := c; idx&1 != 0; idx >>= 1 {
			cur = ncrypto.HashMerkleNode(stack[level], cur)
			level++
		}
		stack[level] = cur
	}
	cur := stack[bits.TrailingZeros64(n)]
	for n &= n - 1; n != 0; n &= n - 1 {
		cur = ncrypto.HashMerkleNode(stack[bits.TrailingZeros64(n)], cur)
	}
	if cur != t.ChunkRoot {
		return ErrLocal
	}
	return nil
}

// Fetch returns the verified table after a full download, never an
// availability vote. Brain.Validate and retention policy remain separate.
func Fetch(ctx context.Context, m Manifest, store Store, peers []Peer, cfg Config) ([]Tensor, error) {
	if !m.valid() || store == nil {
		return nil, ErrManifest
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p, err := newPool(peers, cfg)
	if err != nil {
		return nil, err
	}
	if s, ok := store.(interface {
		Pin(ncrypto.Hash) (func(), error)
	}); ok {
		release, err := s.Pin(m.WeightRoot)
		if err != nil {
			return nil, err
		}
		defer release()
	}
	table, err := p.table(ctx, m)
	if err != nil {
		return nil, err
	}
	for _, t := range table {
		err = missing(ctx, store, m.WeightRoot, t, func(q WeightRequest) error {
			return p.add(ctx, func(timed context.Context, s Source) (commit, error) {
				r, err := s.Weight(timed, q)
				if err != nil {
					return nil, err
				}
				if err := verifyWeight(t, q, r); err != nil {
					return nil, err
				}
				return func() error {
					start := uint64(q.Index) << q.Level
					for i, b := range r.Chunks {
						if err := ctx.Err(); err != nil {
							return err
						}
						if err := store.Put(q.WeightRoot, t.Index, start+uint64(i), b); err != nil {
							return err
						}
					}
					return nil
				}, nil
			})
		})
		if err != nil {
			return nil, err
		}
	}
	if err := p.flush(ctx); err != nil {
		return nil, err
	}
	if s, ok := store.(interface{ Sync() error }); ok {
		if err := s.Sync(); err != nil {
			return nil, err
		}
	}
	for _, t := range table {
		if err := checkStored(ctx, store, m.WeightRoot, t); err != nil {
			return nil, err
		}
	}
	return table, ctx.Err()
}
