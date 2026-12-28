package brainfetch

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/node"
	"github.com/noegesis/noegesis/protocol"
)

// RecoveryV12 is an isolated, single-chain driver. Only Advance publishes a
// successor. The caller owns the certified log and the trust anchors.
type RecoveryV12 struct {
	mu     sync.Mutex
	cache  RecoveryCacheV12
	state  *ledger.AvailabilityStateV12
	keep   [2][]ncrypto.Hash
	ctx    context.Context
	cancel context.CancelFunc
	work   *recoveryWork
	target uint64
}

type recoveryWork struct {
	due    uint64
	count  int
	stop   context.CancelFunc
	done   chan struct{}
	wake   chan struct{}
	result *ledger.PreparedEvaluationV12
	err    error
	mu     sync.Mutex
	status WaitStatusV12
}

type WaitStatusV12 struct {
	Height uint64 `json:"height"`
	Reason string `json:"waiting_for"`
	Root   string `json:"weight_root"`
}

// StartRecoveryV12 starts replay at a verified exam snapshot. A checkpoint
// The owner supplies the last height of the local log to protect retained
// files until catch-up. A checkpoint join uses RestoredEpochV12.Start.
func StartRecoveryV12(ctx context.Context, cache RecoveryCacheV12, state *ledger.AvailabilityStateV12, replayThrough uint64) (*RecoveryV12, error) {
	if state == nil || cache.Store == nil || cache.Dir == "" {
		return nil, ledger.ErrInvalidBlock
	}
	v := state.DistributionViewV12()
	if v.Epoch != 1 || v.Height != v.Window.Exam || replayThrough < v.Height {
		return nil, ledger.ErrInvalidBlock
	}
	r := start(ctx, cache, state, [2][]ncrypto.Hash{})
	r.target = replayThrough
	return r, nil
}

func start(parent context.Context, c RecoveryCacheV12, s *ledger.AvailabilityStateV12, keep [2][]ncrypto.Hash) *RecoveryV12 {
	ctx, cancel := context.WithCancel(parent)
	r := &RecoveryV12{cache: c, state: s, keep: keep, ctx: ctx, cancel: cancel}
	r.schedule()
	return r
}

func (r *RecoveryV12) Close() {
	r.mu.Lock()
	r.cancel()
	w := r.work
	r.mu.Unlock()
	if w != nil {
		<-w.done
	}
}

func (w *recoveryWork) waiting(reason string, root ncrypto.Hash) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.status = WaitStatusV12{w.due, reason, root.String()}
}

func (r *RecoveryV12) Status() WaitStatusV12 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if w := r.work; w != nil {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.status
	}
	return WaitStatusV12{}
}

// ServeHTTP belongs only to the isolated trial mux. It is never registered
// by the v11 server.
func (r *RecoveryV12) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet || req.URL.Path != "/api/status" {
		http.NotFound(w, req)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(r.Status())
}

func (r *RecoveryV12) Wake() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if w := r.work; w != nil {
		select {
		case w.wake <- struct{}{}:
		default:
		}
	}
}

func (r *RecoveryV12) schedule() {
	s := r.state
	v := s.DistributionViewV12()
	if r.work != nil && r.work.due == v.Due && (v.Due != 0 || r.work.count == len(v.Candidates)) {
		return
	}
	var prior <-chan struct{}
	if r.work != nil {
		prior = r.work.done
		r.work.stop()
		r.work = nil
	}
	if v.Due == 0 && len(v.Candidates) == 0 {
		return
	}
	ctx, stop := context.WithCancel(r.ctx)
	w := &recoveryWork{count: len(v.Candidates), due: v.Due, stop: stop, done: make(chan struct{}), wake: make(chan struct{}, 1)}
	r.work = w
	root := v.Baseline
	reason := "evaluation"
	for _, candidate := range v.Candidates {
		if candidate.Eligible {
			root = candidate.Manifest.WeightRoot
			if v.Due == v.Window.Canary {
				reason = "weights"
			}
			break
		}
	}
	if v.Due != 0 {
		w.waiting(reason, root)
	}
	go func() {
		defer close(w.done)
		// Only one downloader owns the peer connections, even on a stage change.
		if prior != nil {
			<-prior
		}
		if ctx.Err() != nil {
			w.err = ctx.Err()
			return
		}
		if v.Due == 0 {
			// Start fetching every admitted manifest, without delaying a vote.
			// Missing candidates are retried at the availability decision if eligible.
			for _, cand := range v.Candidates {
				if ctx.Err() != nil {
					return
				}
				_, _ = r.cache.load(ctx, cand.Manifest, cand.Attesters, v.Tier, false)
			}
			return
		}
		inputs := make(map[ncrypto.Hash]*evalvm.Brain)
		if v.Due == v.Window.Canary {
			// Attempt every eligible model before retrying an unavailable one.
			for {
				missing := false
				for _, c := range v.Candidates {
					if !c.Eligible || inputs[c.Key] != nil {
						continue
					}
					if ctx.Err() != nil {
						w.err = ctx.Err()
						return
					}
					w.waiting("weights", c.Manifest.WeightRoot)
					b, err := r.cache.load(ctx, c.Manifest, c.Attesters, v.Tier, true)
					if err != nil {
						if ctx.Err() != nil {
							w.err = ctx.Err()
							return
						}
						if !missing {
							root = c.Manifest.WeightRoot
						}
						missing = true
						continue
					}
					inputs[c.Key] = b
				}
				if !missing {
					break
				}
				w.waiting("weights", root)
				select {
				case <-ctx.Done():
					w.err = ctx.Err()
					return
				case <-w.wake:
				case <-time.After(time.Second):
				}
			}
		}
		w.waiting("evaluation", root)
		job := node.StartDistributionEvaluationV12(s, inputs)
		<-job.Done()
		w.result, w.err = job.Result()
		if w.err == nil {
			w.mu.Lock()
			w.status = WaitStatusV12{}
			w.mu.Unlock()
		}
	}()
}

// CheckVote is the additional distribution gate for a prevote or
// precommit. A nil proposal carries no proposed state. The normal BFT
// lock and round checks still belong to the caller.
func (r *RecoveryV12) CheckVote(kind ledger.VoteType, b *ledger.DistributionBlockV12, c *ledger.CommitteeStateV11, expected ncrypto.Hash) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if kind != ledger.VoteTypePrevote && kind != ledger.VoteTypeCommit {
		return ledger.ErrInvalidBlock
	}
	if b == nil {
		if expected != (ncrypto.Hash{}) || c != nil {
			return ledger.ErrInvalidBlock
		}
		return r.ctx.Err()
	}
	_, err := r.preview(*b, c, expected)
	return err
}

func (r *RecoveryV12) preview(b ledger.DistributionBlockV12, c *ledger.CommitteeStateV11, expected ncrypto.Hash) (*ledger.AvailabilityStateV12, error) {
	if err := r.ctx.Err(); err != nil {
		return nil, err
	}
	var ready *ledger.PreparedEvaluationV12
	if w := r.work; w != nil && b.Height == w.due {
		select {
		case <-w.done:
			if w.err != nil {
				return nil, w.err
			}
			ready = w.result
		default:
			w.mu.Lock()
			reason := w.status.Reason
			w.mu.Unlock()
			if reason == "weights" {
				return nil, ledger.ErrWeightsPending
			}
			return nil, ledger.ErrEvaluationPending
		}
	}
	next, err := r.state.ApplyBlock(b, c, ready)
	if err != nil {
		return nil, err
	}
	if next.StateRoot() != expected {
		return nil, ledger.ErrInvalidBlock
	}
	return next, nil
}

// Advance consumes an authenticated log record. A missed boundary leaves
// both the state and the retention window intact for the exact same retry.
func (r *RecoveryV12) Advance(b ledger.DistributionBlockV12, c *ledger.CommitteeStateV11, expected ncrypto.Hash) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	next, err := r.preview(b, c, expected)
	if err != nil {
		return err
	}
	prior := r.state.DistributionViewV12()
	if b.Height == prior.Window.Final {
		var roots []ncrypto.Hash
		for _, m := range prior.Candidates {
			if m.Eligible {
				roots = append(roots, m.Manifest.WeightRoot)
			}
		}
		r.keep = [2][]ncrypto.Hash{r.keep[1], roots}
	}
	r.state = next
	r.schedule()
	return nil
}

func (r *RecoveryV12) State() *ledger.AvailabilityStateV12 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state
}

// Prune rejects early collection during checkpoint catch-up. D3 also
// protects current readers and in-flight downloads with pins.
func (r *RecoveryV12) Prune() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.ctx.Err(); err != nil {
		return err
	}
	v := r.state.DistributionViewV12()
	if v.Height < r.target {
		return ledger.ErrChainLinkBroken
	}
	roots := []ncrypto.Hash{v.Baseline}
	for _, c := range v.Candidates {
		roots = append(roots, c.Manifest.WeightRoot)
	}
	for _, list := range r.keep {
		roots = append(roots, list...)
	}
	if err := r.cache.Store.Prune(roots); err != nil {
		return err
	}
	return r.cache.pruneTables(roots)
}

// RestoredEpochV12 is created only after full verification of a trusted
// boundary. The joint executor takes the next commit and exam steps.
type RestoredEpochV12 struct {
	Common                 ledger.StateRootInputV11
	Epoch                  *protocol.EpochEngine
	keep                   [2][]ncrypto.Hash
	cache                  RecoveryCacheV12
	height, target, blocks uint64
}

func RestoreV12(ctx context.Context, cache RecoveryCacheV12, image *ledger.CheckedImageV12) (*RestoredEpochV12, error) {
	if image == nil {
		return nil, ledger.ErrInvalidBlock
	}
	_, base, history, tier := image.RecoverySetV12()
	b, err := cache.load(ctx, base, nil, tier, true)
	if err != nil {
		return nil, err
	}
	out := &RestoredEpochV12{cache: cache}
	out.height, out.target, out.blocks = image.ReplayBoundsV12()
	for i, ms := range history {
		for _, m := range ms {
			if _, err = cache.load(ctx, m, nil, tier, false); err != nil {
				return nil, err
			}
			out.keep[i] = append(out.keep[i], m.WeightRoot)
		}
	}
	out.Common, out.Epoch, err = image.BeginEpochV12(b)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (e *RestoredEpochV12) Start(ctx context.Context, policy ledger.ManifestPolicyV12, window ledger.AvailabilityWindowV12, examTime int64) (*RecoveryV12, error) {
	if e == nil || e.Epoch == nil || e.blocks == 0 || window.Exam <= e.height || window.Final <= e.height || window.Final-e.height != e.blocks {
		return nil, ledger.ErrInvalidEpochSchedule
	}
	s, err := ledger.NewAvailabilityV12(e.Common, e.Epoch, policy, window, examTime)
	if err != nil {
		return nil, err
	}
	r := start(ctx, e.cache, s, e.keep)
	r.target = e.target
	return r, nil
}

// Next transfers retention to the next epoch only after successful
// settlement. The old driver can no longer collect or approve proposals.
func (r *RecoveryV12) Next() (*RestoredEpochV12, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.ctx.Err(); err != nil {
		return nil, err
	}
	a, e, err := r.state.NextEpochV12()
	if err != nil {
		return nil, err
	}
	v := r.state.DistributionViewV12()
	if v.Epoch == 0 || v.Height%v.Epoch != 0 {
		return nil, ledger.ErrInvalidEpochSchedule
	}
	r.cancel()
	return &RestoredEpochV12{Common: a, Epoch: e, keep: r.keep, cache: r.cache, height: v.Height, target: r.target, blocks: v.Height / v.Epoch}, nil
}
