package brainfetch

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/node"
)

type d7Log struct {
	f      epochFixtureV12
	blocks [13]ledger.DistributionBlockV12
	states [13]*ledger.AvailabilityStateV12
}

func d7History(t *testing.T) *d7Log {
	t.Helper()
	f := newEpochFixtureV12(t)
	l := &d7Log{f: f}
	s := f.state
	l.states[5] = s
	local := map[ncrypto.Hash]*evalvm.Brain{f.key: f.original}
	for h := uint64(6); h <= 12; h++ {
		b := ledger.DistributionBlockV12{Height: h, Timestamp: int64(h), Proposer: f.validator.Address}
		var com *ledger.CommitteeStateV11
		var ready *ledger.PreparedEvaluationV12
		var err error
		switch h {
		case 6:
			f.committee.Tip = 5
			com = f.committee
			b.Reveals = []*ledger.ManifestRevealTxV12{f.tx}
		case 7:
			vote, e := s.SignAttestation(f.validator, []ncrypto.Hash{f.key}, local, 0)
			if e != nil {
				t.Fatal(e)
			}
			b.Attestations = []*ledger.AttestationTxV12{vote}
		case 10, 12:
			ready, err = s.PrepareEvaluation(local)
			if err != nil {
				t.Fatal(err)
			}
		}
		s, err = s.ApplyBlock(b, com, ready)
		if err != nil {
			t.Fatal(err)
		}
		l.blocks[h], l.states[h] = b, s
	}
	return l
}

func (l *d7Log) replay(t *testing.T, r *RecoveryV12, a, b uint64) {
	t.Helper()
	for h := a; h <= b; h++ {
		var c *ledger.CommitteeStateV11
		if h == 6 {
			c = l.f.committee
		}
		if h == 10 || h == 12 {
			select {
			case <-r.work.done:
			case <-time.After(10 * time.Second):
				t.Fatal("worker did not finish", r.Status())
			}
		}
		root := l.states[h].StateRoot()
		if err := r.CheckVote(ledger.VoteTypePrevote, &l.blocks[h], c, root); err != nil {
			t.Fatalf("preview %d: %v", h, err)
		}
		if err := r.Advance(l.blocks[h], c, root); err != nil {
			t.Fatal(h, err)
		}
		if r.State().StateRoot() != root {
			t.Fatal("fork", h)
		}
	}
}

func d7Cache(t *testing.T, dir string, peers func(ncrypto.Hash) []Peer) RecoveryCacheV12 {
	t.Helper()
	store, err := node.OpenBrainChunkStore(filepath.Join(dir, "chunks"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return RecoveryCacheV12{Store: store, Dir: filepath.Join(dir, "tables"), Peers: peers}
}

func TestD7WaitRestartAndReplay(t *testing.T) {
	l := d7History(t)
	dir := t.TempDir()
	var available atomic.Bool
	attempted := make(chan struct{}, 1)
	cache := d7Cache(t, dir, func(root ncrypto.Hash) []Peer {
		if available.Load() {
			return []Peer{{ID: l.f.validator.Address, Source: l.f.source}}
		}
		select {
		case attempted <- struct{}{}:
		default:
		}
		return nil
	})
	r, err := StartRecoveryV12(t.Context(), cache, l.f.state, 12)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	l.replay(t, r, 6, 9)
	select {
	case <-attempted:
	case <-time.After(5 * time.Second):
		t.Fatal("no fetch")
	}
	status := httptest.NewRecorder()
	r.ServeHTTP(status, httptest.NewRequest("GET", "/api/status", nil))
	var wait WaitStatusV12
	if err = json.Unmarshal(status.Body.Bytes(), &wait); err != nil || wait.Reason != "weights" || wait.Root != l.f.original.WeightRoot().String() || wait.Height != 10 {
		t.Fatal(status.Body.String())
	}
	before := r.State()
	for _, kind := range []ledger.VoteType{ledger.VoteTypePrevote, ledger.VoteTypeCommit} {
		if err = r.CheckVote(kind, nil, nil, ncrypto.Hash{}); err != nil {
			t.Fatal("nil vote blocked", err)
		}
		if err = r.CheckVote(kind, &l.blocks[10], nil, l.states[10].StateRoot()); !errors.Is(err, ledger.ErrWeightsPending) || r.State() != before {
			t.Fatal(kind, err)
		}
	}
	if err = r.Advance(l.blocks[10], nil, l.states[10].StateRoot()); !errors.Is(err, ledger.ErrWeightsPending) || r.State() != before {
		t.Fatal("advanced without weights", err)
	}
	available.Store(true)
	r.Wake()
	select {
	case <-r.work.done:
	case <-time.After(5 * time.Second):
		t.Fatal("failed to resume")
	}
	if err = r.Advance(l.blocks[10], nil, ncrypto.Hash{0xff}); !errors.Is(err, ledger.ErrInvalidBlock) || r.State() != before {
		t.Fatal("trusted proposed root", err)
	}
	l.replay(t, r, 10, 12)
	if r.Status() != (WaitStatusV12{}) {
		t.Fatal("status did not clear")
	}
	r.Close()
	if err = cache.Store.Close(); err != nil {
		t.Fatal(err)
	}
	// A new worker and reopened D3 pack. No remote table or score is used.
	cache = d7Cache(t, dir, nil)
	restart, err := StartRecoveryV12(t.Context(), cache, l.f.state, 12)
	if err != nil {
		t.Fatal(err)
	}
	defer restart.Close()
	if err = restart.Prune(); !errors.Is(err, ledger.ErrChainLinkBroken) {
		t.Fatal("restart lost future data", err)
	}
	l.replay(t, restart, 6, 12)
	if restart.State().Settlement() == nil {
		t.Fatal("missing settlement")
	}
	if err = os.WriteFile(cache.path(l.f.original.WeightRoot()), []byte{1}, 0600); err != nil {
		t.Fatal(err)
	}
	broken, err := StartRecoveryV12(t.Context(), cache, l.f.state, 12)
	if err != nil {
		t.Fatal(err)
	}
	defer broken.Close()
	l.replay(t, broken, 6, 9)
	if err = broken.Advance(l.blocks[10], nil, l.states[10].StateRoot()); !errors.Is(err, ledger.ErrWeightsPending) && !errors.Is(err, ledger.ErrEvaluationPending) {
		t.Fatal("accepted corrupt table", err)
	}
	broken.Close()
	if err = broken.CheckVote(ledger.VoteTypeCommit, &l.blocks[10], nil, l.states[10].StateRoot()); !errors.Is(err, context.Canceled) {
		t.Fatal("closed worker authorized vote", err)
	}
}

func TestD7PruneProtectsCurrentAndTwoFinalizedEpochs(t *testing.T) {
	l := d7History(t)
	cache := d7Cache(t, t.TempDir(), nil)
	r, err := StartRecoveryV12(t.Context(), cache, l.f.state, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	l.replay(t, r, 6, 6)
	v := r.State().DistributionViewV12()
	old, recent, stale := ncrypto.Hash{11}, ncrypto.Hash{12}, ncrypto.Hash{13}
	r.keep = [2][]ncrypto.Hash{{old}, {recent}}
	for _, id := range []ncrypto.Hash{old, recent, stale, v.Baseline, v.Candidates[0].Manifest.WeightRoot} {
		if err = cache.Store.Put(id, 0, 0, []byte{1, 2, 3, 4}); err != nil {
			t.Fatal(err)
		}
	}
	if err = os.MkdirAll(cache.Dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{cache.path(stale), cache.path(old), filepath.Join(cache.Dir, "unrelated")} {
		if err = os.WriteFile(name, []byte{1}, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err = r.Prune(); err != nil {
		t.Fatal(err)
	}
	for _, id := range []ncrypto.Hash{old, recent, v.Baseline, v.Candidates[0].Manifest.WeightRoot} {
		if _, err = cache.Store.Get(id, 0, 0); err != nil {
			t.Fatal("lost live reference", id, err)
		}
	}
	if _, err = cache.Store.Get(stale, 0, 0); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("stale root", err)
	}
	if _, err = os.Stat(cache.path(stale)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("stale table")
	}
	for _, name := range []string{cache.path(old), filepath.Join(cache.Dir, "unrelated")} {
		if _, err = os.Stat(name); err != nil {
			t.Fatal("removed active table or unrelated file", err)
		}
	}
}

func d7Image(t *testing.T, l *d7Log) (ledger.CheckpointTrustV12, []ledger.CertifiedHeaderV12, ledger.CheckpointImageV12) {
	t.Helper()
	common, err := l.states[12].CheckpointCommonV12()
	if err != nil {
		t.Fatal(err)
	}
	opening, err := l.states[11].RetentionOpeningV12()
	if err != nil {
		t.Fatal(err)
	}
	base := l.f.original
	if common.BaselineWeightRoot != base.WeightRoot() {
		base = testfixtures.NewGenesisUniformBrain()
	}
	src := newFixture(base.Weights.Tensors...)
	manifest := ledger.BrainManifestV1{TierID: l.f.policy.TierID, Name: base.Name, Program: base.Program.Encode(), NumTensors: src.m.NumTensors, TotalPayloadBytes: src.m.TotalPayloadBytes, TotalChunks: src.m.TotalChunks, WeightRoot: src.m.WeightRoot}
	raw, err := manifest.Encode()
	if err != nil {
		t.Fatal(err)
	}
	image := ledger.CheckpointImageV12{Common: common, Baseline: raw, Openings: []ledger.RetentionOpeningV12{opening}}
	trust := ledger.CheckpointTrustV12{Height: 12, CurrentHeight: 36, EpochBlocks: 12, TrustSeconds: 5, UnbondSeconds: 6, Now: 16, Network: "testnet", Schedule: common.Bonding.Schedule, Policy: l.f.policy}
	mmr := ncrypto.NewHistoryMMR()
	var chain []ledger.CertifiedHeaderV12
	set := common.Committee.Validators
	for i := uint64(0); i <= 12; i++ {
		h := ledger.BlockHeaderV11{Height: i, HistoryRoot: mmr.Root(), ValidatorsHash: set.Hash(), NextValidatorsHash: set.Hash(), TimestampUnix: int64(i)}
		record := ledger.CertifiedHeaderV12{}
		if i == 0 {
			trust.Genesis = h.Hash()
		} else {
			h.Epoch = 1
			h.PrevHash = chain[i-1].Header.Hash()
			if i == 12 {
				h.BaselineWeightRoot = common.BaselineWeightRoot
				h.BaselineArchHash = common.BaselineArchHash
			}
			if i >= 5 {
				h.StateRoot = l.states[i].StateRoot()
			}
			record.Members = set.Validators
			vote, e := ledger.SignPrecommit(l.f.validator, trust.Genesis, i, 0, h.Hash())
			if e != nil {
				t.Fatal(e)
			}
			record.QC = &ledger.QuorumCertificate{Height: i, BlockHash: h.Hash(), Votes: []ledger.CommitVote{vote}}
		}
		record.Header = h
		chain = append(chain, record)
		if err = mmr.Append(h.Hash()); err != nil {
			t.Fatal(err)
		}
	}
	trust.Hash = chain[12].Header.Hash()
	return trust, chain, image
}

func d7Verify(trust ledger.CheckpointTrustV12, log []ledger.CertifiedHeaderV12, image ledger.CheckpointImageV12) (*ledger.CheckedImageV12, error) {
	chain, err := ledger.NewCheckpointChainV12(trust)
	if err != nil {
		return nil, err
	}
	for _, r := range log {
		if err = chain.Push(r); err != nil {
			return nil, err
		}
	}
	return chain.CheckImage(image)
}

func TestD7JoinAndReplay(t *testing.T) {
	l := d7History(t)
	trust, log, image := d7Image(t, l)
	// Mutating uncommitted metadata must not select a different history.
	image.Common.Committee.Tip = 10000
	image.Common.Bonding.Network = "attacker"
	verified, err := d7Verify(trust, log, image)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	var online atomic.Bool
	genesis := testfixtures.NewGenesisUniformBrain()
	baseSource := newFixture(genesis.Weights.Tensors...)
	cache := d7Cache(t, dir, func(root ncrypto.Hash) []Peer {
		if !online.Load() {
			return nil
		}
		if root == baseSource.m.WeightRoot {
			return []Peer{{Source: baseSource}}
		}
		return []Peer{{Source: l.f.source}}
	})
	if result, err := RestoreV12(t.Context(), cache, verified); err == nil || result != nil {
		t.Fatal("joined without weights")
	}
	online.Store(true)
	joined, err := RestoreV12(t.Context(), cache, verified)
	if err != nil {
		t.Fatal(err)
	}
	if joined.Common.Committee.Tip != 12 || joined.Epoch.Epoch() != 2 || joined.Common.Bonding.Network != "testnet" || joined.Epoch.Baseline().WeightRoot() != image.Common.BaselineWeightRoot || len(joined.keep[1]) != 1 {
		t.Fatal("incorrect checkpoint")
	}
	if _, err = cache.Store.Get(l.f.original.WeightRoot(), 0, 0); err != nil {
		t.Fatal(err)
	}
	exam := &ledger.BlockExamPayload{Name: "D7", CanaryTokens: []uint32{1, 2, 3, 0, 1}, FullTokens: []uint32{1, 2, 3, 0, 1, 2, 3, 0, 1}}
	if err = joined.Epoch.FinalizeFutureRealityV11(ncrypto.Hash{2}, exam.CanaryExam(), exam.FullExam()); err != nil {
		t.Fatal(err)
	}
	window := ledger.AvailabilityWindowV12{Exam: 17, Reveal: 18, Avail: 20, Canary: 22, Final: 24, MinAvailability: 2, MinCanary: 2, MinChallenge: 2}
	run, err := joined.Start(t.Context(), l.f.policy, window, 17)
	if err != nil {
		t.Fatal(err)
	}
	defer run.Close()
	state := run.State()
	for h := uint64(18); h <= 24; h++ {
		b := ledger.DistributionBlockV12{Height: h, Timestamp: int64(h), Proposer: l.f.validator.Address}
		var com *ledger.CommitteeStateV11
		var result *ledger.PreparedEvaluationV12
		if h == 18 {
			com = joined.Common.Committee.Clone()
			com.Tip = 17
		}
		if h == 22 || h == 24 {
			result, err = state.PrepareEvaluation(nil)
			if err != nil {
				t.Fatal(err)
			}
			select {
			case <-run.work.done:
			case <-time.After(5 * time.Second):
				t.Fatal("replay unavailable")
			}
		}
		state, err = state.ApplyBlock(b, com, result)
		if err != nil {
			t.Fatal(err)
		}
		if err = run.Advance(b, com, state.StateRoot()); err != nil {
			t.Fatal(h, err)
		}
	}
	if run.State().Settlement().Epoch != 2 || len(run.keep[0]) != 1 || len(run.keep[1]) != 0 {
		t.Fatal("retention rotation")
	}
	if err := run.Prune(); !errors.Is(err, ledger.ErrChainLinkBroken) {
		t.Fatal("GC before trusted head", err)
	}
	later, err := run.Next()
	if err != nil {
		t.Fatal(err)
	}
	if err = run.Prune(); !errors.Is(err, context.Canceled) {
		t.Fatal("stale owner pruned", err)
	}
	if err = later.Epoch.FinalizeFutureRealityV11(ncrypto.Hash{3}, exam.CanaryExam(), exam.FullExam()); err != nil {
		t.Fatal(err)
	}
	if _, err = later.Start(t.Context(), l.f.policy, window, 17); err == nil {
		t.Fatal("reused previous window")
	}
	window.Exam += 12
	window.Reveal += 12
	window.Avail += 12
	window.Canary += 12
	window.Final += 12
	third, err := later.Start(t.Context(), l.f.policy, window, 29)
	if err != nil {
		t.Fatal(err)
	}
	defer third.Close()
	for h := uint64(30); h <= 36; h++ {
		b := ledger.DistributionBlockV12{Height: h, Timestamp: int64(h), Proposer: l.f.validator.Address}
		var com *ledger.CommitteeStateV11
		var ready *ledger.PreparedEvaluationV12
		if h == 30 {
			com = later.Common.Committee.Clone()
			com.Tip = 29
		}
		if h == 34 || h == 36 {
			ready, err = third.State().PrepareEvaluation(nil)
			if err != nil {
				t.Fatal(err)
			}
			select {
			case <-third.work.done:
			case <-time.After(5 * time.Second):
				t.Fatal("third epoch blocked")
			}
		}
		ref, err := third.State().ApplyBlock(b, com, ready)
		if err != nil {
			t.Fatal(err)
		}
		if err = third.Advance(b, com, ref.StateRoot()); err != nil {
			t.Fatal(err)
		}
	}
	if len(third.keep[0]) != 0 || len(third.keep[1]) != 0 {
		t.Fatal("expired reference retained")
	}
	if err = third.Prune(); err != nil {
		t.Fatal(err)
	}
	if _, err = cache.Store.Get(third.State().DistributionViewV12().Baseline, 0, 0); err != nil {
		t.Fatal("collected baseline", err)
	}

}

func TestD7RejectUnauthenticatedHistory(t *testing.T) {
	l := d7History(t)
	trust, log, image := d7Image(t, l)
	if _, err := d7Verify(trust, log, image); err != nil {
		t.Fatal(err)
	}
	reject := func(t *testing.T, trust ledger.CheckpointTrustV12, h []ledger.CertifiedHeaderV12, x ledger.CheckpointImageV12) {
		t.Helper()
		if got, err := d7Verify(trust, h, x); err == nil || got != nil {
			t.Fatal("invalid archive accepted")
		}
	}
	for _, tc := range []struct {
		name   string
		change func(*ledger.CheckpointTrustV12)
	}{
		{"stale", func(x *ledger.CheckpointTrustV12) { x.Now = 18 }},
		{"future", func(x *ledger.CheckpointTrustV12) { x.Now = 11 }},
		{"trust bound", func(x *ledger.CheckpointTrustV12) { x.TrustSeconds = x.UnbondSeconds }},
		{"retention exceeded", func(x *ledger.CheckpointTrustV12) { x.CurrentHeight = 37 }},
		{"wrong anchor", func(x *ledger.CheckpointTrustV12) { x.Hash[0] ^= 1 }},
		{"wrong genesis", func(x *ledger.CheckpointTrustV12) { x.Genesis[0] ^= 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) { v := trust; tc.change(&v); reject(t, v, log, image) })
	}
	reject(t, trust, log[:12], image)
	for _, tc := range []struct {
		name   string
		change func(*ledger.CertifiedHeaderV12)
	}{
		{"wrong committee", func(x *ledger.CertifiedHeaderV12) { x.Members = nil }},
		{"forged vote", func(x *ledger.CertifiedHeaderV12) { x.QC = x.QC.Clone(); x.QC.Votes[0].Signature[0] ^= 1 }},
		{"broken link", func(x *ledger.CertifiedHeaderV12) { x.Header.PrevHash[0] ^= 1 }},
		{"wrong history", func(x *ledger.CertifiedHeaderV12) { x.Header.HistoryRoot[0] ^= 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) { v := slices.Clone(log); tc.change(&v[4]); reject(t, trust, v, image) })
	}
	for _, tc := range []struct {
		name   string
		change func(*ledger.CheckpointImageV12)
	}{
		{"bad common root", func(x *ledger.CheckpointImageV12) { x.Common.GenesisDocHash[0] ^= 1 }},
		{"missing voter keys", func(x *ledger.CheckpointImageV12) {
			x.Common.Bonding = x.Common.Bonding.Clone()
			x.Common.Bonding.ValidatorPubKeys = nil
		}},
		{"no baseline", func(x *ledger.CheckpointImageV12) { x.Baseline = nil }},
		{"missing epoch", func(x *ledger.CheckpointImageV12) { x.Openings = nil }},
		{"missing manifest", func(x *ledger.CheckpointImageV12) { x.Openings[0].Manifests = nil }},
		{"extra manifest", func(x *ledger.CheckpointImageV12) {
			x.Openings[0].Manifests = append(slices.Clone(x.Openings[0].Manifests), x.Baseline)
		}},
		{"opening root", func(x *ledger.CheckpointImageV12) { x.Openings[0].CommonRoot[0] ^= 1 }},
		{"truncated extension", func(x *ledger.CheckpointImageV12) { x.Openings[0].Extension = x.Openings[0].Extension[:40] }},
		{"decision", func(x *ledger.CheckpointImageV12) {
			b := slices.Clone(x.Openings[0].Extension)
			b[len(b)-1] = 0
			x.Openings[0].Extension = b
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := image
			x.Openings = slices.Clone(image.Openings)
			tc.change(&x)
			reject(t, trust, log, x)
		})
	}
}

func TestD7PendingEvaluationAndCancelledDownload(t *testing.T) {
	l := d7History(t)
	cache := d7Cache(t, t.TempDir(), nil)
	// A worker that has not published its result yet, independent of scheduler timing.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	w := &recoveryWork{due: 12, done: make(chan struct{})}
	w.waiting("evaluation", l.f.original.WeightRoot())
	r := &RecoveryV12{state: l.states[11], ctx: ctx, cache: cache, work: w}
	for _, kind := range []ledger.VoteType{ledger.VoteTypePrevote, ledger.VoteTypeCommit} {
		if err := r.CheckVote(kind, &l.blocks[12], nil, l.states[12].StateRoot()); !errors.Is(err, ledger.ErrEvaluationPending) {
			t.Fatal("voted before recomputation", err)
		}
	}
	if err := r.Advance(l.blocks[12], nil, l.states[12].StateRoot()); !errors.Is(err, ledger.ErrEvaluationPending) || r.State() != l.states[11] {
		t.Fatal("consumed missing result", err)
	}
	if wait := r.Status(); wait.Height != 12 || wait.Reason != "evaluation" || wait.Root != l.f.original.WeightRoot().String() {
		t.Fatal(wait)
	}
	// Interrupt a real download and reopen its disk pack without a vote.
	dir := t.TempDir()
	halted := make(chan struct{}, 1)
	src := &d7Interrupted{fixture: l.f.source, attempt: halted}
	cache = d7Cache(t, dir, func(ncrypto.Hash) []Peer { return []Peer{{Source: src}} })
	driver, err := StartRecoveryV12(t.Context(), cache, l.f.state, 12)
	if err != nil {
		t.Fatal(err)
	}
	l.replay(t, driver, 6, 6)
	select {
	case <-halted:
	case <-time.After(5 * time.Second):
		t.Fatal("no prefetch at reveal")
	}
	driver.Close()
	if err = cache.Store.Close(); err != nil {
		t.Fatal(err)
	}
	cache = d7Cache(t, dir, func(ncrypto.Hash) []Peer { return []Peer{{Source: l.f.source}} })
	resumed, err := StartRecoveryV12(t.Context(), cache, l.f.state, 12)
	if err != nil {
		t.Fatal(err)
	}
	defer resumed.Close()
	l.replay(t, resumed, 6, 12)
}

type d7Interrupted struct {
	*fixture
	attempt chan struct{}
}

func (s *d7Interrupted) Weight(ctx context.Context, q WeightRequest) (WeightNode, error) {
	select {
	case s.attempt <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return WeightNode{}, ctx.Err()
}
