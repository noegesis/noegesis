package node

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/miner"
)

func TestNodeLiveRealityFeedsExamAndOfflineColdWALReplay(t *testing.T) {
	nowUTC := time.Now().UTC()
	ts1 := nowUTC.Add(-2 * time.Hour).Format(time.RFC3339)
	ts2 := nowUTC.Add(-1 * time.Hour).Format(time.RFC3339)

	// Two independent live Atom XML servers simulating arXiv + GitHub streams
	arxivSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/atom+xml")
		_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <id>arxiv:2612.90001</id>
    <published>%s</published>
    <title>Pure-Integer Deterministic Tensor Consensus</title>
    <summary>Fixed-point Q16.16 and block-quantized INT8 inner products eliminate cross-architecture floating-point consensus splits across arm64, amd64, and riscv64 while preserving strong lossless compression of unfolding scientific texts and open-source software repositories.</summary>
  </entry>
  <entry>
    <id>arxiv:2612.90002</id>
    <published>%s</published>
    <title>Non-Concave Elastic Issuance for Open Superintelligence</title>
    <summary>Linear breakthrough-gated currency issuance prevents rational miners from splitting marginal cross-entropy improvements across multiple epochs, while permanent bounded free-entry slots guarantee zero-NOE researchers permissionless participation without L1 sponsor complexity.</summary>
  </entry>
  <entry>
    <id>arxiv:2612.90003</id>
    <published>%s</published>
    <title>Interactive Bisection Fraud Proofs Over Fixed-Point Tensor Execution</title>
    <summary>By hashing per-token state snapshots into a deterministic trace root, any disputed full-evaluation cross-entropy claim across thousands of tokens can be isolated to a single diverging step in logarithmic rounds and adjudicated in constant time on-chain.</summary>
  </entry>
</feed>`, ts1, ts2, ts2)
	}))

	githubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/atom+xml")
		_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <id>github:commit:1111aaaa</id>
    <updated>%s</updated>
    <title>feat(p2p): add peer exchange PEX auto-mesh and DNS seed discovery</title>
    <content>Peers exchange validated host:port tables capped at MaxPEXShare and enforce strict NetworkID isolation plus decentralized thirty-percent protocol version upgrade advisories without any centralized auto-execute backdoor.</content>
  </entry>
  <entry>
    <id>github:commit:2222bbbb</id>
    <updated>%s</updated>
    <title>feat(crypto): dual-leaf P2MR accounts with pure SHA-256 WOTS+ fallback</title>
    <content>Every account commits to a three-leaf Merkle root combining FIPS 204 ML-DSA-65 with a pure SHA-256 WOTS+ Merkle tree fallback guarded by a consensus Lattice Tripwire so zero funds can ever be frozen by lattice cryptanalysis.</content>
  </entry>
  <entry>
    <id>github:commit:3333cccc</id>
    <updated>%s</updated>
    <title>feat(storage): cross-generation CAS tensor dedup and randomized Merkle DAS</title>
    <content>Unchanged weight tensors deduplicate automatically across evolutionary generations while randomized FutureBlockHash-seeded Merkle data availability sampling audits catch any data withholder and slash their bond before a single unit of NOE can be minted.</content>
  </entry>
</feed>`, ts1, ts2, ts2)
	}))

	dataDir := t.TempDir()
	feeds := map[string]string{
		"arxiv":  arxivSrv.URL,
		"github": githubSrv.URL,
	}

	// 1. Boot node with live RealityFeeds + DataDir, run Epoch 1 breakthrough
	n1, err := NewDevnetNodeWithConfig(Config{
		Network:            NetworkDevnet,
		NodeID:             "live-feed-node",
		DataDir:            dataDir,
		RealityFeeds:       feeds,
		RealityCutoffHours: 24,
	})
	if err != nil {
		t.Fatalf("init n1: %v", err)
	}
	n1.BaseTime = 1770000000

	sum := clientTrainAndRunEpoch(t, n1, "Alice", "unigram")
	if !sum.Ratcheted || sum.MintedNoets == 0 {
		t.Fatalf("expected breakthrough and minting on live Layer 1 feeds, got %+v", sum)
	}

	// 2. Inspect GET /api/exam/bundle?epoch=1 provenance
	rec := httptest.NewRecorder()
	n1.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8090/api/exam/bundle?epoch=1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/exam/bundle returned %d: %s", rec.Code, rec.Body.String())
	}
	var bundleDTO struct {
		Epoch       uint64         `json:"epoch"`
		Mode        string         `json:"mode"`
		ExamRoot    string         `json:"exam_root"`
		ExamBytes   int            `json:"exam_bytes"`
		SourceBytes map[string]int `json:"source_bytes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &bundleDTO); err != nil {
		t.Fatalf("unmarshal bundleDTO: %v", err)
	}
	if bundleDTO.Mode != "layer1-live-feeds" || bundleDTO.ExamRoot == "" || bundleDTO.SourceBytes["arxiv"] == 0 || bundleDTO.SourceBytes["github"] == 0 {
		t.Fatalf("unexpected live bundle provenance: %+v", bundleDTO)
	}

	wantHeight := n1.Chain.Height()
	wantTip := n1.Chain.Tip().Hash()
	wantState := n1.Chain.Tip().Header.StateRoot
	n1.Close()

	// 3. Shut down BOTH live HTTP servers (100% offline!) and cold-restart from DataDir
	arxivSrv.Close()
	githubSrv.Close()

	n2, err := NewDevnetNodeWithConfig(Config{
		Network:            NetworkDevnet,
		NodeID:             "live-feed-node-replayed",
		DataDir:            dataDir,
		RealityFeeds:       feeds, // dead URLs! MUST replay from <dataDir>/exams/epoch-0001.json!
		RealityCutoffHours: 24,
	})
	if err != nil {
		t.Fatalf("offline cold WAL replay with persisted Layer 1 bundle failed: %v", err)
	}
	defer n2.Close()

	if n2.Chain.Height() != wantHeight || n2.Chain.Tip().Hash() != wantTip || n2.Chain.Tip().Header.StateRoot != wantState {
		t.Fatalf("offline replayed state mismatch: h=%d tip=%s vs h=%d tip=%s",
			n2.Chain.Height(), n2.Chain.Tip().Hash().Short(), wantHeight, wantTip.Short())
	}
	if b := n2.ExamBundles[1]; b == nil || b.ExamRoot.Hex() != bundleDTO.ExamRoot {
		t.Fatalf("replayed ExamBundle ExamRoot mismatch")
	}
	t.Logf("LIVE LAYER 1 FEEDS + OFFLINE COLD WAL REPLAY VERIFIED: ExamRoot=%s | Sources=%v | Height=#%d Gen=#%d",
		bundleDTO.ExamRoot[:16], bundleDTO.SourceBytes, n2.Chain.Height(), len(n2.Lineage)-1)
}

func TestMultiNodeP2PExamBundleSyncConvergenceAndLateJoiner(t *testing.T) {
	nowUTC := time.Now().UTC()
	ts1 := nowUTC.Add(-2 * time.Hour).Format(time.RFC3339)
	ts2 := nowUTC.Add(-1 * time.Hour).Format(time.RFC3339)

	makeFeedSrv := func(tag string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/atom+xml")
			_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <id>%s:entry:1</id>
    <published>%s</published>
    <title>%s Deterministic Integer Tensor Consensus</title>
    <summary>%s Fixed-point Q16.16 and block-quantized INT8 inner products eliminate cross-ISA floating-point consensus splits across arm64 and amd64 nodes while preserving lossless compression of scientific publications and software repositories.</summary>
  </entry>
  <entry>
    <id>%s:entry:2</id>
    <published>%s</published>
    <title>%s Multi-Node Layer 1 ExamRoot Synchronization</title>
    <summary>%s Peers exchange self-verifying RealityBundle messages over TCP FIFO streams prior to H_exam block propagation so every validator evaluates the exact same post-cutoff reality bytes without external feed timing forks.</summary>
  </entry>
  <entry>
    <id>%s:entry:3</id>
    <published>%s</published>
    <title>%s Interactive Bisection Fraud Proofs</title>
    <summary>%s Hashing per-token state snapshots into a deterministic trace root allows any disputed evaluation claim across thousands of tokens to be isolated in logarithmic rounds and adjudicated on-chain in constant time.</summary>
  </entry>
</feed>`, tag, ts1, tag, tag, tag, ts2, tag, tag, tag, ts2, tag, tag)
		}))
	}

	// Node A sees Feed Set #1; Node B sees DIFFERENT Feed Set #2 (simulating external feed drift!)
	srvA1 := makeFeedSrv("arxiv-A")
	defer srvA1.Close()
	srvA2 := makeFeedSrv("github-A")
	defer srvA2.Close()
	srvB1 := makeFeedSrv("arxiv-B-drifted")
	defer srvB1.Close()
	srvB2 := makeFeedSrv("github-B-drifted")
	defer srvB2.Close()

	nodeA, err := NewDevnetNodeWithConfig(Config{
		Network:            NetworkDevnet,
		NodeID:             "exam-sync-A",
		DataDir:            t.TempDir(),
		P2PAddr:            "127.0.0.1:0",
		RealityFeeds:       map[string]string{"arxiv": srvA1.URL, "github": srvA2.URL},
		RealityCutoffHours: 24,
	})
	if err != nil {
		t.Fatalf("init nodeA: %v", err)
	}
	defer nodeA.Close()
	nodeA.BaseTime = 1770000000

	nodeB, err := NewDevnetNodeWithConfig(Config{
		Network:            NetworkDevnet,
		NodeID:             "exam-sync-B",
		DataDir:            t.TempDir(),
		P2PAddr:            "127.0.0.1:0",
		Peers:              []string{nodeA.Peer.Addr()},
		RealityFeeds:       map[string]string{"arxiv": srvB1.URL, "github": srvB2.URL}, // drifted feeds!
		RealityCutoffHours: 24,
	})
	if err != nil {
		t.Fatalf("init nodeB: %v", err)
	}
	defer nodeB.Close()
	nodeB.BaseTime = 1770000000

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if nodeA.Peer.PeerCount() >= 1 && nodeB.Peer.PeerCount() >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// 1. Node A executes a full Epoch 1 breakthrough using Live Feed Set #1
	sum := clientTrainAndRunEpoch(t, nodeA, "Alice", "unigram")
	if !sum.Ratcheted || sum.MintedNoets == 0 {
		t.Fatalf("expected Epoch 1 breakthrough on nodeA, got %+v", sum)
	}

	nodeA.mu.RLock()
	wantHeight := nodeA.Chain.Height()
	wantTip := nodeA.Chain.Tip().Hash()
	wantState := nodeA.Chain.Tip().Header.StateRoot
	wantBundle := nodeA.ExamBundles[1]
	nodeA.mu.RUnlock()
	if wantBundle == nil {
		t.Fatalf("expected nodeA to hold Layer 1 ExamBundle for epoch 1")
	}

	// 2. Node B (despite having DIFFERENT external feed URLs!) MUST converge to the
	//    exact same Height, Tip, StateRoot, and ExamRoot via MsgExamBundle!
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		nodeB.mu.RLock()
		hB := nodeB.Chain.Height()
		tipB := nodeB.Chain.Tip().Hash()
		stateB := nodeB.Chain.Tip().Header.StateRoot
		bB := nodeB.ExamBundles[1]
		nodeB.mu.RUnlock()
		if hB == wantHeight && tipB == wantTip && stateB == wantState && bB != nil && bB.ExamRoot == wantBundle.ExamRoot {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	nodeB.mu.RLock()
	if nodeB.Chain.Height() != wantHeight || nodeB.Chain.Tip().Hash() != wantTip || nodeB.Chain.Tip().Header.StateRoot != wantState {
		nodeB.mu.RUnlock()
		t.Fatalf("nodeB failed to converge with nodeA despite MsgExamBundle sync")
	}
	if nodeB.ExamBundles[1] == nil || nodeB.ExamBundles[1].ExamRoot != wantBundle.ExamRoot {
		nodeB.mu.RUnlock()
		t.Fatalf("nodeB ExamRoot did not converge to nodeA canonical ExamRoot")
	}
	nodeB.mu.RUnlock()

	// 3. Late-joining Node C with ZERO external feeds configured connects to Node B
	//    from Height 0 and MUST catch up via MsgGetBlocks FIFO ExamBundle prefetch!
	nodeC, err := NewDevnetNodeWithConfig(Config{
		Network: NetworkDevnet,
		NodeID:  "exam-sync-C-late",
		DataDir: t.TempDir(),
		P2PAddr: "127.0.0.1:0",
		Peers:   []string{nodeB.Peer.Addr()},
		// No RealityFeeds configured at all!
	})
	if err != nil {
		t.Fatalf("init nodeC: %v", err)
	}
	defer nodeC.Close()

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		nodeC.mu.RLock()
		hC := nodeC.Chain.Height()
		tipC := nodeC.Chain.Tip().Hash()
		stateC := nodeC.Chain.Tip().Header.StateRoot
		bC := nodeC.ExamBundles[1]
		nodeC.mu.RUnlock()
		if hC == wantHeight && tipC == wantTip && stateC == wantState && bC != nil && bC.ExamRoot == wantBundle.ExamRoot {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	nodeC.mu.RLock()
	if nodeC.Chain.Height() != wantHeight || nodeC.Chain.Tip().Hash() != wantTip || nodeC.Chain.Tip().Header.StateRoot != wantState {
		gotH := nodeC.Chain.Height()
		nodeC.mu.RUnlock()
		t.Fatalf("late-joiner nodeC failed catch-up convergence: got height=%d want=%d", gotH, wantHeight)
	}
	if nodeC.ExamBundles[1] == nil || nodeC.ExamBundles[1].ExamRoot != wantBundle.ExamRoot {
		nodeC.mu.RUnlock()
		t.Fatalf("late-joiner nodeC ExamRoot mismatch")
	}
	// Verify consensus BlockHeader.ExamRoot anchoring (Phase A2: canonical hash of Block[H_exam+1].ExamPayload):
	//  - Heights 0..5 ([0, H_exam]): zero ExamRoot (pre-exam causal boundary)
	//  - Heights 6..10 ([H_exam+1, H_final]): exact canonical ExamRoot anchored in every header!
	wantHeaderExamRoot := nodeA.Chain.BlocksSnapshot()[6].Header.ExamRoot
	if wantHeaderExamRoot.IsZero() {
		nodeC.mu.RUnlock()
		t.Fatalf("expected non-zero canonical Header.ExamRoot at height 6")
	}
	for _, blk := range nodeC.Chain.BlocksSnapshot() {
		if blk.Header.Height <= 5 {
			if !blk.Header.ExamRoot.IsZero() {
				nodeC.mu.RUnlock()
				t.Fatalf("expected zero ExamRoot at height %d <= H_exam, got %s", blk.Header.Height, blk.Header.ExamRoot.Short())
			}
		} else if blk.Header.Height <= 10 {
			if blk.Header.ExamRoot != wantHeaderExamRoot {
				nodeC.mu.RUnlock()
				t.Fatalf("height %d header ExamRoot=%s != canonical ExamRoot=%s",
					blk.Header.Height, blk.Header.ExamRoot.Short(), wantHeaderExamRoot.Short())
			}
		}
	}
	nodeC.mu.RUnlock()

	// 4. Verify GET /api/exam/bundle?epoch=1 on late-joiner Node C returns the exact canonical ExamRoot
	rec := httptest.NewRecorder()
	nodeC.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8090/api/exam/bundle?epoch=1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("nodeC GET /api/exam/bundle returned %d: %s", rec.Code, rec.Body.String())
	}
	var dto struct {
		Mode     string `json:"mode"`
		ExamRoot string `json:"exam_root"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
		t.Fatal(err)
	}
	if dto.Mode != "layer1-live-feeds" || dto.ExamRoot != wantBundle.ExamRoot.Hex() {
		t.Fatalf("nodeC /api/exam/bundle mismatch: got %+v, want ExamRoot=%s", dto, wantBundle.ExamRoot.Hex())
	}
	t.Logf("3-NODE P2P EXAM BUNDLE CONVERGENCE + LATE-JOINER FIFO PREFETCH VERIFIED: ExamRoot=%s | Height=#%d | StateRoot=%s",
		wantBundle.ExamRoot.Short(), wantHeight, wantState.Short())
}

// TestA3AdversarialArrowOfTimeRejectsPreHCommitArtifactsOnShortEpoch verifies
// Phase A3: even when an epoch is much shorter than 168 hours, artifacts whose
// publication timestamp is <= Block[H_commit].Header.TimestampUnix MUST be
// rejected (never admitted via an H_exam - 168h lookback or time.Now() fallback).
func TestA3AdversarialArrowOfTimeRejectsPreHCommitArtifactsOnShortEpoch(t *testing.T) {
	const baseUnix int64 = 1770000000
	// H_commit for Epoch 1 on DefaultTestnetSchedule is height 3 -> ts = baseUnix + 3.
	hCommitTs := time.Unix(baseUnix+3, 0).UTC()
	// Pre-cutoff articles published 1 hour BEFORE H_commit (previously admitted by 168h lookback!).
	staleTS := hCommitTs.Add(-1 * time.Hour).Format(time.RFC3339)
	equalTS := hCommitTs.Format(time.RFC3339)
	// Post-cutoff articles published strictly AFTER H_commit.
	freshTS := hCommitTs.Add(30 * time.Second).Format(time.RFC3339)

	makeStaleFeed := func(tag string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/atom+xml")
			_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <id>%s:stale:1</id>
    <published>%s</published>
    <title>Pre-commit leaked paper %s</title>
    <summary>This text existed one hour before H_commit and could have been memorized by a miner before locking its commitment hash. Accepting it violates Axiom 2 Arrow of Time.</summary>
  </entry>
  <entry>
    <id>%s:equal:2</id>
    <published>%s</published>
    <title>Exact H_commit boundary paper %s</title>
    <summary>Boundary timestamp equal to H_commit must also be rejected because strict inequality PublishedUnix > CutoffUnix is required.</summary>
  </entry>
</feed>`, tag, staleTS, tag, tag, equalTS, tag)
		}))
	}

	staleSrv1 := makeStaleFeed("arxiv")
	defer staleSrv1.Close()
	staleSrv2 := makeStaleFeed("github")
	defer staleSrv2.Close()

	// Case 1: Only pre-H_commit artifacts exist -> live Layer 1 bundle MUST NOT assemble!
	nStale, err := NewDevnetNodeWithConfig(Config{
		Network:      NetworkDevnet,
		NodeID:       "a3-stale-node",
		DataDir:      t.TempDir(),
		RealityFeeds: map[string]string{"arxiv": staleSrv1.URL, "github": staleSrv2.URL},
	})
	if err != nil {
		t.Fatalf("init nStale: %v", err)
	}
	defer nStale.Close()
	nStale.BaseTime = baseUnix
	if _, err := nStale.ProduceBlocks(6); err != nil { // reach H_exam+1 = 6
		t.Fatalf("ProduceBlocks(6): %v", err)
	}
	if b := nStale.ExamBundles[1]; b != nil {
		t.Fatalf("Phase A3 violated: pre-H_commit artifacts assembled into live ExamBundle (cutoff=%d, selected=%+v)", b.CutoffUnix, b.Selected)
	}

	// Case 2: Mix of pre-H_commit and post-H_commit artifacts -> ONLY post-H_commit accepted,
	// and bundle.CutoffUnix MUST equal Block[H_commit].Header.TimestampUnix exactly!
	makeMixedFeed := func(tag string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/atom+xml")
			_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <id>%s:stale</id>
    <published>%s</published>
    <title>Stale pre-commit article %s</title>
    <summary>Pre-commit text that must never be included when H_commit cutoff is enforced strictly on short epochs.</summary>
  </entry>
  <entry>
    <id>%s:fresh:1</id>
    <published>%s</published>
    <title>Post-commit %s deterministic research note</title>
    <summary>Published strictly after H_commit block timestamp so miners could not observe this content before committing their model hash to the fast-layer ledger. Fixed-point Q16.16 and block-quantized INT8 inner products eliminate cross-architecture floating-point consensus splits across arm64, amd64, and riscv64 nodes.</summary>
  </entry>
  <entry>
    <id>%s:fresh:2</id>
    <published>%s</published>
    <title>Post-commit %s verification log</title>
    <summary>Second strictly posterior artifact ensuring sufficient post-cutoff bytes for multi-source assembly without any wall-clock fallback or 168-hour lookback. Non-concave elastic issuance and deterministic integer cross-entropy evaluation prevent sandbagging and enforce bit-exact consensus verification.</summary>
  </entry>
  <entry>
    <id>%s:fresh:3</id>
    <published>%s</published>
    <title>Post-commit %s consensus audit report</title>
    <summary>Third strictly posterior artifact supplying enough fresh bytes across independent sources to exceed the 1536-byte full exam threshold while every stale pre-commit entry remains completely excluded by the on-chain H_commit block header timestamp cutoff.</summary>
  </entry>
</feed>`, tag, staleTS, tag, tag, freshTS, tag, tag, freshTS, tag, tag, freshTS, tag)
		}))
	}

	mixSrv1 := makeMixedFeed("arxiv")
	defer mixSrv1.Close()
	mixSrv2 := makeMixedFeed("github")
	defer mixSrv2.Close()

	nMixed, err := NewDevnetNodeWithConfig(Config{
		Network:      NetworkDevnet,
		NodeID:       "a3-mixed-node",
		DataDir:      t.TempDir(),
		RealityFeeds: map[string]string{"arxiv": mixSrv1.URL, "github": mixSrv2.URL},
	})
	if err != nil {
		t.Fatalf("init nMixed: %v", err)
	}
	defer nMixed.Close()
	nMixed.BaseTime = baseUnix
	if _, err := nMixed.ProduceBlocks(6); err != nil {
		t.Fatalf("ProduceBlocks(6): %v", err)
	}
	b := nMixed.ExamBundles[1]
	if b == nil {
		t.Fatalf("expected live ExamBundle from strictly post-H_commit artifacts")
	}
	wantCutoff := nMixed.Chain.BlocksSnapshot()[3].Header.TimestampUnix
	if b.CutoffUnix != wantCutoff {
		t.Fatalf("bundle.CutoffUnix = %d, want Block[H_commit].TimestampUnix = %d", b.CutoffUnix, wantCutoff)
	}
	for _, sel := range b.Selected {
		if sel.PublishedUnix <= wantCutoff {
			t.Fatalf("Phase A3 violated: selected artifact %q has PublishedUnix=%d <= H_commit cutoff %d", sel.ID, sel.PublishedUnix, wantCutoff)
		}
	}
}

// TestA2OfflineReplayFromBlocksLogOnly proves Phase A2: after a node runs a full
// breakthrough epoch on live external HTTP Atom feeds, shutting down all HTTP
// servers AND deleting the local exams/ cache directory still replays purely from
// blocks.log with ZERO network and ZERO external caches to the exact same
// StateRoot, TipHash, and Header.ExamRoot.
func TestA2OfflineReplayFromBlocksLogOnly(t *testing.T) {
	const baseUnix int64 = 1770000000
	freshTS := time.Unix(baseUnix+30, 0).UTC().Format(time.RFC3339)
	makeSrv := func(tag string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/atom+xml")
			_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry><id>%s:1</id><published>%s</published><title>%s Consensus Hygiene</title><summary>Zero I/O consensus replay requires embedding exam bytes inside block H_exam+1 so offline validators verify CanonicalExamRoot against Header.ExamRoot without touching any network or external cache directory.</summary></entry>
  <entry><id>%s:2</id><published>%s</published><title>%s Pure Integer VM</title><summary>Deterministic Q16.16 fixed-point arithmetic and block-quantized INT8 inner products guarantee bit-identical cross-entropy loss across arm64, amd64, and riscv64 CPUs with zero floating-point divergence.</summary></entry>
  <entry><id>%s:3</id><published>%s</published><title>%s Open Source Ratchet</title><summary>Every winning brain publishes its verified architecture bytecode and quantized weight Merkle tree to claim breakthrough-gated NOE issuance and establish the next epoch global public baseline.</summary></entry>
  <entry><id>%s:4</id><published>%s</published><title>%s Post-Cutoff Multi-Source Reality Stream</title><summary>Providing enough strictly post-cutoff UTF-8 payload across independent sources ensures Layer 1 reality bundle assembly exceeds the 1536-byte full exam threshold without ever falling back to any built-in static corpus.</summary></entry>
</feed>`, tag, freshTS, tag, tag, freshTS, tag, tag, freshTS, tag, tag, freshTS, tag)
		}))
	}
	srv1 := makeSrv("arxiv")
	srv2 := makeSrv("github")

	dataDir := t.TempDir()
	n1, err := NewDevnetNodeWithConfig(Config{
		Network:      NetworkDevnet,
		NodeID:       "a2-orig",
		DataDir:      dataDir,
		RealityFeeds: map[string]string{"arxiv": srv1.URL, "github": srv2.URL},
	})
	if err != nil {
		t.Fatalf("init n1: %v", err)
	}
	n1.BaseTime = baseUnix
	sum := clientTrainAndRunEpoch(t, n1, "Alice", "unigram")
	if !sum.Ratcheted || sum.MintedNoets == 0 {
		t.Fatalf("expected breakthrough mint, got %+v", sum)
	}
	wantHeight := n1.Chain.Height()
	wantTip := n1.Chain.Tip().Hash()
	wantState := n1.Chain.Tip().Header.StateRoot
	wantExamRoot := n1.Chain.BlocksSnapshot()[6].Header.ExamRoot
	if wantExamRoot.IsZero() || n1.Chain.BlocksSnapshot()[6].ExamPayload == nil {
		t.Fatalf("expected non-zero ExamRoot and embedded ExamPayload in block 6")
	}
	n1.Close()
	srv1.Close()
	srv2.Close()

	// Wipe ALL external exam caches & corpus snapshots so ONLY blocks.log remains!
	_ = os.RemoveAll(filepath.Join(dataDir, "exams"))
	_ = os.Remove(filepath.Join(dataDir, "reality_corpus.bin"))

	n2, err := NewDevnetNodeWithConfig(Config{
		Network: NetworkDevnet,
		NodeID:  "a2-offline-replay",
		DataDir: dataDir,
		// Zero RealityFeeds, zero P2P, zero exams/ cache!
	})
	if err != nil {
		t.Fatalf("offline blocks.log-only replay failed: %v", err)
	}
	defer n2.Close()

	if n2.Chain.Height() != wantHeight || n2.Chain.Tip().Hash() != wantTip || n2.Chain.Tip().Header.StateRoot != wantState {
		t.Fatalf("offline replay diverged: h=%d tip=%s state=%s vs want h=%d tip=%s state=%s",
			n2.Chain.Height(), n2.Chain.Tip().Hash().Short(), n2.Chain.Tip().Header.StateRoot.Short(),
			wantHeight, wantTip.Short(), wantState.Short())
	}
	if n2.Chain.BlocksSnapshot()[6].Header.ExamRoot != wantExamRoot {
		t.Fatalf("offline replay ExamRoot mismatch: got %s, want %s",
			n2.Chain.BlocksSnapshot()[6].Header.ExamRoot.Short(), wantExamRoot.Short())
	}
}

// TestP0_3InsufficientRealityFeedsStagnatesZeroMintAndRefundsBonds verifies P0 #3
// (Axiom 2): when configured RealityFeeds fail or yield insufficient post-cutoff
// articles, assembleExamPayloadOffConsensus MUST NOT silently fall back to the
// static built-in corpus. Instead, H_exam+1 carries nil ExamPayload + zero ExamRoot,
// the epoch stagnates cleanly with 0 NOE minted, all committed bonds are refunded
// in full, and Epoch 2 starts normally.
func TestP0_3InsufficientRealityFeedsStagnatesZeroMintAndRefundsBonds(t *testing.T) {
	emptySrv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/atom+xml")
		_, _ = fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?><feed xmlns="http://www.w3.org/2005/Atom"></feed>`)
	}))
	defer emptySrv1.Close()
	emptySrv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/atom+xml")
		_, _ = fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?><feed xmlns="http://www.w3.org/2005/Atom"></feed>`)
	}))
	defer emptySrv2.Close()

	dn, err := NewDevnetNodeWithConfig(Config{
		Network:      NetworkDevnet,
		NodeID:       "p0-3-stagnant-node",
		DataDir:      t.TempDir(),
		RealityFeeds: map[string]string{"arxiv": emptySrv1.URL, "github": emptySrv2.URL},
	})
	if err != nil {
		t.Fatalf("init node: %v", err)
	}
	defer dn.Close()

	aliceKP := clientMustDemoKey(t, "Alice")
	aliceAddr := aliceKP.Address
	aliceBefore := dn.Chain.BalanceOf(aliceAddr)
	brain := miner.TrainByteUnigram("StagnantCand", dn.TrainCorpus, 1.0)
	nonce := ncrypto.DomainHash("p0-3-nonce", []byte("ep1"))
	clientSubmitCommit(t, dn, aliceKP, brain, nonce)

	// Advance through entire Epoch 1 (heights 1..10): H_exam+1 = 6 has insufficient feeds.
	if _, err := dn.ProduceBlocks(10); err != nil {
		t.Fatalf("ProduceBlocks(10): %v", err)
	}
	blk6 := dn.Chain.BlocksSnapshot()[6]
	if blk6.ExamPayload != nil {
		t.Fatalf("P0 #3 violated: fell back to static corpus ExamPayload at H_exam+1 when live feeds were empty!")
	}
	if !blk6.Header.ExamRoot.IsZero() {
		t.Fatalf("expected zero ExamRoot on stagnant no-exam epoch, got %s", blk6.Header.ExamRoot.Short())
	}
	if dn.Chain.TotalMinted() != 0 {
		t.Fatalf("expected 0 NOE minted on stagnant epoch, got %d", dn.Chain.TotalMinted())
	}
	if dn.Chain.LockedBondOf(aliceAddr) != 0 {
		t.Fatalf("expected Alice's committed bond to be refunded in full, still locked=%d", dn.Chain.LockedBondOf(aliceAddr))
	}
	if dn.Chain.BalanceOf(aliceAddr) != aliceBefore-DefaultBaseFee {
		t.Fatalf("expected Alice balance=%d (only tx fee deducted), got %d", aliceBefore-DefaultBaseFee, dn.Chain.BalanceOf(aliceAddr))
	}
	if dn.Chain.ActiveEpochNumber() != 2 {
		t.Fatalf("expected clean rotation to Epoch 2 after stagnant Epoch 1, got Epoch %d", dn.Chain.ActiveEpochNumber())
	}
	if len(dn.Chain.EpochHistorySnapshot()) != 1 || dn.Chain.EpochHistorySnapshot()[0].Ratcheted || dn.Chain.EpochHistorySnapshot()[0].MintedNoets != 0 {
		t.Fatalf("unexpected stagnant Epoch 1 summary: %+v", dn.Chain.EpochHistorySnapshot())
	}
	if err := dn.Chain.VerifyChain(); err != nil {
		t.Fatalf("VerifyChain after stagnant epoch failed: %v", err)
	}
}

// TestP0_3TestnetAndMainnetProposerWithoutFeedsRefusesToProposeExam verifies P0 #3:
// CanonicalRealityCorpus was deleted as an exam source; testnet and mainnet nodes
// without configured -reality-feeds have nil RealityCorpus and MUST refuse to
// assemble/propose an exam at H_exam+1 (ErrRealityFeedsRequired).
func TestP0_3TestnetAndMainnetProposerWithoutFeedsRefusesToProposeExam(t *testing.T) {
	comm, _, _ := testPublicCommittee(t, "p03-no-feeds")
	for _, mode := range []string{NetworkTestnet, NetworkMainnet} {
		t.Run(mode, func(t *testing.T) {
			nd, err := NewDevnetNodeWithConfig(Config{
				Network:          mode,
				NodeID:           "no-feeds-" + mode,
				GenesisCommittee: comm,
				DataDir:          t.TempDir(),
			})
			if err != nil {
				t.Fatalf("boot %s node: %v", mode, err)
			}
			defer nd.Close()

			if len(nd.RealityCorpus) != 0 {
				t.Fatalf("%s node must not load any compiled-in static RealityCorpus, got %d bytes", mode, len(nd.RealityCorpus))
			}

			payload, bundle, aerr := nd.assembleExamPayloadOffConsensus(1, 1770000100, nd.Chain.Tip().Hash())
			if !errors.Is(aerr, ErrRealityFeedsRequired) {
				t.Fatalf("%s assembleExamPayloadOffConsensus without feeds = (%v, %v, %v), want ErrRealityFeedsRequired",
					mode, payload != nil, bundle != nil, aerr)
			}
			if payload != nil || bundle != nil {
				t.Fatalf("%s node without feeds must not emit any exam payload or bundle", mode)
			}
		})
	}
}

// TestP0_5_ValidatorRefusesStartupWithoutRealityFeeds verifies P0 #5:
// Testnet and mainnet validators MUST fail-fast at startup (NewDevnetNodeWithConfig)
// when -reality-feeds is not configured, instead of booting and stalling at H_exam+1.
// Non-validator followers on testnet/mainnet and devnet validators remain allowed.
func TestP0_5_ValidatorRefusesStartupWithoutRealityFeeds(t *testing.T) {
	// Write a temporary 0600 ML-DSA-65 validator key file so mainnet is also tested
	// (mainnet unconditionally rejects ValidatorSeed labels).
	keyDir := t.TempDir()
	keyPath := filepath.Join(keyDir, "val.key")
	kp, err := ncrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte(fmt.Sprintf("%x\n", kp.Seed())), 0o600); err != nil {
		t.Fatal(err)
	}

	comm := []ValidatorPubEntry{
		{
			Address:     kp.Address.String(),
			PubKeyHex:   fmt.Sprintf("%x", kp.PublicKeyBytes()),
			VotingPower: 10_000_000_000,
		},
	}

	for _, mode := range []string{NetworkTestnet, NetworkMainnet} {
		t.Run(mode+"_validator_no_feeds_rejected", func(t *testing.T) {
			nd, err := NewDevnetNodeWithConfig(Config{
				Network:          mode,
				NodeID:           "p05-val-" + mode,
				GenesisCommittee: comm,
				DataDir:          t.TempDir(),
				ValidatorKeyFile: keyPath,
			})
			if nd != nil {
				_ = nd.Close()
			}
			if !errors.Is(err, ErrRealityFeedsRequired) {
				t.Fatalf("%s validator without RealityFeeds: err=%v, want ErrRealityFeedsRequired", mode, err)
			}
		})

		t.Run(mode+"_follower_no_feeds_allowed", func(t *testing.T) {
			nd, err := NewDevnetNodeWithConfig(Config{
				Network:          mode,
				NodeID:           "p05-follower-" + mode,
				GenesisCommittee: comm,
				DataDir:          t.TempDir(),
			})
			if err != nil {
				t.Fatalf("%s non-validator follower without feeds should boot cleanly: %v", mode, err)
			}
			_ = nd.Close()
		})
	}

	// Testnet validator WITH configured RealityFeeds & genesis-committed committee boots cleanly.
	genSpec, err := BuildFairLaunchGenesisWithCommittee(NetworkTestnet, "btc:950005:0000000000000000000000000000000000000000000000000000000000000005 | p05-testnet-anchor", 1770000000, comm)
	if err != nil {
		t.Fatal(err)
	}
	genesisPath := filepath.Join(t.TempDir(), "genesis.json")
	rawGen, err := json.MarshalIndent(genSpec, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(genesisPath, rawGen, 0o600); err != nil {
		t.Fatal(err)
	}
	tnVal, err := NewDevnetNodeWithConfig(Config{
		Network:                NetworkTestnet,
		NodeID:                 "p05-val-with-feeds",
		DataDir:                t.TempDir(),
		GenesisFile:            genesisPath,
		ValidatorKeyFile:       keyPath,
		InitValidatorSignState: true,
		RealityFeeds: map[string]string{
			"arxiv":  "https://export.arxiv.org/api/query",
			"github": "https://github.com/noegesis/noegesis/commits.atom",
		},
	})
	if err != nil {
		t.Fatalf("testnet validator with RealityFeeds should boot cleanly: %v", err)
	}
	_ = tnVal.Close()

	// Devnet validator without RealityFeeds boots cleanly for local dev/testing.
	dvVal, err := NewDevnetNodeWithConfig(Config{
		Network:                NetworkDevnet,
		NodeID:                 "p05-devnet-val",
		DataDir:                t.TempDir(),
		ValidatorSeed:          "p05-devnet-solo",
		BFTCommitteeSeeds:      []string{"p05-devnet-solo"},
		InitValidatorSignState: true,
	})
	if err != nil {
		t.Fatalf("devnet validator without RealityFeeds should boot cleanly: %v", err)
	}
	_ = dvVal.Close()
}
