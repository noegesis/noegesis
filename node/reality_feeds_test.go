package node

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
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

	sum, err := n1.TrainAndRunEpoch("Alice", "unigram", "")
	if err != nil {
		t.Fatalf("TrainAndRunEpoch on live feeds: %v", err)
	}
	if !sum.Ratcheted || sum.MintedNoets == 0 {
		t.Fatalf("expected breakthrough and minting on live Layer 1 feeds, got %+v", sum)
	}

	// 2. Inspect GET /api/exam/bundle?epoch=1 provenance
	rec := httptest.NewRecorder()
	n1.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/exam/bundle?epoch=1", nil))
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
	sum, err := nodeA.TrainAndRunEpoch("Alice", "unigram", "")
	if err != nil {
		t.Fatalf("nodeA TrainAndRunEpoch: %v", err)
	}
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
	// Verify consensus BlockHeader.ExamRoot anchoring:
	//  - Heights 0..5 ([0, H_exam]): zero ExamRoot (pre-exam causal boundary)
	//  - Heights 6..10 ([H_exam+1, H_final]): exact Layer 1 wantBundle.ExamRoot anchored in every header!
	for _, blk := range nodeC.Chain.Blocks {
		if blk.Header.Height <= 5 {
			if !blk.Header.ExamRoot.IsZero() {
				nodeC.mu.RUnlock()
				t.Fatalf("expected zero ExamRoot at height %d <= H_exam, got %s", blk.Header.Height, blk.Header.ExamRoot.Short())
			}
		} else if blk.Header.Height <= 10 {
			if blk.Header.ExamRoot != wantBundle.ExamRoot {
				nodeC.mu.RUnlock()
				t.Fatalf("height %d header ExamRoot=%s != Layer 1 bundle ExamRoot=%s",
					blk.Header.Height, blk.Header.ExamRoot.Short(), wantBundle.ExamRoot.Short())
			}
		}
	}
	nodeC.mu.RUnlock()

	// 4. Verify GET /api/exam/bundle?epoch=1 on late-joiner Node C returns the exact canonical ExamRoot
	rec := httptest.NewRecorder()
	nodeC.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/exam/bundle?epoch=1", nil))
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
