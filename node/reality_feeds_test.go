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
