package node

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/noegesis/noegesis/miner"
)

func TestSynapsePulseLayer2FormalExamAndAxiom2Lock(t *testing.T) {
	dir := t.TempDir()
	n, err := NewDevnetNodeWithConfig(Config{
		DataDir: dir,
	})
	if err != nil {
		t.Fatalf("NewDevnetNodeWithConfig: %v", err)
	}
	defer n.Close()

	// 1. At genesis (height 0, before Epoch 1 H_exam): Layer 2 MUST be locked (Axiom 2).
	p0 := n.BuildSynapsePulse()
	if p0.FormalExam == nil {
		t.Fatalf("expected formal_exam object in SynapsePulse")
	}
	if avail, _ := p0.FormalExam["available"].(bool); avail {
		t.Fatalf("expected formal_exam available=false before H_exam")
	}
	if locked, _ := p0.FormalExam["active_epoch_locked"].(bool); !locked {
		t.Fatalf("expected active_epoch_locked=true before H_exam")
	}

	// Ensure privacy sanitization (zero host paths / data_dir leakage).
	raw0, err := json.Marshal(p0)
	if err != nil {
		t.Fatalf("marshal pulse: %v", err)
	}
	if strings.Contains(string(raw0), dir) {
		t.Fatalf("SynapsePulse leaked host DataDir")
	}

	// 2. Advance past Epoch 1 H_exam+1 (where ExamPayload is published on-chain): Layer 2 must unlock with 7 sample categories.
	_, _, hExam1, _, hFinal1 := n.Chain.Schedule().Bounds(1)
	if _, err := n.ProduceBlocks(int(hExam1 + 1)); err != nil {
		t.Fatalf("ProduceBlocks to H_exam+1: %v", err)
	}
	p1 := n.BuildSynapsePulse()
	if avail, _ := p1.FormalExam["available"].(bool); !avail {
		t.Fatalf("expected formal_exam available=true after H_exam, got %+v", p1.FormalExam)
	}
	if locked, _ := p1.FormalExam["active_epoch_locked"].(bool); locked {
		t.Fatalf("expected active_epoch_locked=false after H_exam")
	}
	rootHex, _ := p1.FormalExam["exam_root"].(string)
	if len(rootHex) != 64 {
		t.Fatalf("expected 64-hex exam_root, got %q", rootHex)
	}
	samples, ok := p1.FormalExam["sample_tasks"].([]miner.FormalTask)
	if !ok || len(samples) != 7 {
		t.Fatalf("expected 7 category sample_tasks, got %T len=%d", p1.FormalExam["sample_tasks"], len(samples))
	}

	// 3. Advance into Epoch 2 before Epoch 2 H_exam+1: active epoch locked, shows sealed Epoch 1.
	blocksToEp2 := int(hFinal1 - (hExam1 + 1) + 1)
	if _, err := n.ProduceBlocks(blocksToEp2); err != nil {
		t.Fatalf("ProduceBlocks into Epoch 2: %v", err)
	}
	p2 := n.BuildSynapsePulse()
	if avail, _ := p2.FormalExam["available"].(bool); !avail {
		t.Fatalf("expected fallback to sealed Epoch 1 formal exam while Epoch 2 is locked")
	}
	if locked, _ := p2.FormalExam["active_epoch_locked"].(bool); !locked {
		t.Fatalf("expected active_epoch_locked=true during Epoch 2 COMMIT stage")
	}
	if sealedEp, _ := p2.FormalExam["epoch"].(uint64); sealedEp != 1 {
		t.Fatalf("expected sealed epoch=1 fallback, got %v", p2.FormalExam["epoch"])
	}
}

// TestSynapseStreamEnforcesConcurrentCap verifies that /synapse/stream bounds
// active SSE connections and returns 429 Too Many Requests when saturated,
// then releases slots cleanly upon client disconnect.
func TestSynapseStreamEnforcesConcurrentCap(t *testing.T) {
	n, err := NewDevnetNode()
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	n.maxSSEClients = 2

	srv := httptest.NewServer(n.Handler())
	defer srv.Close()

	// Open 2 concurrent SSE streams (reaching the cap of 2).
	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	req1, _ := http.NewRequestWithContext(ctx1, http.MethodGet, srv.URL+"/synapse/stream", nil)
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil || resp1.StatusCode != http.StatusOK {
		t.Fatalf("stream 1 failed: err=%v status=%v", err, resp1)
	}
	defer resp1.Body.Close()

	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	req2, _ := http.NewRequestWithContext(ctx2, http.MethodGet, srv.URL+"/synapse/stream", nil)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("stream 2 failed: err=%v status=%v", err, resp2)
	}
	defer resp2.Body.Close()

	// 3rd concurrent stream MUST be rejected with 429 Too Many Requests.
	resp3, err := http.Get(srv.URL + "/synapse/stream")
	if err != nil {
		t.Fatalf("stream 3 request failed: %v", err)
	}
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 when SSE cap exceeded, got %d", resp3.StatusCode)
	}

	// Disconnect stream 1 and verify a new stream is admitted once the slot frees.
	cancel1()
	resp1.Body.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if n.sseClients.Load() < 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	ctx4, cancel4 := context.WithCancel(context.Background())
	defer cancel4()
	req4, _ := http.NewRequestWithContext(ctx4, http.MethodGet, srv.URL+"/synapse/stream", nil)
	resp4, err := http.DefaultClient.Do(req4)
	if err != nil || resp4.StatusCode != http.StatusOK {
		t.Fatalf("stream 4 after disconnect failed: err=%v status=%v", err, resp4)
	}
	resp4.Body.Close()
}
