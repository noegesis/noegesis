package node

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

type mockChainBlock struct {
	hash      string
	stateRoot string
}

type mockCompareNode struct {
	mu           sync.Mutex
	genesisHash  string
	protoVersion uint32
	blocks       []mockChainBlock // indexed by height 0..N
	height       uint64
	advanceBy    uint64 // height increment applied after first /api/status call
	statusCalls  int
	blockCalls   atomic.Int64
	nonGetSeen   atomic.Int64
	statusDelay  time.Duration
	rawStatus    string // if non-empty, returned verbatim for /api/status
	rawBlock     string // if non-empty, returned verbatim for /api/block
	redirectMax  int    // if > 0, redirect loop on /api/status
	srv          *httptest.Server
}

func makeMockHistory(tag string, maxH uint64) (string, []mockChainBlock) {
	gen := ncrypto.DomainHash("t4-gen", []byte(tag)).Hex()
	out := make([]mockChainBlock, maxH+1)
	for h := uint64(0); h <= maxH; h++ {
		bh := ncrypto.DomainHash("t4-bh-"+tag, []byte(fmt.Sprintf("%d", h))).Hex()
		sr := ncrypto.DomainHash("t4-sr-"+tag, []byte(fmt.Sprintf("%d", h))).Hex()
		out[h] = mockChainBlock{hash: bh, stateRoot: sr}
	}
	out[0].hash = gen
	return gen, out
}

func newMockCompareNode(t *testing.T, gen string, proto uint32, blocks []mockChainBlock, initH, advanceBy uint64) *mockCompareNode {
	t.Helper()
	blocksCopy := append([]mockChainBlock(nil), blocks...)
	m := &mockCompareNode{
		genesisHash:  gen,
		protoVersion: proto,
		blocks:       blocksCopy,
		height:       initH,
		advanceBy:    advanceBy,
	}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			m.nonGetSeen.Add(1)
		}
		m.mu.Lock()
		delay := m.statusDelay
		rawSt := m.rawStatus
		rawBlk := m.rawBlock
		redir := m.redirectMax
		m.mu.Unlock()

		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
		}

		switch r.URL.Path {
		case "/api/status":
			if redir > 0 {
				http.Redirect(w, r, "/api/status", http.StatusFound)
				return
			}
			if rawSt != "" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(rawSt))
				return
			}
			m.mu.Lock()
			m.statusCalls++
			if m.statusCalls >= 2 && m.advanceBy > 0 {
				nextH := m.height + m.advanceBy
				if int(nextH) >= len(m.blocks) {
					nextH = uint64(len(m.blocks) - 1)
				}
				m.height = nextH
				m.advanceBy = 0
			}
			h := m.height
			blk := m.blocks[h]
			genH := m.genesisHash
			pv := m.protoVersion
			m.mu.Unlock()

			_ = json.NewEncoder(w).Encode(map[string]any{
				"genesis_hash":     genH,
				"protocol_version": pv,
				"height":           h,
				"tip_hash":         blk.hash,
				"state_root":       blk.stateRoot,
			})
		case "/api/block":
			m.blockCalls.Add(1)
			if rawBlk != "" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(rawBlk))
				return
			}
			q := r.URL.Query().Get("height")
			h, err := strconv.ParseUint(q, 10, 64)
			if err != nil {
				http.Error(w, "bad height", http.StatusBadRequest)
				return
			}
			m.mu.Lock()
			curH := m.height
			if h > curH || int(h) >= len(m.blocks) {
				m.mu.Unlock()
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			blk := m.blocks[h]
			genH := m.genesisHash
			m.mu.Unlock()
			_ = json.NewEncoder(w).Encode(BlockCommitmentResponse{
				Height:      h,
				Hash:        blk.hash,
				StateRoot:   blk.stateRoot,
				GenesisHash: genH,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(m.srv.Close)
	return m
}

func TestT4_CompareNodes_NormalDifferentHeightsConsistent(t *testing.T) {
	gen, hist := makeMockHistory("ok", 20)
	n1 := newMockCompareNode(t, gen, 10, hist, 10, 2) // 10 -> 12
	n2 := newMockCompareNode(t, gen, 10, hist, 11, 2) // 11 -> 13 (lag=1 <= maxLag=2)

	rep, code := CompareNodes(context.Background(), CompareNodesConfig{
		NodeURLs:        []string{n1.srv.URL, n2.srv.URL},
		ObserveDuration: 30 * time.Millisecond,
		MaxLag:          2,
		RequestTimeout:  2 * time.Second,
	})
	if code != CompareExitOK {
		t.Fatalf("expected exit 0, got %d:\n%s", code, FormatCompareReport(rep))
	}
	if rep.CommonHeight == nil || *rep.CommonHeight != 12 {
		t.Fatalf("expected common_height=12, got %v", rep.CommonHeight)
	}
	if n1.nonGetSeen.Load() != 0 || n2.nonGetSeen.Load() != 0 {
		t.Fatal("compare-nodes must send GET requests only")
	}
}

func TestT4_CompareNodes_TamperedStateRootAndHashExit3(t *testing.T) {
	t.Run("TamperedStateRoot", func(t *testing.T) {
		gen, hist := makeMockHistory("sr", 20)
		n1 := newMockCompareNode(t, gen, 10, hist, 10, 2)
		tampered := append([]mockChainBlock(nil), hist...)
		tampered[12].stateRoot = ncrypto.DomainHash("evil-sr", []byte("12")).Hex()
		n2 := newMockCompareNode(t, gen, 10, tampered, 10, 2)

		rep, code := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, n2.srv.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  2 * time.Second,
		})
		if code != CompareExitDivergence {
			t.Fatalf("expected exit 3 (divergence), got %d:\n%s", code, FormatCompareReport(rep))
		}
		if !rep.Diverged || rep.EarliestDivergenceHeight == nil || *rep.EarliestDivergenceHeight != 12 {
			t.Fatalf("expected earliest_divergence_height=12, got %+v", rep.EarliestDivergenceHeight)
		}
		if len(rep.EarliestDivergenceValues) != 2 {
			t.Fatalf("expected 2 per-node values, got %d", len(rep.EarliestDivergenceValues))
		}
	})

	t.Run("TamperedBlockHash", func(t *testing.T) {
		gen, hist := makeMockHistory("bh", 20)
		n1 := newMockCompareNode(t, gen, 10, hist, 10, 2)
		tampered := append([]mockChainBlock(nil), hist...)
		tampered[12].hash = ncrypto.DomainHash("evil-bh", []byte("12")).Hex()
		n2 := newMockCompareNode(t, gen, 10, tampered, 10, 2)

		rep, code := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, n2.srv.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  2 * time.Second,
		})
		if code != CompareExitDivergence {
			t.Fatalf("expected exit 3 (divergence), got %d:\n%s", code, FormatCompareReport(rep))
		}
		if !rep.Diverged || rep.EarliestDivergenceHeight == nil || *rep.EarliestDivergenceHeight != 12 {
			t.Fatalf("expected earliest_divergence_height=12, got %+v", rep.EarliestDivergenceHeight)
		}
	})
}

func TestT4_CompareNodes_EarliestDivergenceBinarySearch(t *testing.T) {
	for _, forkAt := range []uint64{0, 1, 7, 15} {
		t.Run(fmt.Sprintf("ForkAt_%d", forkAt), func(t *testing.T) {
			gen, histA := makeMockHistory("bisect", 20)
			histB := append([]mockChainBlock(nil), histA...)
			for h := forkAt; h < uint64(len(histB)); h++ {
				histB[h].hash = ncrypto.DomainHash("forkB-h", []byte(fmt.Sprintf("%d", h))).Hex()
				histB[h].stateRoot = ncrypto.DomainHash("forkB-sr", []byte(fmt.Sprintf("%d", h))).Hex()
			}
			n1 := newMockCompareNode(t, gen, 10, histA, 13, 2) // final 15
			n2 := newMockCompareNode(t, gen, 10, histB, 14, 2) // final 16 (commonH=15)

			rep, code := CompareNodes(context.Background(), CompareNodesConfig{
				NodeURLs:        []string{n1.srv.URL, n2.srv.URL},
				ObserveDuration: 20 * time.Millisecond,
				MaxLag:          2,
				RequestTimeout:  2 * time.Second,
			})
			if code != CompareExitDivergence {
				t.Fatalf("forkAt=%d: expected exit 3, got %d:\n%s", forkAt, code, FormatCompareReport(rep))
			}
			if rep.EarliestDivergenceHeight == nil || *rep.EarliestDivergenceHeight != forkAt {
				t.Fatalf("forkAt=%d: got earliest_divergence_height=%v, want %d", forkAt, rep.EarliestDivergenceHeight, forkAt)
			}
			if len(rep.EarliestDivergenceValues) != 2 ||
				rep.EarliestDivergenceValues[0].Hash != histA[forkAt].hash ||
				rep.EarliestDivergenceValues[1].Hash != histB[forkAt].hash {
				t.Fatalf("forkAt=%d: per-node divergence values mismatch: %+v", forkAt, rep.EarliestDivergenceValues)
			}
		})
	}
}

func TestT4_CompareNodes_StallAndLagExit4(t *testing.T) {
	t.Run("AllNodesStalled", func(t *testing.T) {
		gen, hist := makeMockHistory("stall", 20)
		n1 := newMockCompareNode(t, gen, 10, hist, 10, 0) // stays 10
		n2 := newMockCompareNode(t, gen, 10, hist, 10, 0) // stays 10

		rep, code := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, n2.srv.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  2 * time.Second,
		})
		if code != CompareExitStallOrLag {
			t.Fatalf("expected exit 4 (stalled), got %d:\n%s", code, FormatCompareReport(rep))
		}
		if !rep.Stalled {
			t.Fatal("expected report.Stalled == true")
		}
	})

	t.Run("SingleNodeLaggingNamed", func(t *testing.T) {
		gen, hist := makeMockHistory("lag", 20)
		n1 := newMockCompareNode(t, gen, 10, hist, 12, 3) // 12 -> 15
		n2 := newMockCompareNode(t, gen, 10, hist, 10, 0) // stuck at 10 (lag 5 > maxLag 2)

		rep, code := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, n2.srv.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  2 * time.Second,
		})
		if code != CompareExitStallOrLag {
			t.Fatalf("expected exit 4 (lagging), got %d:\n%s", code, FormatCompareReport(rep))
		}
		if len(rep.LaggingNodes) != 1 || rep.LaggingNodes[0].URL != n2.srv.URL || rep.LaggingNodes[0].Lag != 5 {
			t.Fatalf("expected lagging node %s with lag=5, got %+v", n2.srv.URL, rep.LaggingNodes)
		}
		formatted := FormatCompareReport(rep)
		if !strings.Contains(formatted, n2.srv.URL) {
			t.Fatalf("formatted report must name lagging node %s:\n%s", n2.srv.URL, formatted)
		}
	})
}

func TestT4_CompareNodes_UnreachableTimeoutInvalidMissingFieldsExit5(t *testing.T) {
	gen, hist := makeMockHistory("unreach", 20)

	t.Run("UnreachableNode", func(t *testing.T) {
		n1 := newMockCompareNode(t, gen, 10, hist, 10, 2)
		n2 := newMockCompareNode(t, gen, 10, hist, 10, 2)
		n2.srv.Close() // closed listener -> connection refused

		rep, code := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, n2.srv.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  500 * time.Millisecond,
		})
		if code != CompareExitUnreachableOrInvalid {
			t.Fatalf("expected exit 5 (unreachable), got %d:\n%s", code, FormatCompareReport(rep))
		}
		if len(rep.UnreachableOrInvalid) == 0 {
			t.Fatal("expected UnreachableOrInvalid to be populated")
		}
	})

	t.Run("Timeout", func(t *testing.T) {
		n1 := newMockCompareNode(t, gen, 10, hist, 10, 2)
		n2 := newMockCompareNode(t, gen, 10, hist, 10, 2)
		n2.mu.Lock()
		n2.statusDelay = 400 * time.Millisecond
		n2.mu.Unlock()

		rep, code := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, n2.srv.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  60 * time.Millisecond,
		})
		if code != CompareExitUnreachableOrInvalid {
			t.Fatalf("expected exit 5 (timeout), got %d:\n%s", code, FormatCompareReport(rep))
		}
	})

	t.Run("MissingFieldsInStatus", func(t *testing.T) {
		n1 := newMockCompareNode(t, gen, 10, hist, 10, 2)
		n2 := newMockCompareNode(t, gen, 10, hist, 10, 2)
		n2.mu.Lock()
		// Missing height and state_root
		n2.rawStatus = fmt.Sprintf(`{"genesis_hash":%q,"protocol_version":10}`, gen)
		n2.mu.Unlock()

		rep, code := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, n2.srv.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  time.Second,
		})
		if code != CompareExitUnreachableOrInvalid {
			t.Fatalf("expected exit 5 (missing fields), got %d:\n%s", code, FormatCompareReport(rep))
		}
	})

	t.Run("InvalidJSON", func(t *testing.T) {
		n1 := newMockCompareNode(t, gen, 10, hist, 10, 2)
		n2 := newMockCompareNode(t, gen, 10, hist, 10, 2)
		n2.mu.Lock()
		n2.rawStatus = "{not-valid-json"
		n2.mu.Unlock()

		rep, code := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, n2.srv.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  time.Second,
		})
		if code != CompareExitUnreachableOrInvalid {
			t.Fatalf("expected exit 5 (invalid JSON), got %d:\n%s", code, FormatCompareReport(rep))
		}
	})

	t.Run("OversizeResponseAndRedirectCap", func(t *testing.T) {
		n1 := newMockCompareNode(t, gen, 10, hist, 10, 2)
		nBig := newMockCompareNode(t, gen, 10, hist, 10, 2)
		nBig.mu.Lock()
		nBig.rawStatus = strings.Repeat("A", MaxCompareStatusResponseBytes+64)
		nBig.mu.Unlock()
		_, codeBig := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, nBig.srv.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  time.Second,
		})
		if codeBig != CompareExitUnreachableOrInvalid {
			t.Fatalf("oversize response: expected exit 5, got %d", codeBig)
		}

		nRedir := newMockCompareNode(t, gen, 10, hist, 10, 2)
		nRedir.mu.Lock()
		nRedir.redirectMax = 10
		nRedir.mu.Unlock()
		_, codeRedir := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, nRedir.srv.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  time.Second,
		})
		if codeRedir != CompareExitUnreachableOrInvalid {
			t.Fatalf("redirect loop: expected exit 5, got %d", codeRedir)
		}
	})
}

func TestT4_CompareNodes_ConfigMismatchAbortsImmediatelyExit2(t *testing.T) {
	genA, histA := makeMockHistory("chain-A", 20)
	genB, histB := makeMockHistory("chain-B", 20)

	t.Run("GenesisMismatch", func(t *testing.T) {
		n1 := newMockCompareNode(t, genA, 10, histA, 10, 2)
		n2 := newMockCompareNode(t, genB, 10, histB, 10, 2)

		rep, code := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, n2.srv.URL},
			ObserveDuration: 5 * time.Second, // must abort immediately without waiting!
			MaxLag:          2,
			RequestTimeout:  time.Second,
		})
		if code != CompareExitUsageOrConfig {
			t.Fatalf("expected exit 2 (genesis mismatch), got %d:\n%s", code, FormatCompareReport(rep))
		}
		if n1.blockCalls.Load() != 0 || n2.blockCalls.Load() != 0 {
			t.Fatalf("must not query /api/block after genesis mismatch: n1=%d n2=%d", n1.blockCalls.Load(), n2.blockCalls.Load())
		}
	})

	t.Run("ProtocolVersionMismatch", func(t *testing.T) {
		n1 := newMockCompareNode(t, genA, 10, histA, 10, 2)
		n2 := newMockCompareNode(t, genA, 11, histA, 10, 2)

		rep, code := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, n2.srv.URL},
			ObserveDuration: 5 * time.Second,
			MaxLag:          2,
			RequestTimeout:  time.Second,
		})
		if code != CompareExitUsageOrConfig {
			t.Fatalf("expected exit 2 (protocol mismatch), got %d:\n%s", code, FormatCompareReport(rep))
		}
		if n1.blockCalls.Load() != 0 || n2.blockCalls.Load() != 0 {
			t.Fatalf("must not query /api/block after protocol mismatch")
		}
	})

	t.Run("DuplicateNodeURLRejected", func(t *testing.T) {
		n1 := newMockCompareNode(t, genA, 10, histA, 10, 2)
		_, code := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, n1.srv.URL + "/"},
			ObserveDuration: 5 * time.Second,
			MaxLag:          2,
			RequestTimeout:  time.Second,
		})
		if code != CompareExitUsageOrConfig {
			t.Fatalf("expected exit 2 for duplicate node URLs, got %d", code)
		}
	})
}

func TestT4_CompareNodes_SimultaneousIssuesPriority3Over5Over4(t *testing.T) {
	gen, histA := makeMockHistory("combo", 20)
	histB := append([]mockChainBlock(nil), histA...)
	for h := uint64(6); h < uint64(len(histB)); h++ {
		histB[h].stateRoot = ncrypto.DomainHash("combo-evil", []byte(fmt.Sprintf("%d", h))).Hex()
	}

	// 3 nodes: n1 & n2 diverge from h=6 AND are stalled; n3 is unreachable!
	// All 3 issues MUST be printed, and exit code MUST be 3 (priority 3 > 5 > 4).
	n1 := newMockCompareNode(t, gen, 10, histA, 10, 0)
	n2 := newMockCompareNode(t, gen, 10, histB, 10, 0)
	n3 := newMockCompareNode(t, gen, 10, histA, 10, 0)
	n3.srv.Close()

	rep, code := CompareNodes(context.Background(), CompareNodesConfig{
		NodeURLs:        []string{n1.srv.URL, n2.srv.URL, n3.srv.URL},
		ObserveDuration: 20 * time.Millisecond,
		MaxLag:          2,
		RequestTimeout:  500 * time.Millisecond,
	})
	if code != CompareExitDivergence {
		t.Fatalf("divergence + unreachable + stall MUST exit 3 (priority 3>5>4), got %d:\n%s", code, FormatCompareReport(rep))
	}
	if !rep.Diverged || len(rep.UnreachableOrInvalid) == 0 || !rep.Stalled {
		t.Fatalf("expected all 3 issues recorded (diverged=%v unreach=%d stalled=%v)", rep.Diverged, len(rep.UnreachableOrInvalid), rep.Stalled)
	}
	if rep.EarliestDivergenceHeight == nil || *rep.EarliestDivergenceHeight != 6 {
		t.Fatalf("expected earliest_divergence_height=6, got %v", rep.EarliestDivergenceHeight)
	}
	out := FormatCompareReport(rep)
	for _, want := range []string{"DIVERGENCE", "UNREACHABLE/INVALID", "STALLED"} {
		if !strings.Contains(out, want) {
			t.Fatalf("formatted report missing %q:\n%s", want, out)
		}
	}

	// Unreachable + stalled (no divergence) MUST report both and exit 5 (5 > 4).
	n4 := newMockCompareNode(t, gen, 10, histA, 10, 0)
	n5 := newMockCompareNode(t, gen, 10, histA, 10, 0)
	n5.srv.Close()
	rep2, code2 := CompareNodes(context.Background(), CompareNodesConfig{
		NodeURLs:        []string{n4.srv.URL, n5.srv.URL},
		ObserveDuration: 20 * time.Millisecond,
		MaxLag:          2,
		RequestTimeout:  500 * time.Millisecond,
	})
	if code2 != CompareExitUnreachableOrInvalid {
		t.Fatalf("unreachable + stalled MUST exit 5 (priority 5>4), got %d:\n%s", code2, FormatCompareReport(rep2))
	}
	if len(rep2.UnreachableOrInvalid) == 0 || !rep2.Stalled {
		t.Fatalf("expected both unreachable and stalled recorded: %+v", rep2)
	}
}
