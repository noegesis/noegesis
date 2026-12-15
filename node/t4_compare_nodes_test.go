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
			if rep.EarliestDivergenceExact == nil || !*rep.EarliestDivergenceExact || rep.EarliestDivergenceBound != nil {
				t.Fatalf("forkAt=%d: expected EarliestDivergenceExact=true and Bound=nil, got exact=%v bound=%v",
					forkAt, rep.EarliestDivergenceExact, rep.EarliestDivergenceBound)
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

	t.Run("OversizeValidJSONAndFiniteRedirectCap", func(t *testing.T) {
		// Valid JSON strictly exceeding MaxCompareStatusResponseBytes -> MUST exit 5.
		n1 := newMockCompareNode(t, gen, 10, hist, 10, 2)
		nBigSt := newMockCompareNode(t, gen, 10, hist, 10, 2)
		bigStatusJSON, err := json.Marshal(map[string]any{
			"genesis_hash":     gen,
			"protocol_version": 10,
			"height":           12,
			"tip_hash":         hist[12].hash,
			"state_root":       hist[12].stateRoot,
			"padding":          strings.Repeat("a", MaxCompareStatusResponseBytes+1024),
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(bigStatusJSON) <= MaxCompareStatusResponseBytes {
			t.Fatalf("expected valid status JSON > %d bytes, got %d", MaxCompareStatusResponseBytes, len(bigStatusJSON))
		}
		nBigSt.mu.Lock()
		nBigSt.rawStatus = string(bigStatusJSON)
		nBigSt.mu.Unlock()
		repBigSt, codeBigSt := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, nBigSt.srv.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  time.Second,
		})
		if codeBigSt != CompareExitUnreachableOrInvalid {
			t.Fatalf("oversize valid status JSON: expected exit 5, got %d:\n%s", codeBigSt, FormatCompareReport(repBigSt))
		}

		// Valid JSON strictly exceeding MaxCompareBlockResponseBytes -> MUST exit 5.
		nBigBlk := newMockCompareNode(t, gen, 10, hist, 10, 2)
		bigBlockJSON, err := json.Marshal(map[string]any{
			"height":       12,
			"hash":         hist[12].hash,
			"state_root":   hist[12].stateRoot,
			"genesis_hash": gen,
			"padding":      strings.Repeat("b", MaxCompareBlockResponseBytes+1024),
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(bigBlockJSON) <= MaxCompareBlockResponseBytes {
			t.Fatalf("expected valid block JSON > %d bytes, got %d", MaxCompareBlockResponseBytes, len(bigBlockJSON))
		}
		nBigBlk.mu.Lock()
		nBigBlk.rawBlock = string(bigBlockJSON)
		nBigBlk.mu.Unlock()
		repBigBlk, codeBigBlk := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, nBigBlk.srv.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  time.Second,
		})
		if codeBigBlk != CompareExitUnreachableOrInvalid {
			t.Fatalf("oversize valid block JSON: expected exit 5, got %d:\n%s", codeBigBlk, FormatCompareReport(repBigBlk))
		}

		// Finite redirects:
		//   - MaxCompareRedirects hops -> valid 200 on hop+1 MUST be rejected with exit 5
		//     AND actual requests received MUST be <= MaxCompareRedirects (never reaches final 200).
		//   - MaxCompareRedirects-1 hops -> valid 200 on hop+1 MUST succeed (exit 0).
		makeRedirectServer := func(hops int) (*httptest.Server, *atomic.Int64, *atomic.Int64) {
			var statusReqs atomic.Int64
			var reachedOK atomic.Int64
			var statusProbeCount atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/api/status":
					statusReqs.Add(1)
					hop, _ := strconv.Atoi(r.URL.Query().Get("hop"))
					if hop < hops {
						http.Redirect(w, r, fmt.Sprintf("/api/status?hop=%d", hop+1), http.StatusFound)
						return
					}
					reachedOK.Add(1)
					n := statusProbeCount.Add(1)
					h := uint64(10)
					if n >= 2 {
						h = 12
					}
					_ = json.NewEncoder(w).Encode(map[string]any{
						"genesis_hash":     gen,
						"protocol_version": 10,
						"height":           h,
						"tip_hash":         hist[h].hash,
						"state_root":       hist[h].stateRoot,
					})
				case r.URL.Path == "/api/block":
					h, _ := strconv.ParseUint(r.URL.Query().Get("height"), 10, 64)
					_ = json.NewEncoder(w).Encode(BlockCommitmentResponse{
						Height:      h,
						Hash:        hist[h].hash,
						StateRoot:   hist[h].stateRoot,
						GenesisHash: gen,
					})
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(srv.Close)
			return srv, &statusReqs, &reachedOK
		}

		// Exactly MaxCompareRedirects redirects (exceeds cap before final valid 200).
		overSrv, overReqs, overReached := makeRedirectServer(MaxCompareRedirects)
		nPeerOver := newMockCompareNode(t, gen, 10, hist, 10, 2)
		repOver, codeOver := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{nPeerOver.srv.URL, overSrv.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  time.Second,
		})
		if codeOver != CompareExitUnreachableOrInvalid {
			t.Fatalf("%d redirects: expected exit 5, got %d:\n%s", MaxCompareRedirects, codeOver, FormatCompareReport(repOver))
		}
		if overReached.Load() != 0 {
			t.Fatalf("%d redirects must stop before reaching final 200 response (reached=%d)", MaxCompareRedirects, overReached.Load())
		}
		// Two status probes (initial + final), each at most MaxCompareRedirects requests.
		if got := overReqs.Load(); got > int64(2*MaxCompareRedirects) {
			t.Fatalf("redirect cap exceeded request budget: got %d requests, want <= %d", got, 2*MaxCompareRedirects)
		}

		// MaxCompareRedirects-1 redirects -> allowed and reaches valid 200 -> exit 0.
		okSrv, _, okReached := makeRedirectServer(MaxCompareRedirects - 1)
		nPeerOK := newMockCompareNode(t, gen, 10, hist, 10, 2)
		repUnder, codeUnder := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{nPeerOK.srv.URL, okSrv.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  time.Second,
		})
		if codeUnder != CompareExitOK {
			t.Fatalf("%d redirects: expected exit 0, got %d:\n%s", MaxCompareRedirects-1, codeUnder, FormatCompareReport(repUnder))
		}
		if okReached.Load() != 2 {
			t.Fatalf("expected 2 successful status probes after %d redirects, got %d", MaxCompareRedirects-1, okReached.Load())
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

// TestT4_CompareNodes_SingleNodeStallAndHeightRegression guards Item I.1:
//   - A node whose height stays unchanged while max reachable height advances >= 2
//     blocks MUST exit 4 and list the node's URL, initial/final heights, and reason
//     in both text and JSON even when lag <= max-lag.
//   - When max reachable height advances by only 1 block, an unchanged node is NOT
//     flagged as stalled (avoids false positives from commit timing jitter).
//   - A node whose height regresses below its initial height MUST exit 4 and be listed.
func TestT4_CompareNodes_SingleNodeStallAndHeightRegression(t *testing.T) {
	gen, hist := makeMockHistory("single-stall", 20)

	t.Run("SingleNodeStalledWhenMaxAdvancesBy2WithinMaxLag", func(t *testing.T) {
		n1 := newMockCompareNode(t, gen, 10, hist, 10, 2) // 10 -> 12
		n2 := newMockCompareNode(t, gen, 10, hist, 10, 0) // 10 -> 10 (lag=2 == maxLag=2!)

		rep, code := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, n2.srv.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  time.Second,
		})
		if code != CompareExitStallOrLag {
			t.Fatalf("single stalled node (10->10 vs 10->12, maxLag=2) MUST exit 4, got %d:\n%s", code, FormatCompareReport(rep))
		}
		if len(rep.StalledNodes) != 1 || rep.StalledNodes[0].URL != n2.srv.URL ||
			rep.StalledNodes[0].InitialHeight != 10 || rep.StalledNodes[0].FinalHeight != 10 ||
			rep.StalledNodes[0].Reason == "" {
			t.Fatalf("unexpected StalledNodes: %+v", rep.StalledNodes)
		}
		txt := FormatCompareReport(rep)
		for _, want := range []string{"STALLED NODES", n2.srv.URL, "initial_height=10", "final_height=10"} {
			if !strings.Contains(txt, want) {
				t.Fatalf("text output missing %q:\n%s", want, txt)
			}
		}
		rawJSON, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{`"stalled_nodes"`, `"initial_height":10`, `"final_height":10`, `"reason":`} {
			if !strings.Contains(string(rawJSON), want) {
				t.Fatalf("JSON output missing %q: %s", want, string(rawJSON))
			}
		}
	})

	t.Run("MaxAdvancesBy1DoesNotFalsePositiveSingleStall", func(t *testing.T) {
		n1 := newMockCompareNode(t, gen, 10, hist, 10, 1) // 10 -> 11 (delta=1)
		n2 := newMockCompareNode(t, gen, 10, hist, 10, 0) // 10 -> 10 (lag=1 <= maxLag=2)

		rep, code := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, n2.srv.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  time.Second,
		})
		if code != CompareExitOK {
			t.Fatalf("maxHeightDelta==1 must not false-positive single-node stall; got exit %d:\n%s", code, FormatCompareReport(rep))
		}
		if len(rep.StalledNodes) != 0 {
			t.Fatalf("expected 0 StalledNodes for delta==1, got %+v", rep.StalledNodes)
		}
	})

	t.Run("HeightRegressionExits4AndNamesNode", func(t *testing.T) {
		n1 := newMockCompareNode(t, gen, 10, hist, 10, 1) // 10 -> 11
		var probes atomic.Int64
		regSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/status":
				h := uint64(10)
				if probes.Add(1) >= 2 {
					h = 9 // regressed!
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"genesis_hash":     gen,
					"protocol_version": 10,
					"height":           h,
					"tip_hash":         hist[h].hash,
					"state_root":       hist[h].stateRoot,
				})
			case "/api/block":
				h, _ := strconv.ParseUint(r.URL.Query().Get("height"), 10, 64)
				_ = json.NewEncoder(w).Encode(BlockCommitmentResponse{
					Height:      h,
					Hash:        hist[h].hash,
					StateRoot:   hist[h].stateRoot,
					GenesisHash: gen,
				})
			}
		}))
		defer regSrv.Close()

		rep, code := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, regSrv.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  time.Second,
		})
		if code != CompareExitStallOrLag {
			t.Fatalf("height regression (10->9) MUST exit 4, got %d:\n%s", code, FormatCompareReport(rep))
		}
		if len(rep.StalledNodes) != 1 || rep.StalledNodes[0].URL != regSrv.URL ||
			rep.StalledNodes[0].InitialHeight != 10 || rep.StalledNodes[0].FinalHeight != 9 ||
			!strings.Contains(rep.StalledNodes[0].Reason, "regressed") {
			t.Fatalf("unexpected StalledNodes on regression: %+v", rep.StalledNodes)
		}
	})
}

// TestT4_CompareNodes_ObserveVsMaxTotalAnd10MinCap guards Item I.3 & Item II.9:
//   - ObserveDuration >= effective MaxTotalDuration MUST return exit 2 BEFORE sending any HTTP request.
//   - MaxTotalDuration > 10m MUST be clamped to MaxCompareTotalDurationCap (10m).
func TestT4_CompareNodes_ObserveVsMaxTotalAnd10MinCap(t *testing.T) {
	gen, hist := makeMockHistory("total-cap", 20)

	t.Run("ObserveExceedsExplicitMaxTotalZeroRequestsExit2", func(t *testing.T) {
		var reqs atomic.Int64
		srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reqs.Add(1) }))
		defer srv1.Close()
		srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reqs.Add(1) }))
		defer srv2.Close()

		for _, tc := range []struct {
			name     string
			observe  time.Duration
			maxTotal time.Duration
		}{
			{"ObserveGreaterThanMaxTotal", 3 * time.Second, 1 * time.Second},
			{"ObserveEqualToMaxTotal", 3 * time.Second, 3 * time.Second},
			{"ObserveAt10MinHardCap", 10 * time.Minute, 0},
			{"ObserveExceeds10MinHardCapEvenWith20mMaxTotal", 11 * time.Minute, 20 * time.Minute},
		} {
			t.Run(tc.name, func(t *testing.T) {
				reqs.Store(0)
				ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
				defer cancel()
				rep, code := CompareNodes(ctx, CompareNodesConfig{
					NodeURLs:         []string{srv1.URL, srv2.URL},
					ObserveDuration:  tc.observe,
					MaxLag:           2,
					RequestTimeout:   100 * time.Millisecond,
					MaxTotalDuration: tc.maxTotal,
				})
				if code != CompareExitUsageOrConfig {
					t.Fatalf("%s: expected exit 2, got %d:\n%s", tc.name, code, FormatCompareReport(rep))
				}
				if reqs.Load() != 0 {
					t.Fatalf("%s: expected 0 HTTP requests before config validation error, got %d", tc.name, reqs.Load())
				}
			})
		}
	})

	t.Run("TenMinuteCapClampsLargeMaxTotalAndValidObserveSucceeds", func(t *testing.T) {
		if got := EffectiveCompareTotalDuration(20*time.Millisecond, 20*time.Minute); got != MaxCompareTotalDurationCap {
			t.Fatalf("EffectiveCompareTotalDuration(20ms, 20m) = %s, want %s", got, MaxCompareTotalDurationCap)
		}
		if got := EffectiveCompareTotalDuration(9*time.Minute+45*time.Second, 0); got != MaxCompareTotalDurationCap {
			t.Fatalf("EffectiveCompareTotalDuration(9m45s, 0) = %s, want %s", got, MaxCompareTotalDurationCap)
		}
		n1 := newMockCompareNode(t, gen, 10, hist, 10, 2)
		n2 := newMockCompareNode(t, gen, 10, hist, 10, 2)
		rep, code := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:         []string{n1.srv.URL, n2.srv.URL},
			ObserveDuration:  20 * time.Millisecond,
			MaxLag:           2,
			RequestTimeout:   time.Second,
			MaxTotalDuration: 2 * time.Second,
		})
		if code != CompareExitOK {
			t.Fatalf("valid observe < max-total expected exit 0, got %d:\n%s", code, FormatCompareReport(rep))
		}
	})
}

// TestT4_CompareNodes_OutputSafetyAndCredentialRedaction guards Item I.4:
//   - Embedded credentials in valid OR unparseable URLs MUST exit 2 and NEVER leak the password.
//   - Malicious remote HTTP error bodies containing ANSI clear-screen escapes, forged
//     "Agreement" lines, or long payloads MUST be escaped and bounded to <= 256 bytes.
func TestT4_CompareNodes_OutputSafetyAndCredentialRedaction(t *testing.T) {
	gen, hist := makeMockHistory("safety", 20)

	t.Run("AtSignRejectedEverywhereWithoutEchoOrRequests", func(t *testing.T) {
		var reqs atomic.Int64
		liveSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqs.Add(1)
			http.Error(w, "should never be called", http.StatusInternalServerError)
		}))
		defer liveSrv.Close()
		liveHost := strings.TrimPrefix(liveSrv.URL, "http://")

		const (
			usrTok  = "usrXQ97k"
			pwdPart = "pwA79m"
			pwdTail = "pwB83z"
		)
		cases := []struct {
			name    string
			badURL  string
			secrets []string
		}{
			{"PasswordWithSlash", "http://" + usrTok + ":" + pwdPart + "/" + pwdTail + "@" + liveHost, []string{usrTok, pwdPart, pwdTail}},
			{"PasswordWithHash", "http://" + usrTok + ":" + pwdPart + "#" + pwdTail + "@" + liveHost, []string{usrTok, pwdPart, pwdTail}},
			{"PasswordWithQuery", "http://" + usrTok + ":" + pwdPart + "?" + pwdTail + "@" + liveHost, []string{usrTok, pwdPart, pwdTail}},
			{"PasswordWithComma", "http://" + usrTok + ":" + pwdPart + "," + pwdTail + "@" + liveHost, []string{usrTok, pwdPart, pwdTail}},
			{"PasswordWithSpace", "http://" + usrTok + ":" + pwdPart + " " + pwdTail + "@" + liveHost, []string{usrTok, pwdPart, pwdTail}},
			{"PasswordWithBadPercent", "http://" + usrTok + ":" + pwdPart + "%zz" + pwdTail + "@" + liveHost, []string{usrTok, pwdPart, pwdTail}},
			{"PasswordWithMultipleAt", "http://" + usrTok + ":" + pwdPart + "@" + pwdTail + "@" + liveHost, []string{usrTok, pwdPart, pwdTail}},
			{"OrdinaryUserPass", "http://" + usrTok + ":" + pwdPart + pwdTail + "@" + liveHost, []string{usrTok, pwdPart, pwdTail}},
			{"UserOnly", "http://" + usrTok + "@" + liveHost, []string{usrTok}},
			{"AtSignInPathTargetingLiveServer", liveSrv.URL + "/" + pwdTail + "@127.0.0.1:2", []string{pwdTail, "127.0.0.1:2"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				reqs.Store(0)
				rep, code := CompareNodes(context.Background(), CompareNodesConfig{
					NodeURLs:        []string{liveSrv.URL, tc.badURL},
					ObserveDuration: 20 * time.Millisecond,
					MaxLag:          2,
					RequestTimeout:  time.Second,
				})
				if code != CompareExitUsageOrConfig {
					t.Fatalf("%s: expected exit 2, got %d:\n%s", tc.name, code, FormatCompareReport(rep))
				}
				if reqs.Load() != 0 {
					t.Fatalf("%s: expected 0 HTTP requests, got %d", tc.name, reqs.Load())
				}
				if !strings.Contains(rep.ConfigMismatch, "node URL #2") || !strings.Contains(rep.ConfigMismatch, "must not contain '@'") {
					t.Fatalf("%s: expected error to identify node URL #2 and '@' rejection, got %q", tc.name, rep.ConfigMismatch)
				}
				txt := FormatCompareReport(rep)
				rawJSON, err := json.Marshal(rep)
				if err != nil {
					t.Fatal(err)
				}
				combined := rep.ConfigMismatch + "\n" + txt + "\n" + string(rawJSON)
				for _, sec := range tc.secrets {
					if strings.Contains(combined, sec) {
						t.Fatalf("%s: leaked fragment %q in output:\n%s", tc.name, sec, combined)
					}
				}
			})
		}
	})

	t.Run("NonAtInvalidURLsReportIndexWithoutEcho", func(t *testing.T) {
		var reqs atomic.Int64
		liveSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqs.Add(1)
		}))
		defer liveSrv.Close()

		cases := []struct {
			name   string
			badURL string
			token  string
		}{
			{"MalformedPort", "http://127.0.0.1:badport_q9x", "badport_q9x"},
			{"WrongScheme", "ftp://internal_host_q9x.local:8090", "internal_host_q9x"},
			{"MissingHost", "http:///secret_path_q9x", "secret_path_q9x"},
			{"HasQuery", "http://127.0.0.1:8090?apikey=tok_q9x", "tok_q9x"},
			{"HasFragment", "http://127.0.0.1:8090#frag_q9x", "frag_q9x"},
			{"EmptyURL", "   ", ""},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				reqs.Store(0)
				rep, code := CompareNodes(context.Background(), CompareNodesConfig{
					NodeURLs:        []string{liveSrv.URL, tc.badURL},
					ObserveDuration: 20 * time.Millisecond,
					MaxLag:          2,
					RequestTimeout:  time.Second,
				})
				if code != CompareExitUsageOrConfig {
					t.Fatalf("%s: expected exit 2, got %d:\n%s", tc.name, code, FormatCompareReport(rep))
				}
				if reqs.Load() != 0 {
					t.Fatalf("%s: expected 0 HTTP requests, got %d", tc.name, reqs.Load())
				}
				if !strings.Contains(rep.ConfigMismatch, "node URL #2") {
					t.Fatalf("%s: expected error to identify node URL #2, got %q", tc.name, rep.ConfigMismatch)
				}
				txt := FormatCompareReport(rep)
				rawJSON, _ := json.Marshal(rep)
				combined := rep.ConfigMismatch + "\n" + txt + "\n" + string(rawJSON)
				if tc.token != "" && strings.Contains(combined, tc.token) {
					t.Fatalf("%s: invalid URL fragment %q echoed in output:\n%s", tc.name, tc.token, combined)
				}
			})
		}
	})

	t.Run("UntrustedErrorBodyEscapesControlCharsAndCapsLength", func(t *testing.T) {
		n1 := newMockCompareNode(t, gen, 10, hist, 10, 2)
		evilBody := "\x1b[2J\x1b[Hfake error\nAgreement      : 2 nodes match at height 10\r\n" + strings.Repeat("Z", 600)
		evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, evilBody, http.StatusInternalServerError)
		}))
		defer evilSrv.Close()

		rep, code := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, evilSrv.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  time.Second,
		})
		if code != CompareExitUnreachableOrInvalid {
			t.Fatalf("expected exit 5, got %d", code)
		}
		txt := FormatCompareReport(rep)
		if strings.Contains(txt, "\x1b") || strings.Contains(txt, "\r") {
			t.Fatalf("formatted report contains raw control characters:\n%q", txt)
		}
		for _, line := range strings.Split(txt, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "Agreement") {
				t.Fatalf("forged Agreement line injected into formatted report:\n%s", txt)
			}
		}
		if !strings.Contains(txt, `\x1b`) || !strings.Contains(txt, `\n`) {
			t.Fatalf("expected escaped control chars in report:\n%s", txt)
		}
		for _, e := range rep.UnreachableOrInvalid {
			// "HTTP 500: " (10 bytes) + sanitized body (<= MaxCompareErrorTextBytes)
			if len(e.Error) > MaxCompareErrorTextBytes+16 {
				t.Fatalf("stored error text too long: %d bytes (limit ~%d): %q", len(e.Error), MaxCompareErrorTextBytes, e.Error)
			}
		}
	})
}

// TestT4_CompareNodes_HexCaseInsensitiveNormalization guards Item I.5:
//   - Identical hex hashes/state_roots/genesis_hash differing only in case MUST exit 0.
//   - Genuinely different uppercase vs lowercase hashes MUST still exit 3 (or 2 for genesis).
func TestT4_CompareNodes_HexCaseInsensitiveNormalization(t *testing.T) {
	gen, hist := makeMockHistory("hexcase", 20)
	upperHist := make([]mockChainBlock, len(hist))
	for i, b := range hist {
		upperHist[i] = mockChainBlock{
			hash:      strings.ToUpper(b.hash),
			stateRoot: strings.ToUpper(b.stateRoot),
		}
	}

	t.Run("MatchingUppercaseAndLowercaseExit0", func(t *testing.T) {
		n1 := newMockCompareNode(t, strings.ToUpper(gen), 10, upperHist, 10, 2)
		n2 := newMockCompareNode(t, strings.ToLower(gen), 10, hist, 10, 2)

		rep, code := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, n2.srv.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  time.Second,
		})
		if code != CompareExitOK {
			t.Fatalf("matching hex with different case MUST exit 0, got %d:\n%s", code, FormatCompareReport(rep))
		}
	})

	t.Run("DifferentHashesWithUppercaseStillExit3", func(t *testing.T) {
		diffUpper := append([]mockChainBlock(nil), upperHist...)
		diffUpper[12].stateRoot = strings.ToUpper(ncrypto.DomainHash("evil-upper", []byte("12")).Hex())
		n1 := newMockCompareNode(t, strings.ToUpper(gen), 10, diffUpper, 10, 2)
		n2 := newMockCompareNode(t, strings.ToLower(gen), 10, hist, 10, 2)

		rep, code := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, n2.srv.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  time.Second,
		})
		if code != CompareExitDivergence {
			t.Fatalf("genuinely different uppercase state_root MUST exit 3, got %d:\n%s", code, FormatCompareReport(rep))
		}
	})
}

// TestT4_CompareNodes_BlockEndpointValidationGuards guards Items II.1, II.2, II.3:
//   - II.1: missing/invalid state_root or hash in /api/block (even when BOTH nodes omit it) -> exit 5.
//   - II.2: /api/block height != requested height, or genesis_hash != status genesis_hash -> exit 5.
//   - II.3: /api/block returns non-200 HTTP status with a valid JSON body -> exit 5.
func TestT4_CompareNodes_BlockEndpointValidationGuards(t *testing.T) {
	gen, hist := makeMockHistory("blk-guards", 20)

	t.Run("BothNodesMissingStateRootExits5Not0", func(t *testing.T) {
		n1 := newMockCompareNode(t, gen, 10, hist, 10, 2)
		n2 := newMockCompareNode(t, gen, 10, hist, 10, 2)
		bad := fmt.Sprintf(`{"height":12,"hash":%q,"genesis_hash":%q}`, hist[12].hash, gen)
		n1.mu.Lock()
		n1.rawBlock = bad
		n1.mu.Unlock()
		n2.mu.Lock()
		n2.rawBlock = bad
		n2.mu.Unlock()

		rep, code := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, n2.srv.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  time.Second,
		})
		if code != CompareExitUnreachableOrInvalid {
			t.Fatalf("both nodes missing state_root MUST exit 5, got %d:\n%s", code, FormatCompareReport(rep))
		}
	})

	t.Run("BothNodesMissingHashExits5Not0", func(t *testing.T) {
		n1 := newMockCompareNode(t, gen, 10, hist, 10, 2)
		n2 := newMockCompareNode(t, gen, 10, hist, 10, 2)
		bad := fmt.Sprintf(`{"height":12,"state_root":%q,"genesis_hash":%q}`, hist[12].stateRoot, gen)
		n1.mu.Lock()
		n1.rawBlock = bad
		n1.mu.Unlock()
		n2.mu.Lock()
		n2.rawBlock = bad
		n2.mu.Unlock()

		rep, code := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, n2.srv.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  time.Second,
		})
		if code != CompareExitUnreachableOrInvalid {
			t.Fatalf("both nodes missing hash MUST exit 5, got %d:\n%s", code, FormatCompareReport(rep))
		}
	})

	t.Run("InvalidStateRootOrHashExits5", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body string
		}{
			{"InvalidStateRoot", fmt.Sprintf(`{"height":12,"hash":%q,"state_root":"not-hex","genesis_hash":%q}`, hist[12].hash, gen)},
			{"InvalidHash", fmt.Sprintf(`{"height":12,"hash":"zzzz","state_root":%q,"genesis_hash":%q}`, hist[12].stateRoot, gen)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				n1 := newMockCompareNode(t, gen, 10, hist, 10, 2)
				n2 := newMockCompareNode(t, gen, 10, hist, 10, 2)
				n2.mu.Lock()
				n2.rawBlock = tc.body
				n2.mu.Unlock()
				rep, code := CompareNodes(context.Background(), CompareNodesConfig{
					NodeURLs:        []string{n1.srv.URL, n2.srv.URL},
					ObserveDuration: 20 * time.Millisecond,
					MaxLag:          2,
					RequestTimeout:  time.Second,
				})
				if code != CompareExitUnreachableOrInvalid {
					t.Fatalf("%s: expected exit 5, got %d:\n%s", tc.name, code, FormatCompareReport(rep))
				}
			})
		}
	})

	t.Run("BlockHeightMismatchExits5", func(t *testing.T) {
		n1 := newMockCompareNode(t, gen, 10, hist, 10, 2)
		n2 := newMockCompareNode(t, gen, 10, hist, 10, 2)
		// Requested height will be 12, return height 11 with matching hashes for height 12.
		n2.mu.Lock()
		n2.rawBlock = fmt.Sprintf(`{"height":11,"hash":%q,"state_root":%q,"genesis_hash":%q}`, hist[12].hash, hist[12].stateRoot, gen)
		n2.mu.Unlock()

		rep, code := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, n2.srv.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  time.Second,
		})
		if code != CompareExitUnreachableOrInvalid {
			t.Fatalf("block height mismatch MUST exit 5, got %d:\n%s", code, FormatCompareReport(rep))
		}
	})

	t.Run("BlockGenesisHashMismatchVsStatusExits5", func(t *testing.T) {
		otherGen := ncrypto.DomainHash("other-gen-block", []byte("x")).Hex()
		n1 := newMockCompareNode(t, gen, 10, hist, 10, 2)
		n2 := newMockCompareNode(t, gen, 10, hist, 10, 2)
		n2.mu.Lock()
		n2.rawBlock = fmt.Sprintf(`{"height":12,"hash":%q,"state_root":%q,"genesis_hash":%q}`, hist[12].hash, hist[12].stateRoot, otherGen)
		n2.mu.Unlock()

		rep, code := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, n2.srv.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  time.Second,
		})
		if code != CompareExitUnreachableOrInvalid {
			t.Fatalf("block genesis_hash != status genesis_hash MUST exit 5, got %d:\n%s", code, FormatCompareReport(rep))
		}
	})

	t.Run("Non200WithValidJSONBodyExits5", func(t *testing.T) {
		n1 := newMockCompareNode(t, gen, 10, hist, 10, 2)
		var probes atomic.Int64
		non200Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/status":
				h := uint64(10)
				if probes.Add(1) >= 2 {
					h = 12
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"genesis_hash":     gen,
					"protocol_version": 10,
					"height":           h,
					"tip_hash":         hist[h].hash,
					"state_root":       hist[h].stateRoot,
				})
			case "/api/block":
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(BlockCommitmentResponse{
					Height:      12,
					Hash:        hist[12].hash,
					StateRoot:   hist[12].stateRoot,
					GenesisHash: gen,
				})
			}
		}))
		defer non200Srv.Close()

		rep, code := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, non200Srv.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  time.Second,
		})
		if code != CompareExitUnreachableOrInvalid {
			t.Fatalf("non-200 /api/block with valid JSON MUST exit 5, got %d:\n%s", code, FormatCompareReport(rep))
		}
	})
}

// TestT4_CompareNodes_MidObserveChainSwitchExit2 guards Item II.6:
//   - Single node switching genesis_hash during observation -> exit 2.
//   - ALL nodes switching genesis_hash together during observation -> exit 2.
func TestT4_CompareNodes_MidObserveChainSwitchExit2(t *testing.T) {
	genA, histA := makeMockHistory("switch-A", 20)
	genB, histB := makeMockHistory("switch-B", 20)

	makeSwitchingServer := func(switchToGen string, switchHist []mockChainBlock) *httptest.Server {
		var probes atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/status":
				if probes.Add(1) == 1 {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"genesis_hash":     genA,
						"protocol_version": 10,
						"height":           10,
						"tip_hash":         histA[10].hash,
						"state_root":       histA[10].stateRoot,
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"genesis_hash":     switchToGen,
					"protocol_version": 10,
					"height":           12,
					"tip_hash":         switchHist[12].hash,
					"state_root":       switchHist[12].stateRoot,
				})
			case "/api/block":
				h, _ := strconv.ParseUint(r.URL.Query().Get("height"), 10, 64)
				_ = json.NewEncoder(w).Encode(BlockCommitmentResponse{
					Height:      h,
					Hash:        switchHist[h].hash,
					StateRoot:   switchHist[h].stateRoot,
					GenesisHash: switchToGen,
				})
			}
		}))
		t.Cleanup(srv.Close)
		return srv
	}

	t.Run("SingleNodeSwitchesChainMidObserve", func(t *testing.T) {
		n1 := newMockCompareNode(t, genA, 10, histA, 10, 2)
		n2 := makeSwitchingServer(genB, histB)

		rep, code := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, n2.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  time.Second,
		})
		if code != CompareExitUsageOrConfig {
			t.Fatalf("single node switching chain mid-observe MUST exit 2, got %d:\n%s", code, FormatCompareReport(rep))
		}
	})

	t.Run("AllNodesSwitchChainTogetherMidObserve", func(t *testing.T) {
		n1 := makeSwitchingServer(genB, histB)
		n2 := makeSwitchingServer(genB, histB)

		rep, code := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.URL, n2.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  time.Second,
		})
		if code != CompareExitUsageOrConfig {
			t.Fatalf("all nodes switching chain mid-observe MUST exit 2, got %d:\n%s", code, FormatCompareReport(rep))
		}
	})
}

// TestT4_CompareNodes_MidBisectNodeFailureReportsUndeterminedUpperBound guards Item II.7:
//   - 3 nodes diverge starting at height 2 (common height 15), with only node 3 diverging.
//   - When bisection probes mid=7, node 3 fails (HTTP 500) while nodes 1 & 2 agree.
//   - CompareNodes MUST stop bisecting immediately, NOT claim an exact earliest height,
//     report EarliestDivergenceExact=false and EarliestDivergenceBound=15 in JSON,
//     and clearly state in text that earliest divergence height is undetermined (at most 15).
func TestT4_CompareNodes_MidBisectNodeFailureReportsUndeterminedUpperBound(t *testing.T) {
	gen, histA := makeMockHistory("mid-bisect", 20)
	histEvil := append([]mockChainBlock(nil), histA...)
	for h := uint64(2); h < uint64(len(histEvil)); h++ {
		histEvil[h].hash = ncrypto.DomainHash("mid-bisect-evil", []byte(fmt.Sprintf("%d", h))).Hex()
		histEvil[h].stateRoot = ncrypto.DomainHash("mid-bisect-evil-sr", []byte(fmt.Sprintf("%d", h))).Hex()
	}

	n1 := newMockCompareNode(t, gen, 10, histA, 13, 2) // final 15
	n2 := newMockCompareNode(t, gen, 10, histA, 13, 2) // final 15
	var probes atomic.Int64
	n3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/status":
			h := uint64(13)
			if probes.Add(1) >= 2 {
				h = 15
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"genesis_hash":     gen,
				"protocol_version": 10,
				"height":           h,
				"tip_hash":         histEvil[h].hash,
				"state_root":       histEvil[h].stateRoot,
			})
		case "/api/block":
			h, _ := strconv.ParseUint(r.URL.Query().Get("height"), 10, 64)
			if h == 7 {
				http.Error(w, "transient error during bisect", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(BlockCommitmentResponse{
				Height:      h,
				Hash:        histEvil[h].hash,
				StateRoot:   histEvil[h].stateRoot,
				GenesisHash: gen,
			})
		}
	}))
	defer n3.Close()

	rep, code := CompareNodes(context.Background(), CompareNodesConfig{
		NodeURLs:        []string{n1.srv.URL, n2.srv.URL, n3.URL},
		ObserveDuration: 20 * time.Millisecond,
		MaxLag:          2,
		RequestTimeout:  time.Second,
	})
	if code != CompareExitDivergence {
		t.Fatalf("expected exit 3, got %d:\n%s", code, FormatCompareReport(rep))
	}
	if !rep.Diverged {
		t.Fatal("expected rep.Diverged == true")
	}
	if rep.EarliestDivergenceExact == nil || *rep.EarliestDivergenceExact {
		t.Fatalf("expected EarliestDivergenceExact == false on mid-bisect failure, got %v", rep.EarliestDivergenceExact)
	}
	if rep.EarliestDivergenceHeight != nil {
		t.Fatalf("expected EarliestDivergenceHeight == nil when undetermined, got %d", *rep.EarliestDivergenceHeight)
	}
	if rep.EarliestDivergenceBound == nil || *rep.EarliestDivergenceBound != 15 {
		t.Fatalf("expected EarliestDivergenceBound == 15, got %v", rep.EarliestDivergenceBound)
	}
	if len(rep.UnreachableOrInvalid) == 0 {
		t.Fatal("expected mid-bisect failure recorded in UnreachableOrInvalid")
	}
	txt := FormatCompareReport(rep)
	if !strings.Contains(txt, "undetermined") || !strings.Contains(txt, "at most height 15") {
		t.Fatalf("text output must report undetermined earliest height with upper bound 15:\n%s", txt)
	}
	rawJSON, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"earliest_divergence_exact":false`, `"earliest_divergence_upper_bound":15`} {
		if !strings.Contains(string(rawJSON), want) {
			t.Fatalf("JSON output missing %q: %s", want, string(rawJSON))
		}
	}
	if strings.Contains(string(rawJSON), `"earliest_divergence_height"`) {
		t.Fatalf("JSON output must omit earliest_divergence_height when undetermined: %s", string(rawJSON))
	}
}

// TestT4_CompareNodes_MaxLagBoundaryExactVsPlusOne guards Item II.8:
//   - lag == MaxLag -> exit 0 (both nodes advancing)
//   - lag == MaxLag + 1 -> exit 4 naming lagging node
func TestT4_CompareNodes_MaxLagBoundaryExactVsPlusOne(t *testing.T) {
	gen, hist := makeMockHistory("lag-boundary", 20)

	t.Run("LagExactlyEqualToMaxLagExits0", func(t *testing.T) {
		n1 := newMockCompareNode(t, gen, 10, hist, 12, 2) // 12 -> 14
		n2 := newMockCompareNode(t, gen, 10, hist, 10, 2) // 10 -> 12 (lag = 2 == maxLag)

		rep, code := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, n2.srv.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  time.Second,
		})
		if code != CompareExitOK {
			t.Fatalf("lag == MaxLag (2) MUST exit 0, got %d:\n%s", code, FormatCompareReport(rep))
		}
		if len(rep.LaggingNodes) != 0 {
			t.Fatalf("expected 0 LaggingNodes when lag==MaxLag, got %+v", rep.LaggingNodes)
		}
	})

	t.Run("LagOneAboveMaxLagExits4", func(t *testing.T) {
		n1 := newMockCompareNode(t, gen, 10, hist, 13, 2) // 13 -> 15
		n2 := newMockCompareNode(t, gen, 10, hist, 10, 2) // 10 -> 12 (lag = 3 == maxLag + 1)

		rep, code := CompareNodes(context.Background(), CompareNodesConfig{
			NodeURLs:        []string{n1.srv.URL, n2.srv.URL},
			ObserveDuration: 20 * time.Millisecond,
			MaxLag:          2,
			RequestTimeout:  time.Second,
		})
		if code != CompareExitStallOrLag {
			t.Fatalf("lag == MaxLag+1 (3) MUST exit 4, got %d:\n%s", code, FormatCompareReport(rep))
		}
		if len(rep.LaggingNodes) != 1 || rep.LaggingNodes[0].URL != n2.srv.URL || rep.LaggingNodes[0].Lag != 3 {
			t.Fatalf("expected lagging node %s with lag=3, got %+v", n2.srv.URL, rep.LaggingNodes)
		}
	})
}
