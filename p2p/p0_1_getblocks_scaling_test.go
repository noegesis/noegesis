package p2p

import (
	"bytes"
	"encoding/gob"
	"net"
	"sort"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

func buildChainOfLength(t *testing.T, blocks int) *ledger.Chain {
	t.Helper()
	proposer := p2pSecKey(t, "getblocks-scaling-proposer")
	// Keep all blocks inside epoch 1 commit phase so chain setup stays fast and deterministic.
	sched := ledger.DefaultTestnetSchedule()
	sched.CommitBlocks = uint64(blocks + 100)
	chain, err := ledger.NewChain(
		sched,
		protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations()),
		proposer,
		map[ncrypto.Address]uint64{proposer.Address: 100 * protocol.NoetsPerNOE},
		testfixtures.NewGenesisUniformBrain(),
	)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= blocks; i++ {
		if _, err := chain.ProduceBlock(proposer, int64(1700000000+i*10)); err != nil {
			t.Fatalf("ProduceBlock(%d): %v", i, err)
		}
	}
	return chain
}

func measureGetBlocksFirstFrame(t *testing.T, node *PeerNode, fromHeight uint64, wantBlocks int) time.Duration {
	t.Helper()
	conn, err := net.DialTimeout("tcp", node.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := completeClientHello(conn, "scale-client"); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	if err := writeFrame(conn, MsgGetBlocks, GetBlocksMsg{FromHeight: fromHeight}); err != nil {
		t.Fatal(err)
	}

	var firstFrame time.Duration
	received := 0
	for received < wantBlocks {
		_ = conn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		mt, payload, err := readFrame(conn)
		if err != nil {
			t.Fatalf("readFrame after %d/%d blocks: %v", received, wantBlocks, err)
		}
		if mt == MsgBlock {
			if received == 0 {
				firstFrame = time.Since(start)
			}
			var wb WireBlock
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&wb); err != nil {
				t.Fatal(err)
			}
			received++
		}
	}
	return firstFrame
}

// TestP0_1_GetBlocksFirstFrameLatencyIndependentOfChainLength is the mandatory Round-6 P0 #1
// adversarial DoS regression test: scaling total chain length by 10x (150 -> 1,500 blocks)
// MUST keep GetBlocks first-frame latency and chainMu read-lock hold duration independent of
// chain length, eliminating the O(128 * chainLen) remote DoS vector.
func TestP0_1_GetBlocksFirstFrameLatencyIndependentOfChainLength(t *testing.T) {
	shortChain := buildChainOfLength(t, 150)
	longChain := buildChainOfLength(t, 1500)

	shortNode := NewPeerNode("scale-short", shortChain)
	if err := shortNode.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer shortNode.Close()

	longNode := NewPeerNode("scale-long", longChain)
	if err := longNode.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer longNode.Close()

	const samples = 5
	shortLat := make([]time.Duration, 0, samples)
	longLat := make([]time.Duration, 0, samples)

	// Warm up both nodes once so goroutine/TCP setup jitter doesn't skew first sample.
	_ = measureGetBlocksFirstFrame(t, shortNode, shortChain.Height()-MaxBlocksPerResponse+1, MaxBlocksPerResponse)
	_ = measureGetBlocksFirstFrame(t, longNode, longChain.Height()-MaxBlocksPerResponse+1, MaxBlocksPerResponse)

	for i := 0; i < samples; i++ {
		shortLat = append(shortLat, measureGetBlocksFirstFrame(t, shortNode, shortChain.Height()-MaxBlocksPerResponse+1, MaxBlocksPerResponse))
		longLat = append(longLat, measureGetBlocksFirstFrame(t, longNode, longChain.Height()-MaxBlocksPerResponse+1, MaxBlocksPerResponse))
	}

	sort.Slice(shortLat, func(i, j int) bool { return shortLat[i] < shortLat[j] })
	sort.Slice(longLat, func(i, j int) bool { return longLat[i] < longLat[j] })

	shortMed := shortLat[samples/2]
	longMed := longLat[samples/2]
	t.Logf("GetBlocks(128) median first-frame latency: 150-block chain=%v, 1500-block chain=%v (ratio=%.2fx)",
		shortMed, longMed, float64(longMed)/float64(max(shortMed, time.Microsecond)))

	// Previously, 1500-block chain cloned 128 * 1501 = 192,128 blocks under RLock (~seconds).
	// With BlockRange, both 150 and 1500 clone exactly 128 blocks (~a few ms even under -race).
	bound := shortMed * 4
	if bound < 50*time.Millisecond {
		bound = 50 * time.Millisecond
	}
	if longMed > bound {
		t.Fatalf("10x chain length regressed GetBlocks first-frame latency: short=%v long=%v (bound=%v)", shortMed, longMed, bound)
	}
	if longMed > 250*time.Millisecond {
		t.Fatalf("1500-block GetBlocks first-frame latency %v exceeds 250ms budget", longMed)
	}
}
