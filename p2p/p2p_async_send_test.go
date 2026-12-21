package p2p

import (
	"bytes"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

func newListeningPeerNode(t *testing.T, id string, ch *ledger.Chain, configure func(*PeerNode)) *PeerNode {
	t.Helper()
	n := NewPeerNode(id, ch)
	if configure != nil {
		configure(n)
	}
	if err := n.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("Start(%s): %v", id, err)
	}
	return n
}

type largeHistoryCacheKey struct {
	numBlocks   int
	txsPerBlock int
}

type largeHistoryCacheEntry struct {
	chain    *ledger.Chain
	proposer *ncrypto.KeyPair
	alloc    map[ncrypto.Address]uint64
	blocks   []*ledger.Block
}

var (
	largeHistoryCacheMu sync.Mutex
	largeHistoryCache   = make(map[largeHistoryCacheKey]*largeHistoryCacheEntry)
)

// buildLargeValidHistory builds numBlocks real signed blocks each containing
// txsPerBlock valid signed transfers (~5.4 KiB/tx) distributed across multiple
// senders (staying within the 64-tx per-sender mempool limit) so full-history
// replies comfortably exceed OS loopback TCP socket buffers. The immutable
// baseline chain is cached per (numBlocks, txsPerBlock) and isolated per caller
// via CloneForProposal so -count=5 stress runs do not re-sign thousands of
// identical ML-DSA-65 transactions.
func buildLargeValidHistory(t *testing.T, numBlocks, txsPerBlock int) (*ledger.Chain, *ncrypto.KeyPair, map[ncrypto.Address]uint64, []*ledger.Block) {
	t.Helper()
	key := largeHistoryCacheKey{numBlocks: numBlocks, txsPerBlock: txsPerBlock}
	largeHistoryCacheMu.Lock()
	entry := largeHistoryCache[key]
	if entry == nil {
		proposer := p2pSecKey(t, "async-send-proposer")
		recv := p2pSecKey(t, "async-send-recv")

		numSenders := (txsPerBlock + 63) / 64
		if numSenders < 1 {
			numSenders = 1
		}
		senders := make([]*ncrypto.KeyPair, numSenders)
		nonces := make([]uint64, numSenders)
		alloc := make(map[ncrypto.Address]uint64, numSenders)
		for i := 0; i < numSenders; i++ {
			kp := p2pSecKey(t, "async-send-sender-"+string(rune('a'+i)))
			senders[i] = kp
			alloc[kp.Address] = 100_000_000_000
		}
		ch, err := ledger.NewChain(ledger.DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), proposer, alloc, testfixtures.NewBigramBrain())
		if err != nil {
			largeHistoryCacheMu.Unlock()
			t.Fatalf("NewChain: %v", err)
		}

		blocks := make([]*ledger.Block, 0, numBlocks)
		ts := ch.Tip().Header.TimestampUnix
		for h := 1; h <= numBlocks; h++ {
			for i := 0; i < txsPerBlock; i++ {
				si := i % numSenders
				tx, err := ledger.NewTransferTx(senders[si], recv.Address, 1, ledger.DefaultMinMempoolFeeNoets, nonces[si])
				if err != nil {
					largeHistoryCacheMu.Unlock()
					t.Fatalf("NewTransferTx(h=%d,i=%d): %v", h, i, err)
				}
				nonces[si]++
				if err := ch.SubmitTx(tx); err != nil {
					largeHistoryCacheMu.Unlock()
					t.Fatalf("SubmitTx(h=%d,i=%d): %v", h, i, err)
				}
			}
			ts += 10
			blk, err := ch.ProduceBlock(proposer, ts)
			if err != nil {
				largeHistoryCacheMu.Unlock()
				t.Fatalf("ProduceBlock(h=%d): %v", h, err)
			}
			blocks = append(blocks, blk)
		}
		entry = &largeHistoryCacheEntry{
			chain:    ch,
			proposer: proposer,
			alloc:    alloc,
			blocks:   blocks,
		}
		largeHistoryCache[key] = entry
	}
	largeHistoryCacheMu.Unlock()

	allocCopy := make(map[ncrypto.Address]uint64, len(entry.alloc))
	for k, v := range entry.alloc {
		allocCopy[k] = v
	}
	blocksCopy := make([]*ledger.Block, len(entry.blocks))
	for i, b := range entry.blocks {
		blocksCopy[i] = b.Clone()
	}
	return entry.chain.CloneForProposal(), entry.proposer, allocCopy, blocksCopy
}

func cloneHistoryChain(t *testing.T, proposer *ncrypto.KeyPair, alloc map[ncrypto.Address]uint64, blocks []*ledger.Block) *ledger.Chain {
	t.Helper()
	allocCopy := make(map[ncrypto.Address]uint64, len(alloc))
	for k, v := range alloc {
		allocCopy[k] = v
	}
	ch, err := ledger.NewChain(ledger.DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), proposer, allocCopy, testfixtures.NewBigramBrain())
	if err != nil {
		t.Fatalf("NewChain clone: %v", err)
	}
	for _, blk := range blocks {
		if err := ch.ApplyBlock(blk); err != nil {
			t.Fatalf("ApplyBlock clone h=%d: %v", blk.Header.Height, err)
		}
	}
	return ch
}

// TestP2PAsyncSend_MutualHistorySync20x verifies Defect A: two PeerNodes
// simultaneously requesting each other's entire multi-MiB block history 20
// times never deadlock in readLoop, keep their TCP connection alive with zero
// penalties/bans, and deliver every block completely on both sides.
func TestP2PAsyncSend_MutualHistorySync20x(t *testing.T) {
	runP2PAsyncSend_MutualHistorySync20x(t, false)
}

func runP2PAsyncSend_MutualHistorySync20x(t *testing.T, v11 bool) {
	const (
		numBlocks   = 12
		txsPerBlock = 96 // ~520 KiB/block => ~6.2 MiB per full history (~12.4 MiB bidirectional)
		rounds      = 20
	)
	chainA, propKP, alloc, _ := buildLargeValidHistory(t, numBlocks, txsPerBlock)
	chainB := chainA.CloneForProposal()

	recA := make(chan uint64, rounds*numBlocks*2)
	recB := make(chan uint64, rounds*numBlocks*2)

	// Keep production DefaultWriteTimeout (15s) so fresh node C is not
	// prematurely dropped while CPU-bound verifying 12 blocks under -race on
	// 2-vCPU CI runners; any synchronous mutual-write deadlock still fails on
	// round 1 at maxBlockProgressGap (3s) and Close() unblocks immediately.
	nodeA := listenMode19(t, v11, "mutual-A", chainA, func(n *PeerNode) {
		n.onBlockDecodedForTest = func(h uint64) { recA <- h }
	})
	defer nodeA.Close()
	nodeB := listenMode19(t, v11, "mutual-B", chainB, func(n *PeerNode) {
		n.onBlockDecodedForTest = func(h uint64) { recB <- h }
	})
	defer nodeB.Close()

	if err := nodeA.Connect(nodeB.Addr()); err != nil {
		t.Fatalf("A.Connect(B): %v", err)
	}

	waitHandshake := func(n *PeerNode) *peerConn {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if pcs := n.connectedPeers(nil); len(pcs) == 1 {
				return pcs[0]
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("peer %s did not complete handshake", n.ID)
		return nil
	}
	pcAtoB := waitHandshake(nodeA)
	pcBtoA := waitHandshake(nodeB)
	origConnIDA := pcAtoB.connID
	origConnIDB := pcBtoA.connID

	// Progress-based stall detection plus a per-round total cap:
	//   - maxBlockProgressGap (3s): fail fast if either side receives zero new
	//     block heights for 3s. Decoding a single ~520 KiB WireBlock under -race
	//     on 2-vCPU darwin/amd64 takes ~100-250ms, so 3s gives >12x headroom for
	//     per-block GC/scheduler jitter while staying strictly below
	//     DefaultSendStallTimeout (5s) and DefaultWriteTimeout (15s). A
	//     synchronous mutual-write deadlock in readLoop stops reading completely
	//     (0 blocks decoded) and fails here at 3s.
	//   - maxRoundTotal (10s): upper bound for a full 12-block bidirectional
	//     round (~12.4 MiB encoded/transferred/decoded). Gives >6x headroom over
	//     observed slow -race CI rounds (~1.6-2.1s) while staying below
	//     DefaultWriteTimeout (15s) and keeping 20 rounds within CI budgets.
	const (
		maxBlockProgressGap = 3 * time.Second
		maxRoundTotal       = 10 * time.Second
	)
	var lastReqAt time.Time

	for r := 1; r <= rounds; r++ {
		// Respect production allowGetBlocks token bucket (burst=8, refill=4/s)
		// without weakening rate-limiting on PeerNode.
		if r > DefaultGetBlocksBurst {
			if wait := 260*time.Millisecond - time.Since(lastReqAt); wait > 0 {
				time.Sleep(wait)
			}
		}
		roundStart := time.Now()
		lastReqAt = roundStart

		// Fire both MsgGetBlocks simultaneously from two goroutines to
		// maximize bidirectional write overlap.
		var wg sync.WaitGroup
		var errA, errB error
		wg.Add(2)
		go func() {
			defer wg.Done()
			errA = pcAtoB.send(MsgGetBlocks, GetBlocksMsg{FromHeight: 1})
		}()
		go func() {
			defer wg.Done()
			errB = pcBtoA.send(MsgGetBlocks, GetBlocksMsg{FromHeight: 1})
		}()
		wg.Wait()
		if errA != nil || errB != nil {
			t.Fatalf("round %d: MsgGetBlocks send failed (A=%v, B=%v)", r, errA, errB)
		}

		collectAll := func(side string, ch <-chan uint64) error {
			seen := make(map[uint64]bool, numBlocks)
			lastProgress := roundStart
			stallTimer := time.NewTimer(maxBlockProgressGap)
			defer stallTimer.Stop()
			roundTimer := time.NewTimer(maxRoundTotal)
			defer roundTimer.Stop()
			for len(seen) < numBlocks {
				select {
				case h := <-ch:
					if !seen[h] {
						seen[h] = true
						lastProgress = time.Now()
						if !stallTimer.Stop() {
							select {
							case <-stallTimer.C:
							default:
							}
						}
						stallTimer.Reset(maxBlockProgressGap)
					}
				case <-stallTimer.C:
					return fmt.Errorf("round %d: side %s stalled with zero new blocks for %v (elapsed=%v, received %d/%d blocks, peersA=%d peersB=%d, queuedA=%d queuedB=%d)",
						r, side, time.Since(lastProgress), time.Since(roundStart), len(seen), numBlocks, nodeA.PeerCount(), nodeB.PeerCount(), pcAtoB.queuedBytes(), pcBtoA.queuedBytes())
				case <-roundTimer.C:
					return fmt.Errorf("round %d: side %s exceeded max round total %v (elapsed=%v, sinceLastBlock=%v, received %d/%d blocks, peersA=%d peersB=%d, queuedA=%d queuedB=%d)",
						r, side, maxRoundTotal, time.Since(roundStart), time.Since(lastProgress), len(seen), numBlocks, nodeA.PeerCount(), nodeB.PeerCount(), pcAtoB.queuedBytes(), pcBtoA.queuedBytes())
				}
			}
			for h := uint64(1); h <= numBlocks; h++ {
				if !seen[h] {
					return fmt.Errorf("round %d: side %s missing block height %d", r, side, h)
				}
			}
			return nil
		}

		var cwg sync.WaitGroup
		var collectErrA, collectErrB error
		cwg.Add(2)
		go func() {
			defer cwg.Done()
			collectErrA = collectAll("A", recA)
		}()
		go func() {
			defer cwg.Done()
			collectErrB = collectAll("B", recB)
		}()
		cwg.Wait()
		if collectErrA != nil {
			t.Fatal(collectErrA)
		}
		if collectErrB != nil {
			t.Fatal(collectErrB)
		}

		if elapsed := time.Since(roundStart); elapsed > maxRoundTotal {
			t.Fatalf("round %d exceeded max round total: %v > %v", r, elapsed, maxRoundTotal)
		}
		// Verify the exact same TCP connection stayed alive with zero penalties/bans.
		pcsA := nodeA.connectedPeers(nil)
		pcsB := nodeB.connectedPeers(nil)
		if len(pcsA) != 1 || pcsA[0].connID != origConnIDA {
			t.Fatalf("round %d: A connection dropped or replaced (len=%d)", r, len(pcsA))
		}
		if len(pcsB) != 1 || pcsB[0].connID != origConnIDB {
			t.Fatalf("round %d: B connection dropped or replaced (len=%d)", r, len(pcsB))
		}
		if nodeA.BannedCount() != 0 || nodeB.BannedCount() != 0 {
			t.Fatalf("round %d: unexpected ban (A=%d B=%d)", r, nodeA.BannedCount(), nodeB.BannedCount())
		}
	}

	// Also verify a fresh zero-height node catches up to full height 12 cleanly.
	chainC := cloneHistoryChain(t, propKP, alloc, nil)
	nodeC := listenMode19(t, v11, "mutual-C", chainC, nil)
	defer nodeC.Close()
	if err := nodeC.Connect(nodeA.Addr()); err != nil {
		t.Fatalf("C.Connect(A): %v", err)
	}
	// Fresh sync also verifies and applies each block. Bound stalls separately
	// from the total so a slow, steadily advancing node can finish.
	nodeA.chainMu.RLock()
	wantTip := nodeA.Chain.TipHash()
	nodeA.chainMu.RUnlock()
	start := time.Now()
	lastProgress := start
	var lastHeight uint64
	for {
		nodeC.chainMu.RLock()
		h, tip := nodeC.Chain.Height(), nodeC.Chain.TipHash()
		nodeC.chainMu.RUnlock()
		now := time.Now()
		if elapsed := now.Sub(start); elapsed >= 60*time.Second {
			t.Fatalf("fresh node C exceeded total limit at height %d/%d, elapsed %s, last progress %s ago", h, numBlocks, elapsed, now.Sub(lastProgress))
		}
		if h == numBlocks {
			if tip != wantTip {
				t.Fatalf("fresh node C at height %d: tip=%v, want %v", h, tip, wantTip)
			}
			return
		}
		if h > lastHeight {
			lastHeight, lastProgress = h, now
		}
		if gap := now.Sub(lastProgress); gap >= 10*time.Second {
			t.Fatalf("fresh node C stalled at height %d/%d, no progress for %s, elapsed %s", h, numBlocks, gap, now.Sub(start))
		}
		time.Sleep(15 * time.Millisecond)
	}
}

// halfFrameTimeoutConn wraps an in-memory net.Conn. Once armed via armNextWrite
// (or immediately if armedAtStart=true), the very next Write accepts half of
// the frame and returns os.ErrDeadlineExceeded (simulating a mid-frame write
// timeout like 19444/20850 bytes). It tracks every subsequent Write call and
// whether Close was invoked.
type halfFrameTimeoutConn struct {
	net.Conn

	mu                sync.Mutex
	armed             bool
	timedOut          bool
	writesAfterTO     int
	bytesAfterTO      int
	closed            bool
	timeoutTriggeredC chan struct{}
	closedC           chan struct{}
}

func newHalfFrameTimeoutConn(base net.Conn, armedAtStart bool) *halfFrameTimeoutConn {
	return &halfFrameTimeoutConn{
		Conn:              base,
		armed:             armedAtStart,
		timeoutTriggeredC: make(chan struct{}),
		closedC:           make(chan struct{}),
	}
}

func (c *halfFrameTimeoutConn) armNextWrite() {
	c.mu.Lock()
	c.armed = true
	c.mu.Unlock()
}

func (c *halfFrameTimeoutConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.timedOut {
		c.writesAfterTO++
		c.bytesAfterTO += len(p)
		closed := c.closed
		c.mu.Unlock()
		if closed {
			return 0, net.ErrClosed
		}
		return len(p), nil
	}
	if c.armed {
		c.timedOut = true
		half := len(p) / 2
		if half == 0 && len(p) > 0 {
			half = 1
		}
		close(c.timeoutTriggeredC)
		c.mu.Unlock()
		// Simulate partial frame flushed to kernel before write deadline hit.
		return half, os.ErrDeadlineExceeded
	}
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *halfFrameTimeoutConn) Close() error {
	c.mu.Lock()
	first := !c.closed
	c.closed = true
	if first {
		close(c.closedC)
	}
	c.mu.Unlock()
	return c.Conn.Close()
}

func (c *halfFrameTimeoutConn) stats() (closed bool, writesAfter int, bytesAfter int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed, c.writesAfterTO, c.bytesAfterTO
}

// TestP2PAsyncSend_HalfFrameWriteTimeoutClosesConnAndStopsWrites verifies
// Defect B: when a frame write times out mid-frame, the connection is closed
// immediately, zero subsequent frames/bytes are written to it, and the peer is
// neither penalized nor banned.
func TestP2PAsyncSend_HalfFrameWriteTimeoutClosesConnAndStopsWrites(t *testing.T) {
	runP2PAsyncSend_HalfFrameWriteTimeoutClosesConnAndStopsWrites(t, false)
}

func runP2PAsyncSend_HalfFrameWriteTimeoutClosesConnAndStopsWrites(t *testing.T, v11 bool) {
	t.Run("AsyncWriteLoop", func(t *testing.T) {
		ch, _, _, blocks := buildLargeValidHistory(t, 1, 8)
		node := listenMode19(t, v11, "half-to-server", ch, func(n *PeerNode) {
			n.WriteTimeout = 200 * time.Millisecond
		})
		defer node.Close()

		serverSide, clientSide := net.Pipe()
		defer clientSide.Close()
		halfConn := newHalfFrameTimeoutConn(serverSide, false)

		// Drain server's MsgHello + post-handshake control frames on clientSide
		// and reply with valid MsgHello.
		handshakeDone := make(chan error, 1)
		postHelloDrained := make(chan struct{})
		var cfg HandshakeConfigV11
		if v11 {
			cfg = config19(node, p2pKey(t, "honest-peer"))
		}
		go func() {
			var session *peerSession
			if v11 {
				s, err := HandshakeInitiatorV11(clientSide, cfg)
				if err != nil {
					handshakeDone <- err
					return
				}
				session = &peerSession{s}
			} else {
				msgType, payload, err := readFrame(clientSide)
				if err != nil {
					handshakeDone <- err
					return
				}
				if msgType != MsgHello {
					handshakeDone <- errors.New("expected MsgHello")
					return
				}
				var srvHello HelloMsg
				if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&srvHello); err != nil {
					handshakeDone <- err
					return
				}
				cliHello := HelloMsg{
					PeerID:          "honest-peer",
					NetworkID:       srvHello.NetworkID,
					ProtocolVersion: CurrentProtocolVersion,
					MinPeerVersion:  DefaultMinPeerVersion,
					ClientVersion:   CurrentClientVersion,
					PolicyHash:      srvHello.PolicyHash,
					GenesisHash:     srvHello.GenesisHash,
					Height:          srvHello.Height,
				}
				if err := writeFrame(clientSide, MsgHello, cliHello); err != nil {
					handshakeDone <- err
					return
				}
			}
			handshakeDone <- nil
			// Drain server's immediate MsgGetPeers and MsgGetExamBundle so the
			// next write is our test MsgBlock.
			for i := 0; i < 2; i++ {
				if _, _, err := session.clientRead(clientSide); err != nil {
					break
				}
			}
			close(postHelloDrained)
			_, _ = io.Copy(io.Discard, clientSide)
		}()

		if !node.attachConn(halfConn, "", true) {
			t.Fatal("attachConn returned false")
		}
		if err := <-handshakeDone; err != nil {
			t.Fatalf("handshake failed: %v", err)
		}
		select {
		case <-postHelloDrained:
		case <-time.After(2 * time.Second):
			t.Fatal("post-handshake frames were not drained")
		}

		var pc *peerConn
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if pcs := node.connectedPeers(nil); len(pcs) == 1 {
				pc = pcs[0]
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if pc == nil {
			t.Fatal("peer did not complete handshake")
		}

		// Arm mid-frame write timeout for the very next frame (MsgBlock).
		halfConn.armNextWrite()

		wb, err := toWireBlock(blocks[0])
		if err != nil {
			t.Fatalf("toWireBlock: %v", err)
		}
		// Trigger the mid-frame write timeout.
		if err := pc.send(MsgBlock, wb); err != nil {
			t.Fatalf("enqueue trigger block: %v", err)
		}

		select {
		case <-halfConn.timeoutTriggeredC:
		case <-time.After(2 * time.Second):
			t.Fatal("mid-frame write timeout was not triggered")
		}
		select {
		case <-halfConn.closedC:
		case <-time.After(2 * time.Second):
			t.Fatal("connection was NOT closed after mid-frame write timeout")
		}

		// Attempt to send several more frames directly and via BroadcastBlock.
		for i := 0; i < 5; i++ {
			_ = pc.send(MsgBlock, wb)
			node.BroadcastBlock(blocks[0], nil)
		}
		// Allow any stray writer goroutine to run if broken.
		time.Sleep(50 * time.Millisecond)

		closed, writesAfter, bytesAfter := halfConn.stats()
		if !closed {
			t.Fatal("expected underlying conn to be closed after half-frame timeout")
		}
		if writesAfter != 0 || bytesAfter != 0 {
			t.Fatalf("expected 0 writes/bytes after half-frame timeout, got writes=%d bytes=%d", writesAfter, bytesAfter)
		}
		if node.BannedCount() != 0 {
			t.Fatalf("honest peer must NOT be banned on write timeout, got BannedCount=%d", node.BannedCount())
		}
		node.peersMu.RLock()
		score := pc.score
		node.peersMu.RUnlock()
		if score != 0 {
			t.Fatalf("honest peer must NOT be penalized on write timeout, got score=%d", score)
		}

		// Wait for readLoop to finish removing pc from peers.
		deadline = time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if node.PeerCount() == 0 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if node.PeerCount() != 0 {
			t.Fatalf("expected PeerCount=0 after write-timeout disconnect, got %d", node.PeerCount())
		}
	})

	t.Run("SyncFallbackBarePeerConn", func(t *testing.T) {
		serverSide, clientSide := net.Pipe()
		defer clientSide.Close()
		halfConn := newHalfFrameTimeoutConn(serverSide, true)
		pc := &peerConn{
			conn:         halfConn,
			writeTimeout: 200 * time.Millisecond,
		}
		if v11 {
			pc.session = fixtureSession19(t, halfConn, true)
		}
		if err := pc.send(MsgGetBlocks, GetBlocksMsg{FromHeight: 1}); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("expected os.ErrDeadlineExceeded on first write, got %v", err)
		}
		for i := 0; i < 3; i++ {
			if err := pc.send(MsgGetBlocks, GetBlocksMsg{FromHeight: uint64(i + 2)}); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("subsequent send #%d: expected net.ErrClosed, got %v", i, err)
			}
		}
		closed, writesAfter, bytesAfter := halfConn.stats()
		if !closed || writesAfter != 0 || bytesAfter != 0 {
			t.Fatalf("bare peerConn must close immediately and never write again: closed=%v writesAfter=%d bytesAfter=%d",
				closed, writesAfter, bytesAfter)
		}
	})
}

// gatedConn blocks Write calls whenever gate is nil/blocked, letting tests
// deterministically fill bounded send queues and observe exact wire write order.
type gatedConn struct {
	net.Conn
	gate          chan struct{}
	writeErr      atomic.Value // optional error to return from Write
	mu            sync.Mutex
	written       []byte
	writeDeadline time.Time
	closed        bool
	closedC       chan struct{}
	inWrite       atomic.Bool
	inWriteC      chan struct{}
	exitedWrC     chan struct{}
}

func newGatedConn(base net.Conn) *gatedConn {
	return &gatedConn{
		Conn:      base,
		gate:      make(chan struct{}),
		closedC:   make(chan struct{}),
		inWriteC:  make(chan struct{}, 1),
		exitedWrC: make(chan struct{}, 1),
	}
}

func (g *gatedConn) release() {
	g.mu.Lock()
	select {
	case <-g.gate:
	default:
		close(g.gate)
	}
	g.mu.Unlock()
}

func (g *gatedConn) SetWriteDeadline(t time.Time) error {
	g.mu.Lock()
	g.writeDeadline = t
	g.mu.Unlock()
	return g.Conn.SetWriteDeadline(t)
}

func (g *gatedConn) Write(p []byte) (int, error) {
	g.inWrite.Store(true)
	select {
	case g.inWriteC <- struct{}{}:
	default:
	}
	defer func() {
		g.inWrite.Store(false)
		select {
		case g.exitedWrC <- struct{}{}:
		default:
		}
	}()

	g.mu.Lock()
	dl := g.writeDeadline
	g.mu.Unlock()

	var timer *time.Timer
	var dlCh <-chan time.Time
	if !dl.IsZero() {
		rem := time.Until(dl)
		if rem <= 0 {
			return 0, os.ErrDeadlineExceeded
		}
		timer = time.NewTimer(rem)
		defer timer.Stop()
		dlCh = timer.C
	}

	select {
	case <-g.gate:
	case <-g.closedC:
		return 0, net.ErrClosed
	case <-dlCh:
		return 0, os.ErrDeadlineExceeded
	}
	if v := g.writeErr.Load(); v != nil {
		if err, ok := v.(error); ok && err != nil {
			return 0, err
		}
	}
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return 0, net.ErrClosed
	}
	g.written = append(g.written, p...)
	g.mu.Unlock()
	return len(p), nil
}

func (g *gatedConn) Close() error {
	g.mu.Lock()
	if !g.closed {
		g.closed = true
		close(g.closedC)
	}
	g.mu.Unlock()
	return g.Conn.Close()
}

func (g *gatedConn) decodedMsgTypes(t *testing.T) []byte {
	t.Helper()
	g.mu.Lock()
	buf := append([]byte(nil), g.written...)
	g.mu.Unlock()
	r := bytes.NewReader(buf)
	var out []byte
	for r.Len() > 0 {
		mt, _, err := readFrame(r)
		if err != nil {
			t.Fatalf("readFrame from recorded wire stream: %v", err)
		}
		out = append(out, mt)
	}
	return out
}

func dialRawHandshakedPeer(t *testing.T, addr string, peerID string, sendNRS bool) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s (%s): %v", peerID, addr, err)
	}
	msgType, payload, err := readFrame(conn)
	if err != nil {
		conn.Close()
		t.Fatalf("%s read server MsgHello: %v", peerID, err)
	}
	if msgType != MsgHello {
		conn.Close()
		t.Fatalf("%s expected MsgHello, got 0x%02x", peerID, msgType)
	}
	var srv HelloMsg
	if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&srv); err != nil {
		conn.Close()
		t.Fatalf("%s decode server MsgHello: %v", peerID, err)
	}
	if err := writeFrame(conn, MsgHello, HelloMsg{
		PeerID:          peerID,
		NetworkID:       srv.NetworkID,
		ProtocolVersion: CurrentProtocolVersion,
		MinPeerVersion:  DefaultMinPeerVersion,
		ClientVersion:   CurrentClientVersion,
		PolicyHash:      srv.PolicyHash,
		GenesisHash:     srv.GenesisHash,
		Height:          srv.Height,
	}); err != nil {
		conn.Close()
		t.Fatalf("%s write client MsgHello: %v", peerID, err)
	}
	if sendNRS {
		if err := writeFrame(conn, MsgNewRoundStep, NewRoundStepMsg{
			Height: srv.Height + 1,
			Round:  0,
			Step:   uint8(StepPropose),
		}); err != nil {
			conn.Close()
			t.Fatalf("%s write MsgNewRoundStep: %v", peerID, err)
		}
	}
	return conn
}

// TestP2PAsyncSend_StalledPeerDoesNotDelayHonestPeer verifies Defect C:
//  1. A handshaked peer that stops reading does not delay delivery of
//     proposals, votes, NewRoundStep, or blocks to an honest peer.
//  2. Consensus messages (high-priority lane) are never dropped when the bulk
//     low-priority lane is full and are transmitted ahead of queued bulk blocks.
//  3. A persistently stalled send queue disconnects without penalizing/banning.
func TestP2PAsyncSend_StalledPeerDoesNotDelayHonestPeer(t *testing.T) {
	runP2PAsyncSend_StalledPeerDoesNotDelayHonestPeer(t, false)
}

func runP2PAsyncSend_StalledPeerDoesNotDelayHonestPeer(t *testing.T, v11 bool) {
	t.Run("BroadcastLatencyIsolatedFromStalledPeer", func(t *testing.T) {
		ch, propKP, _, blocks := buildLargeValidHistory(t, 1, 256) // ~1.4 MiB block
		// Keep production DefaultWriteTimeout (15s) so any synchronous stall on
		// the non-reading peer dramatically breaches our 2s latency bound
		// (write-stall disconnect occurs after ~4.9s, well above 2s).
		sender := listenMode19(t, v11, "bcast-sender", ch, func(n *PeerNode) {
			n.WriteTimeout = DefaultWriteTimeout
		})
		defer sender.Close()

		// Connect stalled peer first, complete handshake + NRS, then NEVER read.
		stalledConn, _ := dialMode19(t, v11, sender, "stalled-peer")
		defer stalledConn.Close()
		if tc, ok := stalledConn.(*net.TCPConn); ok {
			_ = tc.SetReadBuffer(32 * 1024)
		}

		// Connect honest peer and continuously drain its inbound frames.
		honestConn, session := dialMode19(t, v11, sender, "honest-peer")
		defer honestConn.Close()

		// Wait until sender has both handshaked peers with prsHeight == 2.
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			pcs := sender.connectedPeers(nil)
			ready := 0
			for _, pc := range pcs {
				if pc.peerRoundState().Height == 2 {
					ready++
				}
			}
			if ready == 2 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if len(sender.connectedPeers(nil)) != 2 {
			t.Fatalf("expected 2 handshaked peers, got %d", len(sender.connectedPeers(nil)))
		}

		gotProposal := make(chan time.Time, 8)
		gotPrevote := make(chan time.Time, 8)
		gotPrecommit := make(chan time.Time, 8)
		gotNRS := make(chan time.Time, 8)
		gotBlock := make(chan time.Time, 32)
		readerDone := make(chan struct{})
		go func() {
			defer close(readerDone)
			for {
				mt, _, err := session.clientRead(honestConn)
				if err != nil {
					return
				}
				now := time.Now()
				switch mt {
				case MsgProposal:
					gotProposal <- now
				case MsgPrevote:
					gotPrevote <- now
				case MsgPrecommit:
					gotPrecommit <- now
				case MsgNewRoundStep:
					gotNRS <- now
				case MsgBlock:
					gotBlock <- now
				}
			}
		}()

		// Bound each broadcast call and honest-peer delivery to 2s:
		//   - Encoding a ~1.4 MiB WireBlock under -race on slow/loaded CI runners
		//     can itself exceed 200ms without any stalled-peer interference.
		//   - Do NOT loosen toward 5s: when genuinely stalled behind a non-reading
		//     peer, write-stall detection disconnects the stalled peer after ~4.9s,
		//     so a >=5s bound would fail to catch real synchronous blocking.
		const maxBroadcastCall = 2 * time.Second
		const maxHonestLatency = 2 * time.Second

		// Saturate stalled peer's OS TCP buffers (~11 MiB total) so its socket
		// write blocks completely. Check each BroadcastBlock call individually
		// against maxBroadcastCall (2s) rather than a 1.5s total across all 8
		// calls, since encoding 8 × ~1.4 MiB blocks under -race can exceed 1.5s
		// total even when BroadcastBlock never waits on the stalled peer.
		const satCount = 8
		for i := 0; i < satCount; i++ {
			satCallStart := time.Now()
			sender.BroadcastBlock(blocks[0], nil)
			if callDur := time.Since(satCallStart); callDur > maxBroadcastCall {
				t.Fatalf("BroadcastBlock saturation %d/%d blocked sender for %v > %v (stalled peer leaked into BroadcastBlock)", i+1, satCount, callDur, maxBroadcastCall)
			}
		}
		// Drain the saturation blocks on honestConn before timing fresh broadcasts.
		for i := 0; i < satCount; i++ {
			select {
			case <-gotBlock:
			case <-time.After(3 * time.Second):
				t.Fatalf("honest peer did not receive saturation block %d/%d", i+1, satCount)
			}
		}

		// Now measure end-to-end delivery latency to honest peer for every
		// broadcast type while the stalled peer remains completely blocked.

		wb, err := toWireBlock(blocks[0])
		if err != nil {
			t.Fatalf("toWireBlock: %v", err)
		}
		pm := &ProposalMsg{
			Height:     2,
			Round:      0,
			ValidRound: -1,
			Block:      wb,
		}
		pv := BFTVoteMsg{
			Height:    2,
			Round:     0,
			VoteType:  ledger.VoteTypePrevote,
			BlockHash: blocks[0].Hash(),
			Vote:      ledger.CommitVote{ValidatorAddr: propKP.Address},
		}
		pcv := BFTVoteMsg{
			Height:    2,
			Round:     0,
			VoteType:  ledger.VoteTypeCommit,
			BlockHash: blocks[0].Hash(),
			Vote:      ledger.CommitVote{ValidatorAddr: propKP.Address},
		}
		nrs := NewRoundStepMsg{Height: 2, Round: 1, Step: uint8(StepPrevote)}

		checkBroadcast := func(name string, sendFn func(), rxCh <-chan time.Time) {
			t.Helper()
			t0 := time.Now()
			sendFn()
			callDur := time.Since(t0)
			if callDur > maxBroadcastCall {
				t.Fatalf("%s blocked caller for %v > %v", name, callDur, maxBroadcastCall)
			}
			select {
			case rxAt := <-rxCh:
				lat := rxAt.Sub(t0)
				if lat > maxHonestLatency {
					t.Fatalf("%s honest peer latency %v > %v", name, lat, maxHonestLatency)
				}
			case <-time.After(maxHonestLatency):
				t.Fatalf("%s not received by honest peer within %v", name, maxHonestLatency)
			}
		}

		checkBroadcast("BroadcastProposalMsg", func() { sender.BroadcastProposalMsg(pm, nil) }, gotProposal)
		checkBroadcast("BroadcastBFTVote(Prevote)", func() { sender.BroadcastBFTVote(MsgPrevote, pv, nil) }, gotPrevote)
		checkBroadcast("BroadcastBFTVote(Precommit)", func() { sender.BroadcastBFTVote(MsgPrecommit, pcv, nil) }, gotPrecommit)
		checkBroadcast("BroadcastNewRoundStep", func() { sender.BroadcastNewRoundStep(nrs) }, gotNRS)
		checkBroadcast("BroadcastBlock", func() { sender.BroadcastBlock(blocks[0], nil) }, gotBlock)

		_ = honestConn.Close()
		<-readerDone
	})

	t.Run("ConsensusPriorityNotDroppedByFullBulkQueue", func(t *testing.T) {
		serverSide, clientSide := net.Pipe()
		defer clientSide.Close()
		gc := newGatedConn(serverSide)

		w := newAsyncPeerWriter(gc, 2*time.Second, 5*time.Second, 16, 1024*1024, 3, 64*1024)
		if v11 {
			w.session = fixtureSession19(t, gc, true)
		}
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.runWriteLoop()
		}()
		defer func() {
			w.closeSend()
			wg.Wait()
		}()

		pc := &peerConn{conn: gc, writer: w}

		// Frame #1: popped immediately by writeLoop and parks inside gc.Write.
		if err := pc.send(MsgBlock, WireBlock{}); err != nil {
			t.Fatalf("send parked block: %v", err)
		}
		select {
		case <-gc.inWriteC:
		case <-time.After(time.Second):
			t.Fatal("writeLoop did not enter Write")
		}

		// Fill lowQ to its exact count cap (3).
		for i := 0; i < 3; i++ {
			if err := pc.send(MsgBlock, WireBlock{}); err != nil {
				t.Fatalf("send lowQ block #%d: %v", i, err)
			}
		}
		// Next bulk block MUST be rejected with ErrSendQueueFull (non-blocking).
		if err := pc.send(MsgBlock, WireBlock{}); !errors.Is(err, ErrSendQueueFull) {
			t.Fatalf("expected ErrSendQueueFull on full lowQ, got %v", err)
		}

		// While lowQ is 100% full, ALL consensus messages MUST enqueue cleanly!
		if err := pc.send(MsgProposal, ProposalMsg{Height: 1}); err != nil {
			t.Fatalf("MsgProposal dropped while lowQ full: %v", err)
		}
		if err := pc.send(MsgPrevote, BFTVoteMsg{Height: 1, VoteType: ledger.VoteTypePrevote}); err != nil {
			t.Fatalf("MsgPrevote dropped while lowQ full: %v", err)
		}
		if err := pc.send(MsgPrecommit, BFTVoteMsg{Height: 1, VoteType: ledger.VoteTypeCommit}); err != nil {
			t.Fatalf("MsgPrecommit dropped while lowQ full: %v", err)
		}
		if err := pc.send(MsgNewRoundStep, NewRoundStepMsg{Height: 1, Round: 0, Step: 1}); err != nil {
			t.Fatalf("MsgNewRoundStep dropped while lowQ full: %v", err)
		}

		// Release writer gate and wait until all 1 + 4 + 3 = 8 frames flush.
		gc.release()
		deadline := time.Now().Add(2 * time.Second)
		var types []byte
		for time.Now().Before(deadline) {
			types = decodedTypes19(t, v11, gc)
			if len(types) == 8 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		want := []byte{
			MsgBlock, // already parked in Write before consensus msgs arrived
			MsgProposal,
			MsgPrevote,
			MsgPrecommit,
			MsgNewRoundStep,
			MsgBlock,
			MsgBlock,
			MsgBlock,
		}
		if !bytes.Equal(types, want) {
			t.Fatalf("wire priority order mismatch:\n got: %x\nwant: %x", types, want)
		}
	})

	t.Run("PersistentlyStalledQueueDisconnectsWithoutPenalty", func(t *testing.T) {
		ch, _, _, _ := buildLargeValidHistory(t, 0, 0)
		node := listenMode19(t, v11, "stall-disc", ch, func(n *PeerNode) {
			n.WriteTimeout = 5 * time.Second
			n.SendStallTimeout = 120 * time.Millisecond
			n.SendLowMaxCount = 2
			n.SendLowMaxBytes = 64 * 1024
		})
		defer node.Close()

		serverSide, clientSide := net.Pipe()
		defer clientSide.Close()
		gc := newGatedConn(serverSide)

		if !attachGate19(t, v11, node, gc, clientSide) {
			t.Fatal("attachConn returned false")
		}
		// MsgHello is parked in gc.Write; wait until writeLoop enters Write.
		select {
		case <-gc.inWriteC:
		case <-time.After(time.Second):
			t.Fatal("writeLoop did not start")
		}

		node.peersMu.RLock()
		var pc *peerConn
		for c := range node.peers {
			pc = c
		}
		node.peersMu.RUnlock()
		if pc == nil {
			t.Fatal("missing attached peerConn")
		}

		// Fill lowQ and keep hammering past SendStallTimeout (120ms).
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			err := pc.send(MsgBlock, WireBlock{})
			if errors.Is(err, net.ErrClosed) {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}

		select {
		case <-gc.closedC:
		case <-time.After(time.Second):
			t.Fatal("persistently stalled connection was NOT closed")
		}
		if node.BannedCount() != 0 {
			t.Fatalf("stalled peer must NOT be banned, got BannedCount=%d", node.BannedCount())
		}
		node.peersMu.RLock()
		score := pc.score
		node.peersMu.RUnlock()
		if score != 0 {
			t.Fatalf("stalled peer must NOT be penalized, got score=%d", score)
		}
	})
}

// TestP2PAsyncSend_VoteClaimRolledBackOnQueuedDropOrWriteError verifies
// requirement #3: tryClaimVoteSend / tryClaimLastCommitVoteSend claims MUST be
// rolled back whenever an enqueued vote is dropped on close, rejected on full
// queue, or fails during asynchronous wire transmission so the vote remains
// eligible to resend.
func TestP2PAsyncSend_VoteClaimRolledBackOnQueuedDropOrWriteError(t *testing.T) {
	ch, propKP, _, _ := buildLargeValidHistory(t, 0, 0)
	vote := BFTVoteMsg{
		Height:    1,
		Round:     0,
		VoteType:  ledger.VoteTypePrevote,
		BlockHash: ncrypto.DomainHash("vote-rb", []byte("blk")),
		Vote:      ledger.CommitVote{ValidatorAddr: propKP.Address},
	}

	t.Run("QueuedThenClosedUnclaimsVote", func(t *testing.T) {
		node := newListeningPeerNode(t, "rb-close", ch, nil)
		defer node.Close()

		serverSide, clientSide := net.Pipe()
		defer clientSide.Close()
		gc := newGatedConn(serverSide)
		w := newAsyncPeerWriter(gc, 2*time.Second, 5*time.Second, 16, 1024*1024, 16, 1024*1024)
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.runWriteLoop()
		}()

		pc := &peerConn{conn: gc, writer: w, helloSeen: true, prsHeight: 1}
		// Park writeLoop on a dummy frame so the vote stays queued in highQ.
		if err := pc.send(MsgBlock, WireBlock{}); err != nil {
			t.Fatalf("park block: %v", err)
		}
		<-gc.inWriteC

		node.peersMu.Lock()
		node.peers[pc] = struct{}{}
		node.peersMu.Unlock()

		node.BroadcastBFTVote(MsgPrevote, vote, nil)
		// Immediately after enqueue, the vote is claimed (dedup active).
		if pc.tryClaimVoteSend(vote) {
			t.Fatal("expected vote to be claimed while queued in highQ")
		}
		if got := node.GossipVotesSent(); got != 1 {
			t.Fatalf("expected gossipVotesSent=1 while queued, got %d", got)
		}

		// Closing the connection drops the queued vote BEFORE transmission.
		pc.closeSend()
		wg.Wait()

		// Claim MUST be rolled back so the vote can be re-sent!
		if !pc.tryClaimVoteSend(vote) {
			t.Fatal("vote remained stuck claimed after queued frame was dropped on close")
		}
		if got := node.GossipVotesSent(); got != 0 {
			t.Fatalf("expected gossipVotesSent=0 after queued drop, got %d", got)
		}
	})

	t.Run("AsyncWriteErrorUnclaimsVote", func(t *testing.T) {
		node := newListeningPeerNode(t, "rb-werr", ch, nil)
		defer node.Close()

		serverSide, clientSide := net.Pipe()
		defer clientSide.Close()
		gc := newGatedConn(serverSide)
		gc.writeErr.Store(os.ErrDeadlineExceeded)
		w := newAsyncPeerWriter(gc, 2*time.Second, 5*time.Second, 16, 1024*1024, 16, 1024*1024)
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.runWriteLoop()
		}()

		pc := &peerConn{conn: gc, writer: w, helloSeen: true, prsHeight: 1}
		node.peersMu.Lock()
		node.peers[pc] = struct{}{}
		node.peersMu.Unlock()

		node.BroadcastBFTVote(MsgPrevote, vote, nil)
		// Release writer so the vote hits os.ErrDeadlineExceeded during Write.
		gc.release()
		wg.Wait()

		if !pc.tryClaimVoteSend(vote) {
			t.Fatal("vote remained stuck claimed after async write error")
		}
		if got := node.GossipVotesSent(); got != 0 {
			t.Fatalf("expected gossipVotesSent=0 after async write error, got %d", got)
		}
	})

	t.Run("LastCommitQueuedDropUnclaimsBit", func(t *testing.T) {
		node := newListeningPeerNode(t, "rb-lc", ch, nil)
		defer node.Close()

		serverSide, clientSide := net.Pipe()
		defer clientSide.Close()
		gc := newGatedConn(serverSide)
		w := newAsyncPeerWriter(gc, 2*time.Second, 5*time.Second, 16, 1024*1024, 16, 1024*1024)
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.runWriteLoop()
		}()

		pc := &peerConn{conn: gc, writer: w, helloSeen: true, prsHeight: 1}
		_ = pc.send(MsgBlock, WireBlock{})
		<-gc.inWriteC

		node.peersMu.Lock()
		node.peers[pc] = struct{}{}
		node.peersMu.Unlock()

		lcVote := vote
		lcVote.VoteType = ledger.VoteTypeCommit
		node.broadcastLastCommitVote(MsgPrecommit, lcVote, 2, 4, nil)
		if pc.tryClaimLastCommitVoteSend(1, 2, 4) {
			t.Fatal("expected LastCommit bit to be claimed while queued")
		}

		pc.closeSend()
		wg.Wait()

		if !pc.tryClaimLastCommitVoteSend(1, 2, 4) {
			t.Fatal("LastCommit bit remained stuck claimed after queued frame dropped on close")
		}
	})

	t.Run("HighQueueFullSynchronouslyUnclaimsVote", func(t *testing.T) {
		node := newListeningPeerNode(t, "rb-full", ch, nil)
		defer node.Close()

		serverSide, clientSide := net.Pipe()
		defer clientSide.Close()
		gc := newGatedConn(serverSide)
		w := newAsyncPeerWriter(gc, 2*time.Second, 5*time.Second, 2, 1024*1024, 2, 1024*1024)
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.runWriteLoop()
		}()
		defer func() {
			w.closeSend()
			wg.Wait()
		}()

		pc := &peerConn{conn: gc, writer: w, helloSeen: true, prsHeight: 1}
		_ = pc.send(MsgBlock, WireBlock{})
		<-gc.inWriteC
		// Fill highQ to capacity (2).
		if err := pc.send(MsgNewRoundStep, NewRoundStepMsg{Height: 1}); err != nil {
			t.Fatal(err)
		}
		if err := pc.send(MsgNewRoundStep, NewRoundStepMsg{Height: 1, Round: 1}); err != nil {
			t.Fatal(err)
		}

		node.peersMu.Lock()
		node.peers[pc] = struct{}{}
		node.peersMu.Unlock()

		node.BroadcastBFTVote(MsgPrevote, vote, nil)
		// Rejected immediately on full highQ => must be unclaimed right away.
		if !pc.tryClaimVoteSend(vote) {
			t.Fatal("vote remained claimed after ErrSendQueueFull rejection")
		}
		if got := node.GossipVotesSent(); got != 0 {
			t.Fatalf("expected gossipVotesSent=0 after full-queue rejection, got %d", got)
		}
	})
}

// TestP2PAsyncSend_CloseWaitsForWriterGoroutines verifies requirement #4:
// PeerNode.Close() unblocks blocked writer goroutines immediately and waits
// until every writeLoop exits before returning, leaking zero goroutines.
func TestP2PAsyncSend_CloseWaitsForWriterGoroutines(t *testing.T) {
	runP2PAsyncSend_CloseWaitsForWriterGoroutines(t, false)
}

func runP2PAsyncSend_CloseWaitsForWriterGoroutines(t *testing.T, v11 bool) {
	ch, _, _, _ := buildLargeValidHistory(t, 0, 0)
	node := listenMode19(t, v11, "close-wait", ch, func(n *PeerNode) {
		n.WriteTimeout = 15 * time.Second
	})

	const numPeers = 4
	gates := make([]*gatedConn, 0, numPeers)
	for i := 0; i < numPeers; i++ {
		serverSide, clientSide := net.Pipe()
		defer clientSide.Close()
		gc := newGatedConn(serverSide)
		gates = append(gates, gc)
		if !attachGate19(t, v11, node, gc, clientSide) {
			t.Fatalf("attachConn #%d returned false", i)
		}
		select {
		case <-gc.inWriteC:
		case <-time.After(time.Second):
			t.Fatalf("peer #%d writeLoop did not enter Write", i)
		}
	}

	t0 := time.Now()
	if err := node.Close(); err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("node.Close(): %v", err)
	}
	if elapsed := time.Since(t0); elapsed > time.Second {
		t.Fatalf("node.Close() took %v (expected < 1s, must not block on WriteTimeout)", elapsed)
	}
	for i, gc := range gates {
		if gc.inWrite.Load() {
			t.Fatalf("peer #%d writeLoop was still inside Write after Close() returned", i)
		}
	}
}
