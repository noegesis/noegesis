package p2p

import (
	"bytes"
	"encoding/gob"
	"errors"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
)

func newSingleValidatorBFTChain(t *testing.T, name string) (*ledger.Chain, *ncrypto.KeyPair) {
	t.Helper()
	propKP := p2pSecKey(t, name)
	vs, err := ledger.NewValidatorSet([]ledger.Validator{{
		Address:     propKP.Address,
		PubKey:      propKP.PublicKeyBytes(),
		VotingPower: 100 * protocol.NoetsPerNOE,
	}})
	if err != nil {
		t.Fatalf("NewValidatorSet: %v", err)
	}
	ch, err := ledger.NewChainWithCommittee(
		ledger.DefaultTestnetSchedule(),
		protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()),
		propKP,
		map[ncrypto.Address]uint64{propKP.Address: 100_000_000_000},
		testfixtures.NewBigramBrain(),
		vs,
	)
	if err != nil {
		t.Fatalf("NewChainWithCommittee: %v", err)
	}
	return ch, propKP
}

// TestP2PAsyncSend_QueueByteCapGuard verifies that BOTH lowQ and highQ reject
// frames with ErrSendQueueFull once their byte caps are reached, even when
// plenty of frame-count headroom remains. Reverting the byte-cap checks in
// asyncPeerWriter.enqueue MUST fail this test.
func TestP2PAsyncSend_QueueByteCapGuard(t *testing.T) {
	serverSide, clientSide := net.Pipe()
	defer clientSide.Close()
	gc := newGatedConn(serverSide)

	const maxCount = 100
	const maxBytes = 4096
	w := newAsyncPeerWriter(gc, 5*time.Second, 5*time.Second, maxCount, maxBytes, maxCount, maxBytes)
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

	// Park frame #0 inside gc.Write so subsequent enqueues stay in highQ/lowQ.
	if err := w.enqueue(MsgHello, make([]byte, 32), nil); err != nil {
		t.Fatalf("enqueue parked frame: %v", err)
	}
	select {
	case <-gc.inWriteC:
	case <-time.After(time.Second):
		t.Fatal("writeLoop did not park in Write")
	}

	payload3k := make([]byte, 3000)

	// Low-priority lane byte cap: 1st 3000B frame fits, 2nd exceeds 4096B even
	// though count is only 1/100.
	if err := w.enqueue(MsgBlock, payload3k, nil); err != nil {
		t.Fatalf("lowQ 1st frame should fit byte cap: %v", err)
	}
	if err := w.enqueue(MsgBlock, payload3k, nil); !errors.Is(err, ErrSendQueueFull) {
		t.Fatalf("lowQ 2nd frame MUST be rejected by byte cap (ErrSendQueueFull), got %v", err)
	}

	// High-priority lane byte cap: independent of lowQ, 1st 3000B fits, 2nd
	// exceeds 4096B even though count is only 1/100.
	if err := w.enqueue(MsgProposal, payload3k, nil); err != nil {
		t.Fatalf("highQ 1st frame should fit byte cap: %v", err)
	}
	if err := w.enqueue(MsgProposal, payload3k, nil); !errors.Is(err, ErrSendQueueFull) {
		t.Fatalf("highQ 2nd frame MUST be rejected by byte cap (ErrSendQueueFull), got %v", err)
	}
}

// TestP2PAsyncSend_GossipActiveVotesToPeerOnDropGuard verifies that when a vote
// queued by gossipActiveVotesToPeer is dropped before wire transmission (e.g.
// connection closes while parked), its onDrop callback unclaims the vote on pc
// AND rolls back p.bft.gossipVotesSent. Reverting onDrop in
// gossipActiveVotesToPeer MUST fail this test.
func TestP2PAsyncSend_GossipActiveVotesToPeerOnDropGuard(t *testing.T) {
	ch, propKP := newSingleValidatorBFTChain(t, "gossip-ondrop-val")

	node := NewPeerNode("gossip-ondrop-guard", ch)
	node.DisableAutoTimers = true
	node.DisablePBTSClock = true

	serverSide, clientSide := net.Pipe()
	defer clientSide.Close()
	gc := newGatedConn(serverSide)
	w := newAsyncPeerWriter(gc, 5*time.Second, 5*time.Second, 16, 1024*1024, 16, 1024*1024)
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

	pc := &peerConn{conn: gc, writer: w, helloSeen: true}
	pc.initPeerRoundState(1)

	// Park a dummy frame in gc.Write so the vote queued by gossipActiveVotesToPeer
	// remains buffered inside highQ until closeSend drops it.
	if err := pc.send(MsgHello, HelloMsg{PeerID: "park"}); err != nil {
		t.Fatalf("park frame: %v", err)
	}
	select {
	case <-gc.inWriteC:
	case <-time.After(time.Second):
		t.Fatal("writeLoop did not park in Write")
	}

	blkHash := ncrypto.DomainHash("r22-gossip-ondrop", []byte("blk1"))
	vm := BFTVoteMsg{
		Height:    1,
		Round:     0,
		VoteType:  ledger.VoteTypePrevote,
		BlockHash: blkHash,
		Vote:      ledger.CommitVote{ValidatorAddr: propKP.Address},
	}

	node.bftMu.Lock()
	node.bft.height = 1
	node.bft.round = 0
	node.bft.prevotes = map[hrKey]map[ncrypto.Address]BFTVoteMsg{
		{Height: 1, Round: 0}: {propKP.Address: vm},
	}
	node.bft.gossipVotesSent = 0
	node.bftMu.Unlock()

	node.gossipActiveVotesToPeer(pc, 1)

	if pc.shouldSendVote(vm) {
		t.Fatal("vote should be claimed immediately after gossipActiveVotesToPeer enqueued it")
	}
	node.bftMu.Lock()
	sentBefore := node.bft.gossipVotesSent
	node.bftMu.Unlock()
	if sentBefore != 1 {
		t.Fatalf("expected gossipVotesSent=1 after enqueue, got %d", sentBefore)
	}

	// Close the writer BEFORE releasing gc so the queued vote is dropped.
	pc.closeSend()
	wg.Wait()

	if !pc.shouldSendVote(vm) {
		t.Fatal("gossipActiveVotesToPeer onDrop MUST unclaim dropped queued vote")
	}
	node.bftMu.Lock()
	sentAfter := node.bft.gossipVotesSent
	node.bftMu.Unlock()
	if sentAfter != 0 {
		t.Fatalf("gossipActiveVotesToPeer onDrop MUST decrement gossipVotesSent back to 0, got %d", sentAfter)
	}
}

// TestP2PAsyncSend_RequestPendingQuorumBlockOnDropGuard verifies that when the
// MsgGetBlocks queued by requestPendingQuorumBlockIfNeeded is dropped before
// wire transmission, its onDrop callback clears pendingFetchInFlight and
// pendingFetchTargetConnID so another peer can be queried immediately.
// Reverting clearPending onDrop in requestPendingQuorumBlockIfNeeded MUST fail
// this test.
func TestP2PAsyncSend_RequestPendingQuorumBlockOnDropGuard(t *testing.T) {
	ch, _ := newSingleValidatorBFTChain(t, "fetch-ondrop-val")

	node := NewPeerNode("fetch-ondrop-guard", ch)
	node.DisableAutoTimers = true
	node.DisablePBTSClock = true

	serverSide, clientSide := net.Pipe()
	defer clientSide.Close()
	gc := newGatedConn(serverSide)
	w := newAsyncPeerWriter(gc, 5*time.Second, 5*time.Second, 16, 1024*1024, 16, 1024*1024)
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

	pc := &peerConn{
		conn:      gc,
		connID:    42,
		writer:    w,
		helloSeen: true,
		remoteIP:  "203.0.113.10",
		remoteID:  "peer-42",
	}
	node.peersMu.Lock()
	node.peers[pc] = struct{}{}
	node.peersMu.Unlock()

	// Park a frame in gc.Write so the MsgGetBlocks frame remains in highQ.
	if err := pc.send(MsgHello, HelloMsg{PeerID: "park"}); err != nil {
		t.Fatalf("park frame: %v", err)
	}
	select {
	case <-gc.inWriteC:
	case <-time.After(time.Second):
		t.Fatal("writeLoop did not park in Write")
	}

	targetHash := ncrypto.DomainHash("r22-fetch-ondrop", []byte("missing-blk-1"))
	node.bftMu.Lock()
	node.bft.pendingQuorumHeight = 1
	node.bft.pendingQuorumHash = targetHash
	node.bft.pendingQuorumQC = &ledger.QuorumCertificate{Height: 1, Round: 0, BlockHash: targetHash}
	node.bftMu.Unlock()

	node.requestPendingQuorumBlockIfNeeded(false, false)

	node.bftMu.Lock()
	inFlightBefore := node.bft.pendingFetchInFlight
	targetBefore := node.bft.pendingFetchTargetConnID
	node.bftMu.Unlock()
	if !inFlightBefore || targetBefore != pc.connID {
		t.Fatalf("expected pendingFetchInFlight=true target=%d after enqueue, got inFlight=%v target=%d",
			pc.connID, inFlightBefore, targetBefore)
	}

	// Close the writer BEFORE releasing gc so the queued MsgGetBlocks is dropped.
	pc.closeSend()
	wg.Wait()

	node.bftMu.Lock()
	inFlightAfter := node.bft.pendingFetchInFlight
	targetAfter := node.bft.pendingFetchTargetConnID
	node.bftMu.Unlock()
	if inFlightAfter || targetAfter != 0 {
		t.Fatalf("requestPendingQuorumBlockIfNeeded onDrop MUST clear in-flight state, got inFlight=%v target=%d",
			inFlightAfter, targetAfter)
	}
}

// TestP2PAsyncSend_WriteProgressStallDisconnectGuard verifies requirement #2:
//   - A completely non-reading real TCP peer MUST be disconnected within a
//     bounded time once socket writes make zero progress (with 0 penalty/ban).
//   - A continuously reading slow peer MUST NOT be disconnected even when its
//     send queue remains 100% full for several multiples of SendStallTimeout.
func TestP2PAsyncSend_WriteProgressStallDisconnectGuard(t *testing.T) {
	t.Run("NonReadingTCPPeerDisconnectsOnWriteStall", func(t *testing.T) {
		ch, _, _, blocks := buildLargeValidHistory(t, 4, 48)
		server := newListeningPeerNode(t, "stall-tcp-srv", ch, func(n *PeerNode) {
			n.WriteTimeout = 10 * time.Second
			n.SendStallTimeout = 250 * time.Millisecond
		})
		defer server.Close()

		// Complete MsgHello then stop reading completely.
		stalledConn := dialRawHandshakedPeer(t, server.Addr(), "zero-reader", false)
		defer stalledConn.Close()

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && server.PeerCount() == 0 {
			time.Sleep(5 * time.Millisecond)
		}
		if server.PeerCount() != 1 {
			t.Fatalf("expected 1 connected peer, got %d", server.PeerCount())
		}

		// Request blocks so writeLoop fills the OS TCP send buffer and stalls on
		// zero write progress. Repeat BroadcastBlock as well so loopback buffers
		// fill quickly even on platforms with large default socket buffers.
		if err := writeFrame(stalledConn, MsgGetBlocks, GetBlocksMsg{FromHeight: 1}); err != nil {
			t.Fatalf("write MsgGetBlocks: %v", err)
		}
		for i := 0; i < 40; i++ {
			server.BroadcastBlock(blocks[i%len(blocks)], nil)
		}

		discStart := time.Now()
		discDeadline := discStart.Add(5 * time.Second)
		for time.Now().Before(discDeadline) && server.PeerCount() > 0 {
			time.Sleep(20 * time.Millisecond)
		}
		if server.PeerCount() != 0 {
			t.Fatalf("non-reading TCP peer was NOT disconnected within 5s (SendStallTimeout=250ms), PeerCount=%d",
				server.PeerCount())
		}
		if server.BannedCount() != 0 {
			t.Fatalf("stalled peer must NOT be banned, got BannedCount=%d", server.BannedCount())
		}
	})

	t.Run("SlowContinuousReaderNeverDisconnectedWhenQueueFull", func(t *testing.T) {
		// The reader and the writer's real net.Pipe deadlines must share a
		// clock. A preempted reader can otherwise spend the 50 ms margin
		// between a 100 ms chunk and the 150 ms stall deadline off CPU.
		synctest.Test(t, checkSlowContinuousReader)
	})
}

func checkSlowContinuousReader(t *testing.T) {
	serverSide, clientSide := net.Pipe()
	defer clientSide.Close()

	const stallTimeout = 150 * time.Millisecond
	w := newAsyncPeerWriter(serverSide, 2*time.Second, stallTimeout, 16, 1024*1024, 2, 128*1024)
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

	// Continuously read on clientSide at a throttled steady rate (~640 KiB/s:
	// 16 KiB every 25ms) so every 64 KiB writeFullChunked chunk finishes in
	// ~100ms < stallTimeout=150ms, while total drain time spans > 600ms
	// (4x stallTimeout) with lowQ continuously 100% full.
	var readBytes atomic.Int64
	readErrCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 16*1024)
		for {
			n, err := clientSide.Read(buf)
			if n > 0 {
				readBytes.Add(int64(n))
				time.Sleep(25 * time.Millisecond)
			}
			if err != nil {
				readErrCh <- err
				return
			}
		}
	}()

	// Enqueue 80 KiB frames continuously for 600ms (4x SendStallTimeout),
	// keeping lowQ saturated (receiving ErrSendQueueFull repeatedly).
	frameRaw, err := encodeWireFrame(MsgTx, make([]byte, 80*1024))
	if err != nil {
		t.Fatalf("encodeWireFrame: %v", err)
	}
	accepted := 0
	fullRejects := 0
	until := time.Now().Add(600 * time.Millisecond)
	for time.Now().Before(until) {
		err := w.enqueue(MsgTx, frameRaw, nil)
		if err == nil {
			accepted++
		} else if errors.Is(err, ErrSendQueueFull) {
			fullRejects++
		} else {
			t.Fatalf("continuously reading slow peer was falsely closed while queue was full: %v (accepted=%d fullRejects=%d)",
				err, accepted, fullRejects)
		}
		time.Sleep(15 * time.Millisecond)
	}
	if accepted < 3 || fullRejects == 0 {
		t.Fatalf("test did not exercise steady slow progress + full queue: accepted=%d fullRejects=%d",
			accepted, fullRejects)
	}

	// Wait until all accepted bytes reach the slow reader cleanly while the
	// writer remains open (checking queue length alone would close mid-write
	// of the final popped frame).
	wantBytes := int64(accepted * len(frameRaw))
	drainDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(drainDeadline) {
		w.mu.Lock()
		closed := w.closed
		w.mu.Unlock()
		if closed {
			t.Fatal("continuously reading slow peer was unexpectedly closed during drain")
		}
		if readBytes.Load() >= wantBytes {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Final check: connection is still open after >4x SendStallTimeout.
	w.mu.Lock()
	stillClosed := w.closed
	w.mu.Unlock()
	if stillClosed {
		t.Fatal("continuously reading slow peer MUST NOT be disconnected")
	}
	w.closeSend()
	wg.Wait()
	<-readErrCh
	if got := readBytes.Load(); got != wantBytes {
		t.Fatalf("incomplete stream to slow reader: got %d bytes, want %d", got, wantBytes)
	}
}

// pauseableConn wraps a net.Conn so writes can be paused and resumed after a
// real MsgHello handshake has completed.
type pauseableConn struct {
	net.Conn
	mu      sync.Mutex
	paused  bool
	resumed chan struct{}
	inWrite chan struct{}
}

func newPauseableConn(c net.Conn) *pauseableConn {
	return &pauseableConn{
		Conn:    c,
		inWrite: make(chan struct{}, 1),
	}
}

func (p *pauseableConn) pause() {
	p.mu.Lock()
	if !p.paused {
		p.paused = true
		p.resumed = make(chan struct{})
	}
	p.mu.Unlock()
}

func (p *pauseableConn) resume() {
	p.mu.Lock()
	if p.paused {
		p.paused = false
		close(p.resumed)
	}
	p.mu.Unlock()
}

func (p *pauseableConn) Write(b []byte) (int, error) {
	p.mu.Lock()
	paused := p.paused
	ch := p.resumed
	p.mu.Unlock()
	if paused {
		select {
		case p.inWrite <- struct{}{}:
		default:
		}
		<-ch
	}
	return p.Conn.Write(b)
}

// TestP2PAsyncSend_BroadcastBlockRejectedMidSendRecoversGuard verifies
// requirement #3: when BroadcastBlock fails to enqueue into a full lowQ mid-burst
// (ErrSendQueueFull), the missed block heights are recorded on the connection's
// on-demand pull queue and delivered automatically once earlier frames drain —
// WITHOUT waiting for any subsequent new block to be produced. Reverting the
// ErrSendQueueFull fallback in BroadcastBlock MUST fail this test.
func TestP2PAsyncSend_BroadcastBlockRejectedMidSendRecoversGuard(t *testing.T) {
	srcChain, propKP, _, _ := buildLargeValidHistory(t, 0, 0)
	dstChain, _, _, _ := buildLargeValidHistory(t, 0, 0)

	sender := newListeningPeerNode(t, "bcast-recover-src", srcChain, func(n *PeerNode) {
		n.WriteTimeout = 10 * time.Second
		n.SendStallTimeout = 10 * time.Second
		n.SendLowMaxCount = 2
		n.SendLowMaxBytes = 128 * 1024
	})
	defer sender.Close()
	receiver := newListeningPeerNode(t, "bcast-recover-dst", dstChain, func(n *PeerNode) {
		n.WriteTimeout = 10 * time.Second
		n.SendStallTimeout = 10 * time.Second
	})
	defer receiver.Close()

	// Connect via a pauseable net.Pipe pair so we can complete MsgHello cleanly,
	// pause sender->receiver writes, saturate lowQ mid-broadcast burst, and then
	// resume without ever producing a 6th block.
	srcRaw, dstRaw := net.Pipe()
	pConn := newPauseableConn(srcRaw)
	if !sender.attachConn(pConn, "", true) {
		t.Fatal("sender.attachConn failed")
	}
	if !receiver.attachConn(dstRaw, "127.0.0.1:19999", false) {
		t.Fatal("receiver.attachConn failed")
	}

	// Wait for bidirectional MsgHello handshake to finish.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(sender.connectedPeers(nil)) == 1 && len(receiver.connectedPeers(nil)) == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(sender.connectedPeers(nil)) != 1 || len(receiver.connectedPeers(nil)) != 1 {
		t.Fatalf("handshake did not complete: sender=%d receiver=%d",
			len(sender.connectedPeers(nil)), len(receiver.connectedPeers(nil)))
	}
	// Let post-handshake MsgGetPeers / MsgGetExamBundle flush before pausing.
	time.Sleep(100 * time.Millisecond)

	// Produce 5 committed blocks on srcChain under sender.chainMu (since
	// sender.Start already launched background BFT gossip readers).
	senderKP := p2pSecKey(t, "async-send-sender-a")
	recvKP := p2pSecKey(t, "bcast-recover-recv")
	sender.chainMu.Lock()
	ts := srcChain.Tip().Header.TimestampUnix
	var blocks []*ledger.Block
	for i := 0; i < 5; i++ {
		tx, err := ledger.NewTransferTx(senderKP, recvKP.Address, 1, ledger.DefaultMinMempoolFeeNoets, uint64(i))
		if err != nil {
			sender.chainMu.Unlock()
			t.Fatalf("NewTransferTx(%d): %v", i, err)
		}
		if err := srcChain.SubmitTx(tx); err != nil {
			sender.chainMu.Unlock()
			t.Fatalf("SubmitTx(%d): %v", i, err)
		}
		ts += 10
		blk, err := srcChain.ProduceBlock(propKP, ts)
		if err != nil {
			sender.chainMu.Unlock()
			t.Fatalf("ProduceBlock(%d): %v", i+1, err)
		}
		blocks = append(blocks, blk)
	}
	sender.chainMu.Unlock()

	// Pause sender->receiver writes. Broadcast blk1 (parks in Write), then blk2
	// and blk3 (fill SendLowMaxCount=2), then blk4 and blk5 (rejected with
	// ErrSendQueueFull mid-burst and MUST fall back to on-demand pull range).
	pConn.pause()
	sender.BroadcastBlock(blocks[0], nil)
	select {
	case <-pConn.inWrite:
	case <-time.After(2 * time.Second):
		t.Fatal("sender writeLoop did not park on blk1")
	}
	for i := 1; i < len(blocks); i++ {
		sender.BroadcastBlock(blocks[i], nil)
	}

	// Resume writes and produce ZERO additional blocks.
	pConn.resume()

	waitDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(waitDeadline) && receiver.Height() < 5 {
		time.Sleep(20 * time.Millisecond)
	}
	if receiver.Height() != 5 {
		t.Fatalf("receiver MUST recover blocks rejected mid-BroadcastBlock without a new block: got height %d, want 5",
			receiver.Height())
	}
}

// TestP2PAsyncSend_NonReadingPeerMemoryBoundedUnderBlockAndExamSpam verifies
// that a completely non-reading peer repeatedly requesting blocks, exam bundles,
// and DAS chunks cannot inflate per-connection queued memory beyond a tight
// explicit upper bound, and that closing the node leaves no leaked goroutines.
func TestP2PAsyncSend_NonReadingPeerMemoryBoundedUnderBlockAndExamSpam(t *testing.T) {
	ch, propKP, _, _ := buildLargeValidHistory(t, 20, 48)

	server := newListeningPeerNode(t, "mem-bound-srv", ch, func(n *PeerNode) {
		n.WriteTimeout = 10 * time.Second
		n.SendStallTimeout = 800 * time.Millisecond
		// Keep rate-limit generous on getblocks? No, test with real default rate
		// limits too: 8 burst MsgGetBlocks + 40 MsgGetExamBundle(0) + 12 specific
		// MsgGetExamBundle + 10 MsgGetChunks.
	})

	// Seed 12 cached Layer 1 exam bundles (~64 KiB each = ~768 KiB per request,
	// so 40 Epoch=0 requests would enqueue ~30 MiB if eagerly queued!).
	baseHash := ch.Tip().Hash()
	for ep := uint64(1); ep <= 12; ep++ {
		raw := bytes.Repeat([]byte{byte('a' + ep%26)}, 64*1024)
		fbh := ncrypto.DomainHash("r22-exam-fbh", append(baseHash[:], byte(ep)))
		bundle := &miner.RealityBundle{
			Epoch:           ep,
			CutoffUnix:      1700000000 + int64(ep),
			FutureBlockHash: fbh,
			RawBytes:        raw,
		}
		bundle.ExamRoot = ncrypto.DomainHash("r22-exam-root", raw)
		bundle.CanaryRoot = ncrypto.DomainHash("r22-canary-root", raw[:4096])
		// Store directly into server cache for this pure P2P transport memory test.
		server.examMu.Lock()
		if server.examBundles == nil {
			server.examBundles = make(map[uint64]*miner.RealityBundle)
		}
		server.examBundles[ep] = bundle
		server.examMu.Unlock()
	}

	// Ensure a valid DA chunk exists so MsgGetChunks hits real tensor data.
	chunkHash := ncrypto.DomainHash("r22-da-chunk", []byte("tensor-0"))
	_ = propKP

	goroutinesBefore := runtime.NumGoroutine()

	// Complete MsgHello and then NEVER read another byte from conn.
	stalledConn := dialRawHandshakedPeer(t, server.Addr(), "spam-no-reader", false)
	defer stalledConn.Close()

	var pc *peerConn
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if pcs := server.connectedPeers(nil); len(pcs) == 1 {
			pc = pcs[0]
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if pc == nil {
		t.Fatal("stalled peer did not finish handshake")
	}

	// Tight explicit upper bound on per-connection queued bytes: 256 KiB.
	// With on-demand pull queues, MsgGetBlocks + MsgGetExamBundle + MsgGetChunks
	// hold only tiny range/epoch/hash metadata (a few KiB total), NOT tens of MiB
	// of pre-serialized block/exam payloads.
	const maxAllowedQueuedBytes = 256 * 1024
	maxObservedQueued := 0
	sampleQueued := func() {
		if q := pc.queuedBytes(); q > maxObservedQueued {
			maxObservedQueued = q
		}
	}

	// Blast overlapping + disjoint MsgGetBlocks, repeated MsgGetExamBundle(0),
	// specific MsgGetExamBundle(ep), and MsgGetChunks without reading anything!
	for i := 0; i < 8; i++ {
		_ = writeFrame(stalledConn, MsgGetBlocks, GetBlocksMsg{FromHeight: uint64(1 + (i % 5))})
		sampleQueued()
	}
	for i := 0; i < 40; i++ {
		_ = writeFrame(stalledConn, MsgGetExamBundle, GetExamBundleMsg{Epoch: 0})
		_ = writeFrame(stalledConn, MsgGetExamBundle, GetExamBundleMsg{Epoch: uint64(1 + (i % 12))})
		sampleQueued()
	}
	for i := 0; i < 10; i++ {
		_ = writeFrame(stalledConn, MsgGetChunks, GetChunksMsg{Hashes: []ncrypto.Hash{chunkHash}})
		sampleQueued()
	}

	// Give server readLoop time to process all inbound requests while writeLoop
	// is blocked on the non-reading socket.
	for i := 0; i < 10; i++ {
		time.Sleep(25 * time.Millisecond)
		sampleQueued()
	}

	t.Logf("non-reading peer maxObservedQueued=%d bytes (cap=%d bytes)", maxObservedQueued, maxAllowedQueuedBytes)
	if maxObservedQueued > maxAllowedQueuedBytes {
		t.Fatalf("per-connection queued memory exceeded bound under block/exam spam: got %d bytes > %d bytes",
			maxObservedQueued, maxAllowedQueuedBytes)
	}

	// Confirm the non-reading peer is disconnected by write-progress stall timeout
	// (no hang) and Close leaves zero leaked goroutines.
	discDeadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(discDeadline) && server.PeerCount() > 0 {
		time.Sleep(25 * time.Millisecond)
	}
	if server.PeerCount() != 0 {
		t.Fatalf("expected non-reading spam peer to disconnect on write stall, PeerCount=%d", server.PeerCount())
	}

	if err := server.Close(); err != nil {
		t.Fatalf("server.Close: %v", err)
	}
	_ = stalledConn.Close()

	// Allow runtime to reap exiting goroutines and verify no goroutine leak.
	leakDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(leakDeadline) {
		runtime.Gosched()
		if runtime.NumGoroutine() <= goroutinesBefore+2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > goroutinesBefore+2 {
		t.Fatalf("goroutine leak after disconnect + Close: before=%d after=%d", goroutinesBefore, after)
	}
}

// TestP2PAsyncSend_MergeHeightRangeDeduplicatesAndBounds checks unit properties
// of on-demand height range merging (duplicate, overlapping, adjacent, and
// disjoint-cap behavior).
func TestP2PAsyncSend_MergeHeightRangeDeduplicatesAndBounds(t *testing.T) {
	var r []heightRange
	r = mergeHeightRange(r, 1, 128, 4, false)
	r = mergeHeightRange(r, 1, 128, 4, false)   // exact duplicate
	r = mergeHeightRange(r, 64, 150, 4, false)  // overlapping
	r = mergeHeightRange(r, 151, 200, 4, false) // adjacent
	if len(r) != 1 || r[0].start != 1 || r[0].end != 200 {
		t.Fatalf("expected single merged range [1,200], got %+v", r)
	}

	// Disjoint cap for MsgGetBlocks (coalesceOverflow=false) ignores excess.
	r = mergeHeightRange(r, 300, 310, 4, false)
	r = mergeHeightRange(r, 400, 410, 4, false)
	r = mergeHeightRange(r, 500, 510, 4, false)
	r = mergeHeightRange(r, 600, 610, 4, false) // exceeds cap 4 -> ignored
	if len(r) != 4 || r[3].end != 510 {
		t.Fatalf("expected 4 bounded disjoint ranges ending at 510, got %+v", r)
	}

	// Coalescing mode (BroadcastBlock recovery) never drops a new height.
	var b []heightRange
	for i := uint64(1); i <= 6; i++ {
		b = mergeHeightRange(b, i*10, i*10, 4, true)
	}
	if len(b) > 4 {
		t.Fatalf("coalescing mode exceeded cap: %+v", b)
	}
	if b[len(b)-1].end != 60 {
		t.Fatalf("coalescing mode dropped latest broadcast height 60: %+v", b)
	}
}

// TestP2PAsyncSend_MaxPendingChunkRequestsGuard verifies that a single
// connection rejects additional on-demand DAS chunk requests once its pending
// chunkPullQ reaches maxPendingChunkRequests (neither growing chunkPullQ nor
// increasing queuedBytes). Changing `len(w.chunkPullQ) >= maxPendingChunkRequests`
// to `false` in p2p/peer.go MUST fail this test.
func TestP2PAsyncSend_MaxPendingChunkRequestsGuard(t *testing.T) {
	serverSide, clientSide := net.Pipe()
	defer clientSide.Close()
	gc := newGatedConn(serverSide)

	w := newAsyncPeerWriter(gc, 5*time.Second, 5*time.Second, 16, 1024*1024, 16, 1024*1024)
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

	// Park frame #0 inside gc.Write so writeLoop cannot drain chunkPullQ.
	if err := w.enqueue(MsgHello, make([]byte, 16), nil); err != nil {
		t.Fatalf("enqueue park frame: %v", err)
	}
	select {
	case <-gc.inWriteC:
	case <-time.After(time.Second):
		t.Fatal("writeLoop did not park in Write")
	}

	for i := 0; i < maxPendingChunkRequests; i++ {
		h := ncrypto.DomainHash("chunk-cap-guard", []byte{byte(i)})
		if err := w.enqueueChunkHashes([]ncrypto.Hash{h}); err != nil {
			t.Fatalf("enqueueChunkHashes #%d (below cap %d) failed: %v", i, maxPendingChunkRequests, err)
		}
	}

	w.mu.Lock()
	lenAtCap := len(w.chunkPullQ)
	w.mu.Unlock()
	if lenAtCap != maxPendingChunkRequests {
		t.Fatalf("expected chunkPullQ len=%d at cap, got %d", maxPendingChunkRequests, lenAtCap)
	}
	bytesAtCap := w.queuedBytes()

	// Additional requests beyond maxPendingChunkRequests MUST be rejected and
	// MUST NOT grow chunkPullQ or queuedBytes.
	for i := 0; i < 4; i++ {
		h := ncrypto.DomainHash("chunk-cap-overflow", []byte{byte(i)})
		if err := w.enqueueChunkHashes([]ncrypto.Hash{h}); !errors.Is(err, ErrSendQueueFull) {
			t.Fatalf("enqueueChunkHashes overflow #%d MUST return ErrSendQueueFull, got %v", i, err)
		}
		w.mu.Lock()
		gotLen := len(w.chunkPullQ)
		w.mu.Unlock()
		if gotLen != maxPendingChunkRequests {
			t.Fatalf("chunkPullQ grew past maxPendingChunkRequests (%d): got %d", maxPendingChunkRequests, gotLen)
		}
		if gotBytes := w.queuedBytes(); gotBytes != bytesAtCap {
			t.Fatalf("queuedBytes grew after hitting maxPendingChunkRequests: got %d, want %d", gotBytes, bytesAtCap)
		}
	}
}

// TestP2PAsyncSend_GapGetBlocksCoalescingGuard verifies outbound gap-triggered
// MsgGetBlocks coalescing (lastGapGetBlocksH / lastGapGetBlocksAt):
//  1. Multiple out-of-order future blocks for the same missing height within
//     500ms trigger exactly ONE MsgGetBlocks.
//  2. Changing the missing height triggers MsgGetBlocks immediately even within
//     the 500ms window, while coalescing subsequent duplicates for the new height.
//  3. After >= 500ms at the same missing height, another MsgGetBlocks is sent
//     and subsequent bursts are coalesced again.
//
// Changing the two 500ms time checks in p2p/peer.go to `true` MUST fail this test.
func TestP2PAsyncSend_GapGetBlocksCoalescingGuard(t *testing.T) {
	proposer := p2pSecKey(t, "gap-coalesce-proposer")
	ch, err := ledger.NewChain(
		ledger.DefaultTestnetSchedule(),
		protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()),
		proposer,
		map[ncrypto.Address]uint64{proposer.Address: 100_000_000_000},
		testfixtures.NewBigramBrain(),
	)
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}

	node := newListeningPeerNode(t, "gap-coalesce-node", ch, nil)
	defer node.Close()

	conn, err := net.DialTimeout("tcp", node.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial node: %v", err)
	}
	defer conn.Close()

	hello := HelloMsg{
		ProtocolVersion: CurrentProtocolVersion,
		MinPeerVersion:  DefaultMinPeerVersion,
		NetworkID:       node.NetworkID,
		PeerID:          "gap-coalesce-peer",
		GenesisHash:     ch.GenesisHash(),
		PolicyHash:      ch.Policy().PolicyHash(),
		Height:          0,
	}
	if err := writeFrame(conn, MsgHello, hello); err != nil {
		t.Fatalf("write MsgHello: %v", err)
	}

	getBlocksCh := make(chan uint64, 64)
	peersCh := make(chan struct{}, 16)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			msgType, payload, err := readFrame(conn)
			if err != nil {
				return
			}
			switch msgType {
			case MsgGetBlocks:
				var req GetBlocksMsg
				if decErr := gob.NewDecoder(bytes.NewReader(payload)).Decode(&req); decErr == nil {
					getBlocksCh <- req.FromHeight
				}
			case MsgPeers:
				select {
				case peersCh <- struct{}{}:
				default:
				}
			}
		}
	}()
	defer func() {
		_ = conn.Close()
		<-readerDone
	}()

	// Wait until handshake completes and fence readLoop/writeLoop via MsgGetPeers -> MsgPeers.
	// MsgGetBlocks uses highQ while MsgPeers uses lowQ, so receiving MsgPeers
	// proves all earlier inbound frames were processed AND all earlier MsgGetBlocks
	// were already written and received.
	waitBarrier := func(label string) {
		t.Helper()
		if err := writeFrame(conn, MsgGetPeers, GetPeersMsg{MaxCount: 1}); err != nil {
			t.Fatalf("write MsgGetPeers (%s): %v", label, err)
		}
		select {
		case <-peersCh:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for MsgPeers barrier (%s)", label)
		}
	}
	drainGetBlocks := func() []uint64 {
		var out []uint64
		for {
			select {
			case h := <-getBlocksCh:
				out = append(out, h)
			default:
				return out
			}
		}
	}

	waitBarrier("post-handshake")
	drainGetBlocks()

	sendFutureBlock := func(h uint64) {
		t.Helper()
		blk := &ledger.Block{
			Header: ledger.BlockHeader{
				Height:        h,
				TimestampUnix: 1_800_000_000 + int64(h),
			},
		}
		wb, err := toWireBlock(blk)
		if err != nil {
			t.Fatalf("toWireBlock(h=%d): %v", h, err)
		}
		if err := writeFrame(conn, MsgBlock, *wb); err != nil {
			t.Fatalf("write future MsgBlock(h=%d): %v", h, err)
		}
	}

	// Phase 1: 5 distinct future blocks while local height=0 (needH=1) within 500ms
	// MUST coalesce into exactly 1 MsgGetBlocks{FromHeight: 1}.
	for h := uint64(3); h <= 7; h++ {
		sendFutureBlock(h)
	}
	waitBarrier("phase1-same-height-coalesced")
	got1 := drainGetBlocks()
	if len(got1) != 1 || got1[0] != 1 {
		t.Fatalf("phase 1: expected exactly 1 coalesced MsgGetBlocks{FromHeight:1} within 500ms, got %v", got1)
	}

	// Phase 2: advance local height 0 -> 1 (needH changes 1 -> 2) immediately inside
	// the 500ms window. Future blocks MUST immediately trigger MsgGetBlocks{FromHeight:2}
	// exactly once (coalescing the remaining 2 future blocks for height 2).
	node.chainMu.Lock()
	ts1 := node.Chain.Tip().Header.TimestampUnix + 10
	if _, err := node.Chain.ProduceBlock(proposer, ts1); err != nil {
		node.chainMu.Unlock()
		t.Fatalf("ProduceBlock(1): %v", err)
	}
	node.chainMu.Unlock()

	for h := uint64(8); h <= 10; h++ {
		sendFutureBlock(h)
	}
	waitBarrier("phase2-height-changed")
	got2 := drainGetBlocks()
	if len(got2) != 1 || got2[0] != 2 {
		t.Fatalf("phase 2: expected exactly 1 immediate MsgGetBlocks{FromHeight:2} after height change, got %v", got2)
	}

	// Phase 3: after >= 500ms at the same missing height (needH=2), a new future-block
	// burst MUST emit 1 more MsgGetBlocks{FromHeight:2} and coalesce duplicates.
	time.Sleep(550 * time.Millisecond)
	for h := uint64(11); h <= 13; h++ {
		sendFutureBlock(h)
	}
	waitBarrier("phase3-after-500ms")
	got3 := drainGetBlocks()
	if len(got3) != 1 || got3[0] != 2 {
		t.Fatalf("phase 3: expected exactly 1 MsgGetBlocks{FromHeight:2} after >=500ms window, got %v", got3)
	}
}
