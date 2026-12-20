package p2p

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	"github.com/noegesis/noegesis/ledger"
)

// A synchronous pipe provides no hidden kernel receive buffer. The second
// block write therefore depends on an actual read during verification of #1.
func TestAuditR22_SlowBlockApplication(t *testing.T) {
	src, prop, alloc, _ := buildLargeValidHistory(t, 3, 1)
	server := NewPeerNode("paused-server", src)
	client := NewPeerNode("paused-client", cloneHistoryChain(t, prop, alloc, nil))
	defer server.Close()
	defer func() {
		client.Close()
		if n := client.syncReads.used.Load(); n != 0 {
			t.Errorf("queued bytes after close: %d", n)
		}
	}()
	for _, p := range []*PeerNode{server, client} {
		p.DisableAutoTimers, p.DisablePBTSClock = true, true
	}
	applied := make(chan uint64, 3)
	client.OnBlockApplied = func(b *ledger.Block) { applied <- b.Header.Height }
	client.onBlockDecodedForTest = func(h uint64) {
		if h == 1 {
			time.Sleep(DefaultSendStallTimeout + time.Second)
		}
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if !server.attachConn(a, "", true) || !client.attachConn(b, "", false) {
		t.Fatal("attach pipe")
	}
	timer := time.NewTimer(20 * time.Second)
	defer timer.Stop()
	for want := uint64(1); want <= 3; want++ {
		select {
		case h := <-applied:
			if h != want || server.PeerCount() != 1 || client.PeerCount() != 1 || server.BannedCount() != 0 || client.BannedCount() != 0 {
				t.Fatalf("want=%d height=%d peers=%d/%d bans=%d/%d", want, h, server.PeerCount(), client.PeerCount(), server.BannedCount(), client.BannedCount())
			}
		case <-timer.C:
			t.Fatalf("waiting for %d, peers=%d/%d", want, server.PeerCount(), client.PeerCount())
		}
	}
}

// Mixed messages must not leapfrog the block ahead of them. A truncated
// final frame must release its reservation and end the batch with an error.
func TestSyncReadOrderAndError(t *testing.T) {
	var b syncReadBudget
	r, w := net.Pipe()
	defer r.Close()
	defer w.Close()
	q := b.readSyncBatch(r, time.Second*5, time.Second*5, nil)
	go func() {
		defer w.Close()
		_, _ = w.Write([]byte{0, 0, 0, 2, MsgBlock, 1, 0, 0, 0, 2, MsgGetPeers, 2, 0, 0, 0, 2, MsgBlock, 3, 0, 0, 0, 3, MsgBlock})
	}()
	for i, typ := range []byte{MsgBlock, MsgGetPeers, MsgBlock} {
		f, ok := <-q
		if !ok || f.err != nil || f.typ != typ || len(f.payload) != 1 || f.payload[0] != byte(i+1) {
			t.Fatalf("frame %d: %+v", i, f)
		}
		b.used.Add(-f.charge())
	}
	if f, ok := <-q; !ok || f.err != io.ErrUnexpectedEOF {
		t.Fatalf("missing terminal read error: %+v", f)
	}
	if _, ok := <-q; ok || b.used.Load() != 0 {
		t.Fatalf("batch did not close cleanly, bytes=%d", b.used.Load())
	}
}

// Simulate another connection using all but one byte of the shared budget.
// A full queue cannot consume, drop, or reorder the next frame's payload.
func TestSyncReadBudgetHandoff(t *testing.T) {
	var b syncReadBudget
	if !b.reserve(syncReadLimit-1) || b.reserve(2) {
		t.Fatal("budget boundary")
	}
	r, w := net.Pipe()
	defer r.Close()
	defer w.Close()
	q := b.readSyncBatch(r, 5*time.Second, 5*time.Second, nil)
	go func() { _, _ = w.Write([]byte{0, 0, 0, 2, MsgBlock, 4, 0, 0, 0, 1, MsgGetPeers}) }()
	f, ok := <-q
	if !ok || f.size != 2 || f.err != nil || f.payload != nil {
		t.Fatalf("expected header handoff, got %+v", f)
	}
	if _, ok := <-q; ok || b.used.Load() != syncReadLimit-1 {
		t.Fatal("prefetched past budget")
	}
	typ, body, err := readBoundedFrameBody(r, f.size)
	if err != nil || typ != MsgBlock || len(body) != 1 || body[0] != 4 {
		t.Fatalf("handed-off frame %d %x %v", typ, body, err)
	}
	if typ, _, err := readFrameWithTimeout(r, 5*time.Second, 5*time.Second); err != nil || typ != MsgGetPeers {
		t.Fatalf("next frame %d %v", typ, err)
	}
}

func TestSyncReadCountLimit(t *testing.T) {
	var b syncReadBudget
	r, w := net.Pipe()
	defer r.Close()
	defer w.Close()
	q := b.readSyncBatch(r, 5*time.Second, 5*time.Second, nil)
	go func() { _, _ = w.Write(bytes.Repeat([]byte{0, 0, 0, 1, MsgBlock}, MaxBlocksPerResponse+1)) }()
	count := 0
	for f := range q {
		if f.err != nil || f.typ != MsgBlock || f.charge() != 1 {
			t.Fatalf("frame %d: %+v", count, f)
		}
		count++
		b.used.Add(-f.charge())
	}
	if count != MaxBlocksPerResponse || b.used.Load() != 0 {
		t.Fatalf("count=%d charge=%d", count, b.used.Load())
	}
	if typ, _, err := readFrameWithTimeout(r, 5*time.Second, 5*time.Second); err != nil || typ != MsgBlock {
		t.Fatalf("next frame %d %v", typ, err)
	}
}

// A full budget does not grant a new deadline after the handoff.
func TestSyncReadHandoffDeadline(t *testing.T) {
	var b syncReadBudget
	b.reserve(syncReadLimit)
	r, w := net.Pipe()
	defer r.Close()
	defer w.Close()
	q := b.readSyncBatch(r, 5*time.Second, 50*time.Millisecond, nil)
	go func() { _, _ = w.Write([]byte{0, 0, 0, 1}) }()
	f := <-q
	if f.size != 1 {
		t.Fatalf("expected header handoff: %+v", f)
	}
	// Bound this test even if a regression leaves the 5 s header deadline.
	start := time.Now()
	_, _, err := readBoundedFrameBody(r, f.size)
	if e, ok := err.(net.Error); !ok || !e.Timeout() || time.Since(start) > 3*time.Second {
		t.Fatalf("body deadline not preserved: %v elapsed=%v", err, time.Since(start))
	}
}

// Stop with complete control frames queued and the next body still in flight.
// The pipe cannot accept the last header until both frames have been queued.
func TestSyncReadShutdown(t *testing.T) {
	_, prop, alloc, blocks := buildLargeValidHistory(t, 3, 1)
	client := NewPeerNode("shutdown", cloneHistoryChain(t, prop, alloc, nil))
	client.DisableAutoTimers, client.DisablePBTSClock = true, true
	client.onBlockDecodedForTest = func(uint64) { <-client.closed }
	r, w := net.Pipe()
	defer client.Close()
	defer w.Close()
	pc := &peerConn{conn: r, helloSeen: true, remoteHeight: 3}
	client.peers[pc] = struct{}{}
	client.wg.Add(1)
	go client.readLoop(pc)
	_ = w.SetWriteDeadline(time.Now().Add(5 * time.Second))
	wb, err := toWireBlock(blocks[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(w, MsgBlock, wb); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte{0, 0, 0, 1, MsgGetPeers, 0, 0, 0, 1, MsgGetPeers, 0, 0, 0, 2}); err != nil {
		t.Fatal(err)
	}
	if n := client.syncReads.used.Load(); n < 2 {
		t.Fatalf("expected two queued frames, got %d bytes", n)
	}
	client.Close()
	if n := client.syncReads.used.Load(); n != 0 {
		t.Fatalf("leaked %d bytes on shutdown", n)
	}
}

// The three small blocks each fit in a single writer chunk. Split off the
// header of block 2. A net.Pipe write returns only once the peer has read it.
type r22HandoffWriter struct {
	net.Conn
	cipherLengths map[int]bool
	blocks        int
	secondHeader  chan struct{}
}

func (w *r22HandoffWriter) Write(p []byte) (int, error) {
	if (w.cipherLengths == nil && len(p) > 4 && p[4] == MsgBlock) || w.cipherLengths[len(p)] {
		w.blocks++
		if w.blocks == 2 {
			n, err := w.Conn.Write(p[:4])
			if err != nil {
				return n, err
			}
			close(w.secondHeader)
			m, err := w.Conn.Write(p[4:])
			return n + m, err
		}
	}
	return w.Conn.Write(p)
}

func TestAuditR22_SyncReadHandoffThroughReadLoop(t *testing.T) {
	runAuditR22_SyncReadHandoffThroughReadLoop(t, false)
}

func runAuditR22_SyncReadHandoffThroughReadLoop(t *testing.T, v11 bool) {
	src, prop, alloc, blocks := buildLargeValidHistory(t, 3, 1)
	server := NewPeerNode("handoff-server", src)
	client := NewPeerNode("handoff-client", cloneHistoryChain(t, prop, alloc, nil))
	defer server.Close()
	const held = syncReadLimit - 1
	if !client.syncReads.reserve(held) {
		t.Fatal("reserve sync read budget")
	}
	defer func() {
		client.Close()
		if n := client.syncReads.used.Load(); n != held {
			t.Errorf("after close: used=%d want=%d", n, held)
		}
		client.syncReads.used.Add(-held)
	}()
	for _, p := range []*PeerNode{server, client} {
		p.DisableAutoTimers, p.DisablePBTSClock = true, true
		if v11 {
			enable19(t, p)
		}
	}

	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	writer := &r22HandoffWriter{Conn: a, secondHeader: make(chan struct{})}
	if v11 {
		writer.cipherLengths = blockFrameSizes19(t, blocks)
	}
	// Hold readLoop inside block 1 until the batch reader takes header 2.
	// Only one byte is free, so it cannot reserve the body. Applying blocks
	// 2 and 3 in order requires readLoop to finish the handed-off frame.
	client.onBlockDecodedForTest = func(h uint64) {
		if h == 1 {
			select {
			case <-writer.secondHeader:
			case <-client.closed:
			}
		}
	}
	applied := make(chan uint64, 3)
	client.OnBlockApplied = func(b *ledger.Block) { applied <- b.Header.Height }
	if !server.attachConn(writer, "", true) || !client.attachConn(b, "", false) {
		t.Fatal("attach pipe")
	}
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	for want := uint64(1); want <= 3; want++ {
		select {
		case h := <-applied:
			if h != want {
				t.Fatalf("applied height=%d want=%d", h, want)
			}
		case <-timer.C:
			t.Fatalf("waiting for height %d, peers=%d/%d bans=%d/%d", want, server.PeerCount(), client.PeerCount(), server.BannedCount(), client.BannedCount())
		}
	}
	if server.PeerCount() != 1 || client.PeerCount() != 1 || server.BannedCount() != 0 || client.BannedCount() != 0 {
		t.Fatalf("peers=%d/%d bans=%d/%d", server.PeerCount(), client.PeerCount(), server.BannedCount(), client.BannedCount())
	}
}
