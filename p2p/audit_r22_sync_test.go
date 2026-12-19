package p2p

import (
	"bytes"
	"encoding/gob"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/noegesis/noegesis/ledger"
)

type r22Link struct {
	addr       string
	conns      atomic.Int32
	cut        atomic.Bool
	resumeFrom atomic.Uint64
}

// r22Proxy preserves the production TCP framing. In the resume case the
// first connection ends immediately after exactly cutAfter complete blocks.
func r22Proxy(t *testing.T, dst string, bps, cutAfter int, halfApplied, pageScheduled <-chan struct{}) *r22Link {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	link := &r22Link{addr: ln.Addr().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			id := link.conns.Add(1)
			s, err := net.Dial("tcp", dst)
			if err != nil {
				c.Close()
				continue
			}
			_ = s.(*net.TCPConn).SetReadBuffer(64 << 10)
			go func() {
				defer s.Close()
				defer c.Close()
				if cutAfter > 0 && id > 1 {
					// Observe the actual request on the new socket. A fresh download
					// from height 1 must not pass just because it eventually catches up.
					r := io.TeeReader(c, s)
					for {
						typ, body, err := readFrame(r)
						if err != nil {
							return
						}
						if typ == MsgGetBlocks {
							var req GetBlocksMsg
							if gob.NewDecoder(bytes.NewReader(body)).Decode(&req) != nil {
								return
							}
							link.resumeFrom.Store(req.FromHeight)
							break
						}
					}
				}
				_, _ = io.Copy(s, c)
			}()
			go func() {
				defer s.Close()
				defer c.Close()
				if pageScheduled != nil {
					// Backpressure must be applied here, before the client's read-ahead
					// buffer. Otherwise it can drain an eager best-effort response.
					r := io.TeeReader(s, c)
					for {
						typ, _, err := readFrame(r)
						if err != nil {
							return
						}
						if typ == MsgBlock {
							break
						}
					}
					select {
					case <-pageScheduled:
					case <-t.Context().Done():
						return
					}
				}
				if cutAfter > 0 && id == 1 {
					r := io.TeeReader(s, c)
					for n := 0; n < cutAfter; {
						typ, _, err := readFrame(r)
						if err != nil {
							return
						}
						if typ == MsgBlock {
							n++
						}
					}
					// A successful proxy write does not imply the client has
					// applied the block. Hold back the next frame until it has.
					select {
					case <-halfApplied:
						link.cut.Store(true)
					case <-t.Context().Done():
					}
					return
				}
				buf := make([]byte, 16<<10)
				sent := 0
				for {
					n, err := s.Read(buf)
					if n > 0 {
						if _, e := c.Write(buf[:n]); e != nil {
							return
						}
						if bps > 0 {
							// A smooth 20 Mbit/s stream never needs a 1s write deadline.
							// Include a single brief pause during bulk transfer so the test
							// also catches a 1s idle deadline, well below the default 5s.
							if sent < 1<<20 && sent+n >= 1<<20 {
								time.Sleep(2 * time.Second)
							}
							time.Sleep(time.Duration(n) * time.Second / time.Duration(bps))
						}
						sent += n
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return link
}

func TestAuditR22_FreshSyncCompletes(t *testing.T) {
	t.Run("PageLargerThanSendQueue", func(t *testing.T) { r22FreshSync(t, 150, 110, 0, 0) })
	t.Run("HonestSlowLink", func(t *testing.T) { r22FreshSync(t, 127, 125, 2_500_000, 0) })
	t.Run("ResumeAfterDisconnect", func(t *testing.T) { r22FreshSync(t, 20, 4, 0, 10) })
}

// Opt-in only. Contend for the two Ps during sync, never fixture creation.
func r22Load(t *testing.T) {
	if os.Getenv("NOEGESIS_R22_CPU_LOAD") != "1" {
		return
	}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
			}
		}()
	}
	t.Cleanup(func() { close(stop); wg.Wait() })
}

func r22QueuedBytes(p *PeerNode) int {
	total := 0
	for _, pc := range p.connectedPeers(nil) {
		total += pc.queuedBytes()
	}
	return total
}

func r22FreshSync(t *testing.T, nb, ntx, bps, cutAfter int) {
	// On darwin/arm64 with -race, GOMAXPROCS=2 and four busy goroutines,
	// decode-to-apply for 18 x 110 transfers was median 2.69s, max 4.58s.
	// Allow >4x that maximum for scheduling, GC and a new page/connection.
	// This watchdog never changes a peer's own socket deadlines.
	const maxProgressGap = 20 * time.Second
	const maxSyncTotal = 10 * time.Minute

	build := time.Now()
	src, prop, alloc, blocks := buildLargeValidHistory(t, nb, ntx)
	var total, page r22Count
	for i, b := range blocks {
		wb, err := toWireBlock(b)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeFrame(&total, MsgBlock, wb); err != nil {
			t.Fatal(err)
		}
		if i < MaxBlocksPerResponse {
			page = total
		}
	}
	if nb > MaxBlocksPerResponse && int(page) <= DefaultSendLowMaxBytes {
		t.Fatalf("first page %d bytes must exceed queue %d", page, DefaultSendLowMaxBytes)
	}
	server, client := NewPeerNode("r22-server", src), NewPeerNode("r22-client", cloneHistoryChain(t, prop, alloc, nil))
	t.Logf("history setup=%v blocks=%d tx/block=%d bytes=%d firstPage=%d limit=%d B/s", time.Since(build), nb, ntx, total, page, bps)

	// Height() can itself block behind verification under chainMu. Observe
	// commits after unlock, with timestamps independent of watchdog scheduling.
	type progress struct {
		height uint64
		at     time.Time
	}
	applied := make(chan progress, nb+1)
	halfApplied := make(chan struct{})
	// Echo the first decoded block on the same connection. The server
	// cannot decode it until its read loop has finished servicing GetBlocks.
	// This prevents a fast reader from draining an oversized eager response
	// as it is enqueued, without a bandwidth cap or a scheduling sleep.
	var pageScheduled chan struct{}
	if nb > MaxBlocksPerResponse {
		pageScheduled = make(chan struct{})
		var once sync.Once
		server.onBlockDecodedForTest = func(height uint64) {
			if height == 1 {
				once.Do(func() { close(pageScheduled) })
			}
		}
		client.onBlockDecodedForTest = func(height uint64) {
			if height == 1 {
				client.BroadcastBlock(blocks[0], nil)
			}
		}
	}
	client.OnBlockApplied = func(b *ledger.Block) {
		applied <- progress{b.Header.Height, time.Now()}
		if b.Header.Height == uint64(cutAfter) {
			close(halfApplied)
		}
	}
	for _, p := range []*PeerNode{server, client} {
		p.DisableAutoTimers, p.DisablePBTSClock = true, true
		if err := p.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		defer p.Close()
	}
	link := r22Proxy(t, server.Addr(), bps, cutAfter, halfApplied, pageScheduled)
	if cutAfter > 0 {
		client.AddPersistentPeers([]string{link.addr})
	}
	if err := client.Connect(link.addr); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if cutAfter > 0 {
		client.StartReconnectLoop(100*time.Millisecond, time.Second)
	}
	r22Load(t)
	last := progress{at: start}
	report := func(reason string) {
		t.Logf("%s height=%d/%d sinceProgress=%v sync=%v peers(server/client)=%d/%d bans=%d/%d proxy=%d queuedBytes=%d/%d cut=%t resumeFrom=%d",
			reason, last.height, nb, time.Since(last.at), time.Since(start),
			server.PeerCount(), client.PeerCount(), server.BannedCount(), client.BannedCount(),
			link.conns.Load(), r22QueuedBytes(server), r22QueuedBytes(client), link.cut.Load(), link.resumeFrom.Load())
	}
	fail := func(reason string) { report(reason); t.FailNow() }
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	connected := false
	for last.height < uint64(nb) {
		select {
		case next := <-applied:
			if next.height != last.height+1 {
				fail("non-contiguous progress")
			}
			if next.at.Sub(last.at) >= maxProgressGap {
				fail("stalled before next block")
			}
			last = next
		case <-tick.C:
			if len(applied) == 0 && time.Since(last.at) >= maxProgressGap {
				fail("stalled")
			}
		}
		if time.Since(start) >= maxSyncTotal {
			fail("total sync cap")
		}
		if server.BannedCount() != 0 || client.BannedCount() != 0 {
			fail("peer banned")
		}
		if bps > 0 {
			// PeerCount excludes pending handshakes. Once established neither
			// side may lose the connection, even if the final blocks are buffered.
			up := client.PeerCount() > 0 && server.PeerCount() > 0
			if (connected || last.height > 0) && !up || link.conns.Load() > 1 {
				fail("slow link disconnected")
			}
			connected = connected || up
		}
	}
	if cutAfter > 0 && (!link.cut.Load() || link.conns.Load() != 2 || link.resumeFrom.Load() != uint64(cutAfter+1)) {
		fail("did not resume at the first missing block")
	}
	if client.Height() != uint64(nb) {
		fail("unexpected final height")
	}
	report("complete")
}

type r22Count int

func (z *r22Count) Write(b []byte) (int, error) { *z += r22Count(len(b)); return len(b), nil }
