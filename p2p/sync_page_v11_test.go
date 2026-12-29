package p2p

import (
	"bytes"
	"crypto/sha256"
	"encoding/gob"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/noegesis/noegesis/ledger"
)

// A v11 session still carries the existing chain up to item 22. Fill
// each block with real signed transfers, then replay through the TCP
// reader and its ordinary verifier. Capture the request in effect at
// each application, rather than inferring page count from the byte cap.
func TestV11_16_LateJoiner(t *testing.T) {
	const blocks = 9
	src, prop, alloc, history := buildLargeValidHistory(t, blocks, 1556)
	for _, block := range history {
		n, err := ledger.CheckBlockTxBytesV11(block.Txs)
		if err != nil || n < ledger.MaxBlockTxBytes-32*1024 {
			t.Fatalf("height %d: canonical bytes %d, err %v", block.Header.Height, n, err)
		}
	}
	server := NewPeerNode("history", src)
	client := NewPeerNode("joining", cloneHistoryChain(t, prop, alloc, nil))
	for _, p := range []*PeerNode{server, client} {
		p.DisableAutoTimers, p.DisablePBTSClock = true, true
		enable19(t, p)
		start19(t, p)
	}
	type applied struct{ height, from uint64 }
	heights := make(chan applied, blocks)
	client.OnBlockApplied = func(b *ledger.Block) {
		var from uint64
		peers := client.connectedPeers(nil)
		client.syncRequests.mu.Lock()
		if len(peers) == 1 && peers[0].request != nil {
			from = peers[0].request.from
		}
		client.syncRequests.mu.Unlock()
		heights <- applied{b.Header.Height, from}
	}
	if err := client.Connect(server.Addr()); err != nil {
		t.Fatal(err)
	}
	var pages []uint64
	for want := uint64(1); want <= blocks; want++ {
		select {
		case got := <-heights:
			if got.height != want || got.from == 0 {
				t.Fatalf("height %d: %+v", want, got)
			}
			if len(pages) == 0 || pages[len(pages)-1] != got.from {
				pages = append(pages, got.from)
			}
		case <-time.After(SyncPageTimeout):
			t.Fatalf("waiting for %d, peers %d/%d", want, client.PeerCount(), server.PeerCount())
		}
	}
	t.Logf("page starts %v, final height %d", pages, client.Height())
	if len(pages) < 3 || client.PeerCount() != 1 || server.PeerCount() != 1 ||
		client.BannedCount() != 0 || server.BannedCount() != 0 {
		t.Fatal("late join did not complete three pages on the original connection")
	}
	wait19(t, "final page end", func() bool {
		peers := client.connectedPeers(nil)
		return len(peers) == 1 && !client.syncRequests.outstanding(peers[0])
	})
	client.Close()
	if client.syncReads.used.Load() != 0 {
		t.Fatal("read credit leaked")
	}
}

func TestV11_16_RequestSlots(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := new(syncRequestsV11)
		peers := make([]*peerConn, 3)
		for i := range peers {
			pc := &peerConn{pages: q, writer: newAsyncPeerWriter(nil, 0, 0, 0, 0, 0, 0)}
			peers[i] = pc
			if err := pc.send(MsgGetBlocks, GetBlocksMsg{FromHeight: 1}); err != nil {
				t.Fatal(err)
			}
			defer q.disconnect(pc)
		}
		if !q.outstanding(peers[0]) || !q.outstanding(peers[1]) || q.outstanding(peers[2]) {
			t.Fatal("expected two slots and a waiting connection")
		}
		if err := peers[0].sendWithOnDrop(MsgGetBlocks, GetBlocksMsg{FromHeight: 2}, nil); err != nil {
			t.Fatal(err)
		}
		time.Sleep(SyncPageTimeout)
		synctest.Wait()
		if !q.outstanding(peers[0]) || !q.outstanding(peers[1]) {
			t.Fatal("unsent requests timed out in the writer queue")
		}
		for _, pc := range peers[:2] {
			w := pc.writer.(*asyncPeerWriter)
			frame, _ := w.highQ.pop()
			frame.onSent()
		}
		time.Sleep(SyncPageTimeout)
		synctest.Wait()
		if !q.outstanding(peers[2]) || !q.outstanding(peers[0]) || q.outstanding(peers[1]) || peers[0].request.from != 2 {
			t.Fatal("timed-out slots did not admit queued requests")
		}
		q.disconnect(peers[0])
		if q.active != 1 || peers[0].score+peers[1].score+peers[2].score != 0 {
			t.Fatal("disconnect leaked a slot or caused a penalty")
		}
	})
}

func TestV11_16_PageFrames(t *testing.T) {
	for _, tc := range []struct {
		name                                                 string
		blocks, blockLen, bundleLen, wantBlocks, wantBundles int
	}{
		{"exact", 3, MaxFrameBytes, 0, 2, 0},
		{"oneOver", 3, MaxFrameBytes, 1, 1, 0},
		{"firstPair", 2, MaxFrameBytes, MaxFrameBytes, 1, 1},
		{"count", 129, 1, 0, 128, 0},
		{"bundles", 129, 1, 1, 128, 64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := net.Pipe()
			i, r := v11Configs(t)
			tx, rx := v11Connected(t, a, b, i, r)
			w := newAsyncPeerWriter(a, 0, 0, 0, 0, 0, 0)
			w.session = &peerSession{tx}
			w.pull.tip = func() uint64 { return uint64(tc.blocks) }
			w.pull.blockEpoch = func(h uint64) (uint64, bool) { return h, true }
			block := make([]byte, 4+tc.blockLen)
			block[4] = MsgBlock
			w.pull.fetchBlock = func(uint64) ([]byte, bool) { return block, true }
			bundle := make([]byte, 4+tc.bundleLen)
			if tc.bundleLen != 0 {
				bundle[4] = MsgExamBundle
			}
			w.pull.fetchExamBundle = func(epoch uint64, _ bool) ([]byte, bool) {
				// The second pair in oneOver costs exactly MaxFrameBytes+1.
				return bundle, tc.bundleLen != 0 && (tc.name != "oneOver" || epoch == 2)
			}
			w.enqueuePage(1)
			done := make(chan struct{})
			go func() { defer close(done); w.runWriteLoop() }()
			defer func() { w.closeSend(); <-done }()
			_ = b.SetReadDeadline(time.Now().Add(30 * time.Second))
			var blocks, bundles, size int
			var prev byte
			for {
				typ, payload, err := rx.ReadMsg()
				if err != nil {
					t.Fatal(err)
				}
				if typ == MsgBlocksEnd {
					var end BlocksEndMsg
					if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&end); err != nil {
						t.Fatal(err)
					}
					if prev != MsgBlock || end != (BlocksEndMsg{1, uint64(tc.wantBlocks), uint64(tc.blocks)}) ||
						blocks != tc.wantBlocks || bundles != tc.wantBundles || size > MaxSyncPageBytes {
						t.Fatalf("end=%+v blocks=%d bundles=%d bytes=%d", end, blocks, bundles, size)
					}
					break
				}
				size += len(payload) + 1
				switch typ {
				case MsgExamBundle:
					bundles++
				case MsgBlock:
					blocks++
					if blocks <= tc.wantBundles && prev != MsgExamBundle {
						t.Fatal("bundle did not immediately precede block")
					}
				default:
					t.Fatalf("unexpected frame %x", typ)
				}
				prev = typ
			}
		})
	}
}

func TestV11_16_ReadPastFrameCount(t *testing.T) {
	const framesPerPage = MaxBlocksPerResponse + MaxExamBundlesPerSync + 1
	const required = MaxSyncPagesInFlight*(MaxSyncPageBytes+framesPerPage*16) + 2*(MaxFrameBytes+16)
	if syncReadLimit < required {
		t.Fatalf("shared read budget %d is smaller than required %d", syncReadLimit, required)
	}
	a, b := net.Pipe()
	i, r := v11Configs(t)
	tx, rx := v11Connected(t, a, b, i, r)
	var budget syncReadBudget
	frames := budget.readSyncBatch(b, 5*time.Second, 5*time.Second, nil, &peerSession{rx})
	sent := make(chan error, 1)
	go func() {
		for i := range 256 {
			typ := MsgBlock
			if i >= 128 {
				typ = MsgExamBundle
			}
			if i >= 192 {
				typ = MsgGetPeers
			}
			if err := tx.WriteMsg(typ, nil); err != nil {
				sent <- err
				return
			}
		}
		sent <- tx.WriteMsg(MsgBlocksEnd, nil)
	}()
	select {
	case err := <-sent:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("blocked on frame count before page end")
	}
	var types []byte
	for f := range frames {
		if f.err != nil {
			t.Fatal(f.err)
		}
		budget.used.Add(-f.charge())
		types = append(types, f.typ)
	}
	if len(types) != 257 || types[256] != MsgBlocksEnd || slices.Contains(types[:256], MsgBlocksEnd) || budget.used.Load() != 0 {
		t.Fatal("lost or reordered a frame, or leaked credit")
	}
}

// A peer with the same advertised height can later report a higher tip,
// including an unsolicited handshake page or a reply after timeout.
func TestV11_16_PageEnd(t *testing.T) {
	src, _, _, _ := buildLargeValidHistory(t, 1, 1)
	p := NewPeerNode("receiver", src)
	enable19(t, p)
	start19(t, p)
	c := pipe19(t, p)
	s := &peerSession{session19(t, p, c)}
	pc := p.connectedPeers(nil)[0]
	send := func(end BlocksEndMsg) {
		t.Helper()
		if err := s.clientWrite(c, MsgBlocksEnd, end); err != nil {
			t.Fatal(err)
		}
	}
	read := func(typ byte) []byte {
		t.Helper()
		got, payload, err := s.ReadMsg()
		if err != nil || got != typ {
			t.Fatalf("got %x, want %x, err %v", got, typ, err)
		}
		return payload
	}
	barrier := func() {
		t.Helper()
		if err := s.clientWrite(c, MsgGetPeers, GetPeersMsg{}); err != nil {
			t.Fatal(err)
		}
		read(MsgPeers)
	}
	if err := s.WriteMsg(MsgBlocksEnd, []byte{0xff}); err != nil {
		t.Fatal(err)
	}
	send(BlocksEndMsg{1, 2, 1})
	barrier()
	p.peersMu.RLock()
	score := pc.score
	p.peersMu.RUnlock()
	if score != 70 {
		t.Fatalf("two malformed ends scored %d", score)
	}
	send(BlocksEndMsg{1, 2, 3}) // Local height 1 is below LastHeight.
	barrier()
	send(BlocksEndMsg{1, 1, 4})
	var req GetBlocksMsg
	if err := gob.NewDecoder(bytes.NewReader(read(MsgGetBlocks))).Decode(&req); err != nil || req.FromHeight != 2 {
		t.Fatalf("continuation %+v, err %v", req, err)
	}
	send(BlocksEndMsg{1, 1, 5})
	barrier()
	if !p.syncRequests.outstanding(pc) {
		t.Fatal("unmatched end released the outstanding request")
	}
	send(BlocksEndMsg{2, 2, 5})
	barrier()
	p.peersMu.RLock()
	score = pc.score
	p.peersMu.RUnlock()
	if score != 70 || p.syncRequests.outstanding(pc) || p.PeerCount() != 1 || p.BannedCount() != 0 {
		t.Fatal("valid ends caused a penalty, leaked a slot or continued past an unapplied block")
	}
}

func TestV11_16_ServerQueue(t *testing.T) {
	src, _, _, _ := buildLargeValidHistory(t, 3, 1)
	p := NewPeerNode("sender", src)
	enable19(t, p)
	start19(t, p)
	c := pipe19(t, p)
	s := &peerSession{session19(t, p, c)}
	pc := p.connectedPeers(nil)[0]
	w := pc.writer.(*asyncPeerWriter)
	// net.Pipe holds the first write until the client reads it. Include
	// elapsed refill time so a scheduler pause cannot fail the token check.
	start := time.Now()
	for _, from := range []uint64{1, 2, 3} {
		if err := s.clientWrite(c, MsgGetBlocks, GetBlocksMsg{FromHeight: from}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.clientWrite(c, MsgGetPeers, GetPeersMsg{}); err != nil {
		t.Fatal(err)
	}
	wait19(t, "three requests consumed", func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.page != nil && w.nextPage == 2 && w.lowQ.len() != 0
	})
	var heights []uint64
	var ends []BlocksEndMsg
	for {
		typ, payload, err := s.ReadMsg()
		if err != nil {
			t.Fatal(err)
		}
		switch typ {
		case MsgBlock:
			b, err := DecodeBlock(payload)
			if err != nil {
				t.Fatal(err)
			}
			heights = append(heights, b.Header.Height)
		case MsgBlocksEnd:
			var end BlocksEndMsg
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&end); err != nil {
				t.Fatal(err)
			}
			ends = append(ends, end)
		case MsgPeers:
			if !slices.Equal(heights, []uint64{1, 2, 3, 2, 3}) || !slices.Equal(ends, []BlocksEndMsg{{1, 3, 3}, {2, 3, 3}}) {
				t.Fatalf("heights %v, ends %v", heights, ends)
			}
			p.Close()
			refill := pc.gbLastRefill.Sub(start).Milliseconds() * DefaultGetBlocksRefillPerSec
			maxTokens := min(int64((DefaultGetBlocksBurst-1)*1000), (DefaultGetBlocksBurst-3)*1000+refill)
			if pc.score != 0 || pc.gbTokensMilli > maxTokens {
				t.Fatalf("score %d, tokens %d", pc.score, pc.gbTokensMilli)
			}
			return
		default:
			t.Fatalf("unexpected message %x", typ)
		}
	}
}

// Compare a fresh, v10-only process with the byte vectors from the
// pre-item-16 startup order. Gob type IDs are process-global.
func TestV11_16_V10Frames(t *testing.T) {
	if os.Getenv("NOEGESIS_16_V10") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestV11_16_V10Frames$")
		cmd.Env = append(os.Environ(), "NOEGESIS_16_V10=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("legacy wire vectors: %v: %s", err, out)
		}
		return
	}
	vectors := []struct {
		value  any
		digest string
	}{
		{HelloMsg{}, "401aeae5f336b714834bd14db6bb9a3bf7405facbbe90676b0878280419b6057"},
		{GetBlocksMsg{FromHeight: 1}, "f8f274ec583cfdb7af20ea31cf27f7b407914048d8891bbad2edb8d48fb25539"},
		{PeersMsg{}, "176962dcffa35c784ced2411601cba6acbdf9fb015f1a3c3b5bc30bc04865050"},
		{ExamBundleMsg{}, "56010d98b869303bbd251a9cbe7498cfd6d98efd854553e29cbc4365b8b44b29"},
		{BFTVoteMsg{}, "a36a3f216f750a9fbcea9485cd1584f4e3c7f4432b0e972f10600183ee5e257a"},
		{WireBlock{}, "72e70ce8fb39d10eadc92a8ea3430b4143b637f1c9770fb33e3a38880fd98957"},
		{ProposalMsg{}, "05b78e900e2b249376eeadb185a39db113f894df22d5f113bf21094a7a9bbcb2"},
	}
	for _, v := range vectors {
		// Fixed tag isolates the gob bytes from message dispatch.
		raw, err := encodeWireFrame(MsgHello, v.value)
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != v.digest {
			t.Fatalf("v10 %T changed: %x, %v", v.value, sha256.Sum256(raw), err)
		}
	}
}

// Hold the authenticated handshake at the pipe, then advance the server
// after it captured its advertised height. This page has no request token.
func TestV11_16_HandshakePage(t *testing.T) {
	_, prop, alloc, history := buildLargeValidHistory(t, 3, 1)
	src := cloneHistoryChain(t, prop, alloc, history[:1])
	p := NewPeerNode("handshake", src)
	enable19(t, p)
	start19(t, p)
	c := pipe19(t, p)
	for _, block := range history[1:] {
		if err := src.ApplyBlock(block); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config19(p, p2pKey(t, "remote"))
	cfg.Height = 1
	session, err := HandshakeInitiatorV11(c, cfg)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	s := &peerSession{session}
	wait19(t, "authenticated handshake", func() bool { return p.PeerCount() == 1 })
	if s.RemoteHello().Height != 1 {
		t.Fatal("handshake did not capture the original height")
	}
	pc := p.connectedPeers(nil)[0]
	if err := s.clientWrite(c, MsgGetBlocks, GetBlocksMsg{FromHeight: 3}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []BlocksEndMsg{{2, 3, 3}, {3, 3, 3}} {
		for h := want.FromHeight; h <= want.LastHeight; h++ {
			typ, raw, err := s.ReadMsg()
			for err == nil && (typ == MsgGetPeers || typ == MsgGetExamBundle) {
				typ, raw, err = s.ReadMsg()
			}
			if err != nil || typ != MsgBlock {
				t.Fatalf("height %d: type %x, %v", h, typ, err)
			}
			block, err := DecodeBlock(raw)
			if err != nil || block.Header.Height != h {
				t.Fatalf("wrong block for height %d: %v", h, err)
			}
		}
		typ, raw, err := s.ReadMsg()
		if err != nil || typ != MsgBlocksEnd {
			t.Fatalf("page end: %x, %v", typ, err)
		}
		var end BlocksEndMsg
		if err := gob.NewDecoder(bytes.NewReader(raw)).Decode(&end); err != nil || end != want {
			t.Fatalf("page end %+v, want %+v: %v", end, want, err)
		}
	}
	p.Close()
	if pc.gbTokensMilli != (DefaultGetBlocksBurst-1)*1000 || pc.score != 0 {
		t.Fatal("handshake page charged a token or scored the peer")
	}
}
