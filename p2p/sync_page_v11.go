package p2p

import (
	"net"
	"sync"
	"time"
)

const (
	MsgBlocksEnd         byte = 0x17
	MaxSyncPageBytes          = 2 * MaxFrameBytes
	MaxSyncPagesInFlight      = 2
	SyncPageTimeout           = 60 * time.Second
)

type BlocksEndMsg struct {
	FromHeight, LastHeight, TipHeight uint64
}

func (e BlocksEndMsg) valid() bool {
	return e.FromHeight != 0 && e.FromHeight <= e.LastHeight &&
		e.LastHeight <= e.TipHeight && e.LastHeight-e.FromHeight < MaxBlocksPerResponse
}

// The writer owns the cursor. Only the active pointer and one waiting
// height are shared with readLoop, under the writer mutex.
type syncPageV11 struct {
	from, last     uint64
	bytes, bundles int
	epochs         map[uint64]bool
}

func newSyncPage(from uint64) *syncPageV11 {
	return &syncPageV11{from: from, last: from - 1, epochs: make(map[uint64]bool)}
}

func (w *asyncPeerWriter) enqueuePage(from uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || from == 0 {
		return
	}
	if w.page == nil {
		w.page = newSyncPage(from)
		w.cond.Signal()
	} else if w.nextPage == 0 {
		w.nextPage = from
	}
}

func (w *asyncPeerWriter) endPage(page *syncPageV11) error {
	if page.last >= page.from {
		end := BlocksEndMsg{page.from, page.last, w.pull.tip()}
		raw, err := encodeWireFrame(MsgBlocksEnd, end)
		if err != nil {
			return err
		}
		if err := w.session.writeQueued(w.conn, raw); err != nil {
			return err
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.page = nil
	if w.nextPage != 0 {
		w.page = newSyncPage(w.nextPage)
		w.nextPage = 0
	}
	return nil
}

// Keep the bundle and its first block together. A queued frame includes
// a four-byte length prefix, which is absent from the session plaintext.
func (w *asyncPeerWriter) writePageStep(page *syncPageV11) error {
	h := page.last + 1
	if h == 0 || h > w.pull.tip() || h-page.from >= MaxBlocksPerResponse {
		return w.endPage(page)
	}
	epoch, ok := w.pull.blockEpoch(h)
	if !ok {
		return w.endPage(page)
	}
	block, ok := w.pull.fetchBlock(h)
	if !ok {
		return w.endPage(page)
	}
	size := len(block) - 4
	var bundle []byte
	if !page.epochs[epoch] && page.bundles < MaxExamBundlesPerSync {
		if raw, found := w.pull.fetchExamBundle(epoch, false); found {
			bundle = raw
			size += len(raw) - 4
		}
	}
	if size > MaxSyncPageBytes-page.bytes {
		return w.endPage(page)
	}
	if bundle != nil {
		if err := w.session.writeQueued(w.conn, bundle); err != nil {
			return err
		}
		page.bundles++
	}
	if err := w.session.writeQueued(w.conn, block); err != nil {
		return err
	}
	page.epochs[epoch] = true
	page.bytes += size
	page.last = h
	return nil
}

// One request per connection and a FIFO of waiting connections share the
// node's two slots. The request object identifies its own timeout, so a
// racing old timer can never release a replacement request.
type syncRequestV11 struct {
	pc     *peerConn
	from   uint64
	raw    []byte
	onDrop func()
	timer  *time.Timer
}

type syncRequestsV11 struct {
	mu      sync.Mutex
	active  int
	waiting []*syncRequestV11
}

func (q *syncRequestsV11) outstanding(pc *peerConn) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return pc.request != nil
}

// Page admission and reply timers belong to the transport. BFT catch-up
// submits the same request through the send driver as other sync callers.
func (w *asyncPeerWriter) requestPage(pc *peerConn, msg GetBlocksMsg, onDrop func()) error {
	q := pc.pages
	raw, err := encodeWireFrame(MsgGetBlocks, msg)
	if err != nil {
		return err
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if pc.pageClosed {
		return net.ErrClosed
	}
	if pc.waitingPage != nil {
		return ErrSendQueueFull
	}
	req := &syncRequestV11{pc: pc, from: msg.FromHeight, raw: raw, onDrop: onDrop}
	if pc.request != nil || q.active == MaxSyncPagesInFlight {
		pc.waitingPage = req
		q.waiting = append(q.waiting, req)
		return nil
	}
	return q.startLocked(w, req)
}

func (q *syncRequestsV11) startLocked(w *asyncPeerWriter, req *syncRequestV11) error {
	// Reserve before queueing, but start the reply clock only when the
	// session writer has actually sent the request.
	frame := queuedFrame{raw: req.raw, onDrop: req.onDrop, onSent: func() {
		q.mu.Lock()
		defer q.mu.Unlock()
		if req.pc.request == req {
			req.timer = time.AfterFunc(SyncPageTimeout, func() {
				q.mu.Lock()
				defer q.mu.Unlock()
				if req.pc.request == req {
					q.releaseLocked(req)
				}
			})
		}
	}}
	if err := w.enqueueFrame(MsgGetBlocks, frame); err != nil {
		return err
	}
	req.pc.request = req
	q.active++
	return nil
}

func (q *syncRequestsV11) releaseLocked(req *syncRequestV11) {
	if req.timer != nil {
		req.timer.Stop()
	}
	req.pc.request = nil
	q.active--
	for i := 0; i < len(q.waiting); {
		next := q.waiting[i]
		if next.pc.request != nil {
			i++
			continue
		}
		q.waiting = append(q.waiting[:i], q.waiting[i+1:]...)
		next.pc.waitingPage = nil
		if q.startLocked(next.pc.writer.(*asyncPeerWriter), next) == nil {
			return
		}
		if next.onDrop != nil {
			go next.onDrop()
		}
	}
}

func (q *syncRequestsV11) disconnect(pc *peerConn) {
	q.mu.Lock()
	defer q.mu.Unlock()
	pc.pageClosed = true
	if req := pc.waitingPage; req != nil {
		for i, waiting := range q.waiting {
			if waiting == req {
				q.waiting = append(q.waiting[:i], q.waiting[i+1:]...)
				break
			}
		}
		pc.waitingPage = nil
		if req.onDrop != nil {
			go req.onDrop()
		}
	}
	if pc.request != nil {
		q.releaseLocked(pc.request)
	}
}

func (p *PeerNode) finishSyncPage(pc *peerConn, end BlocksEndMsg) {
	pc.remoteHeight = max(pc.remoteHeight, end.TipHeight)
	q := pc.pages
	q.mu.Lock()
	if req := pc.request; req != nil && req.from == end.FromHeight {
		q.releaseLocked(req)
	}
	q.mu.Unlock()
	local := p.Height()
	if local < end.LastHeight || local >= pc.remoteHeight {
		return
	}
	// A continuation is opportunistic. Only explicit requests may wait.
	raw, err := encodeWireFrame(MsgGetBlocks, GetBlocksMsg{FromHeight: local + 1})
	if err != nil {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if !pc.pageClosed && pc.request == nil && pc.waitingPage == nil && q.active < MaxSyncPagesInFlight {
		_ = q.startLocked(pc.writer.(*asyncPeerWriter), &syncRequestV11{pc: pc, from: local + 1, raw: raw})
	}
}
