package p2p

import (
	"bytes"
	"container/list"
	"crypto/rand"
	"encoding/binary"
	"encoding/gob"
	"errors"
	"fmt"
	"github.com/noegesis/noegesis/internal/legacytest"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
	"github.com/noegesis/noegesis/storage"
)

// P2P transport & DoS-hardening defaults (configurable on PeerNode for testing).
//
// Release nodes use authenticated v11 sessions. Plaintext transport is
// retained only for historical regression fixtures.
const (
	DefaultMaxInboundPeers       = 64
	DefaultMaxConnsPerIP         = 8
	DefaultHandshakeTimeout      = 10 * time.Second
	DefaultFrameReadTimeout      = 15 * time.Second
	DefaultIdleReadTimeout       = 5 * time.Minute
	DefaultWriteTimeout          = 15 * time.Second
	DefaultMaxSeenBlocks         = 16384
	DefaultMaxSeenTxs            = 65536
	DefaultMaxRejectedTxs        = 16384
	DefaultMaxSeenEvidence       = 1024
	DefaultBanThreshold          = 100
	DefaultBanDuration           = 10 * time.Minute
	DefaultGetBlocksBurst        = 8
	DefaultGetBlocksRefillPerSec = 4
	DefaultTxBurst               = 128
	DefaultTxRefillPerSec        = 64
	DefaultSendHighMaxCount      = 256
	DefaultSendHighMaxBytes      = 32 * 1024 * 1024 // 32 MiB bounded consensus/control send lane
	DefaultSendLowMaxCount       = 256
	DefaultSendLowMaxBytes       = 64 * 1024 * 1024 // 64 MiB bounded bulk sync/gossip send lane
	DefaultSendStallTimeout      = 5 * time.Second  // Disconnect peer when socket writes make zero progress for this duration
	maxPendingBlockRanges        = 64               // Bound disjoint on-demand block ranges per connection
	maxPendingChunkRequests      = 4                // Bound pending on-demand DAS chunk requests per connection
	maxHashesPerChunkRequest     = 1024             // Bound hashes per on-demand DAS chunk request
)

// ErrSendQueueFull is returned when a peer connection's bounded outbound queue
// is at capacity (frame count or byte limit) and cannot accept the frame
// without blocking.
var ErrSendQueueFull = errors.New("p2p: peer send queue full")

// boundedHashSet is an O(1) lookup, O(1) FIFO-evicting bounded hash set that
// prevents unbounded memory growth in seen / seenTx gossip caches.
type boundedHashSet struct {
	limit int
	items map[ncrypto.Hash]struct{}
	order []ncrypto.Hash
	head  int
}

func newBoundedHashSet(limit int) *boundedHashSet {
	if limit <= 0 {
		limit = 1024
	}
	return &boundedHashSet{
		limit: limit,
		items: make(map[ncrypto.Hash]struct{}),
	}
}

func (s *boundedHashSet) Has(h ncrypto.Hash) bool {
	_, ok := s.items[h]
	return ok
}

func (s *boundedHashSet) Add(h ncrypto.Hash) bool {
	if _, exists := s.items[h]; exists {
		return false
	}
	if len(s.order) < s.limit {
		s.order = append(s.order, h)
	} else {
		old := s.order[s.head]
		delete(s.items, old)
		s.order[s.head] = h
		s.head = (s.head + 1) % s.limit
	}
	s.items[h] = struct{}{}
	return true
}

func (s *boundedHashSet) Len() int {
	return len(s.items)
}

type rejectedTxItem struct {
	hash     ncrypto.Hash
	atHeight uint64 // ^uint64(0) for permanent objective invalidity, else chain height
}

// DomainWireTxID is the domain-separation tag for Bitcoin-style wtxid keying
// of the P2P mempool rejection cache over full wire MsgTx payload bytes
// (covering SenderPubKey, Signature, and framing; SPEC-003 §4.5.6).
const DomainWireTxID = "noegesis/v0/wtxid"

func wireTxHash(payload []byte) ncrypto.Hash {
	return ncrypto.DomainHash(DomainWireTxID, payload)
}

// rejectedTxLRU is a bounded O(1) LRU cache deduplicating recently rejected
// MsgTx wire payloads (keyed by wtxid = DomainHash("noegesis/v0/wtxid", payload))
// so repeated spam does not re-run gob decode or ML-DSA-65 verification.
// Cache hits are silently dropped without penalizing honest relayers.
// Objectively invalid txs are cached permanently (until LRU eviction); state-
// raced txs expire automatically as soon as the chain height advances.
type rejectedTxLRU struct {
	limit int
	ll    *list.List
	items map[ncrypto.Hash]*list.Element
}

func newRejectedTxLRU(limit int) *rejectedTxLRU {
	if limit <= 0 {
		limit = DefaultMaxRejectedTxs
	}
	return &rejectedTxLRU{
		limit: limit,
		ll:    list.New(),
		items: make(map[ncrypto.Hash]*list.Element),
	}
}

func (c *rejectedTxLRU) IsRejected(h ncrypto.Hash, curHeight uint64) (rejected bool, objective bool) {
	el, ok := c.items[h]
	if !ok {
		return false, false
	}
	it := el.Value.(*rejectedTxItem)
	if it.atHeight == ^uint64(0) {
		c.ll.MoveToFront(el)
		return true, true
	}
	if it.atHeight == curHeight {
		c.ll.MoveToFront(el)
		return true, false
	}
	c.ll.Remove(el)
	delete(c.items, h)
	return false, false
}

func (c *rejectedTxLRU) Add(h ncrypto.Hash, curHeight uint64, objective bool) {
	atH := curHeight
	if objective {
		atH = ^uint64(0)
	}
	if el, ok := c.items[h]; ok {
		it := el.Value.(*rejectedTxItem)
		if it.atHeight != ^uint64(0) {
			it.atHeight = atH
		}
		c.ll.MoveToFront(el)
		return
	}
	el := c.ll.PushFront(&rejectedTxItem{hash: h, atHeight: atH})
	c.items[h] = el
	if c.ll.Len() > c.limit {
		back := c.ll.Back()
		if back != nil {
			old := back.Value.(*rejectedTxItem)
			delete(c.items, old.hash)
			c.ll.Remove(back)
		}
	}
}

// peerVoteKey uniquely identifies a BFT vote already known to a peerConn
// (CometBFT PeerState vote tracking, SPEC-003 §4.5.6).
type peerVoteKey struct {
	Height    uint64
	Round     uint32
	VoteType  ledger.VoteType
	Validator ncrypto.Address
	BlockHash ncrypto.Hash
}

type peerSendDriver interface {
	requestPage(pc *peerConn, req GetBlocksMsg, onDrop func()) error
	enqueue(msgType byte, raw []byte, onDrop func()) error
	enqueueBlockRange(start, end uint64, urgent bool) error
	enqueueExamEpochs(epochs []uint64, sendNil bool) error
	enqueueChunkHashes(hashes []ncrypto.Hash) error
	queuedBytes() int
	closeSend()
}

type heightRange struct {
	start uint64
	end   uint64
}

type examPullItem struct {
	epoch   uint64
	sendNil bool
}

type peerPullSources struct {
	tip             func() uint64
	blockEpoch      func(uint64) (uint64, bool)
	fetchBlock      func(height uint64) ([]byte, bool)
	fetchExamBundle func(epoch uint64, sendNil bool) ([]byte, bool)
	fetchChunks     func(hashes []ncrypto.Hash) ([]byte, bool)
}

type queuedFrame struct {
	onSent func()
	raw    []byte
	onDrop func()
}

type sendQueue struct {
	items []queuedFrame
	head  int
	bytes int
}

func (q *sendQueue) len() int {
	return len(q.items) - q.head
}

func (q *sendQueue) push(f queuedFrame) {
	q.items = append(q.items, f)
	q.bytes += len(f.raw)
}

func (q *sendQueue) pop() (queuedFrame, bool) {
	if q.head >= len(q.items) {
		return queuedFrame{}, false
	}
	f := q.items[q.head]
	q.items[q.head] = queuedFrame{}
	q.head++
	q.bytes -= len(f.raw)
	if q.head == len(q.items) {
		q.items = q.items[:0]
		q.head = 0
		q.bytes = 0
	} else if q.head >= 64 && q.head*2 >= len(q.items) {
		remaining := copy(q.items, q.items[q.head:])
		clear(q.items[remaining:])
		q.items = q.items[:remaining]
		q.head = 0
	}
	return f, true
}

func (q *sendQueue) drainCallbacks(dst []func()) []func() {
	for i := q.head; i < len(q.items); i++ {
		if q.items[i].onDrop != nil {
			dst = append(dst, q.items[i].onDrop)
		}
		q.items[i] = queuedFrame{}
	}
	q.items = q.items[:0]
	q.head = 0
	q.bytes = 0
	return dst
}

// isConsensusPriorityMsg classifies wire message types into the high-priority
// consensus/handshake/control lane vs the low-priority bulk sync/gossip lane.
// High-priority messages have an independent bounded queue and are always
// drained before bulk frames so block sync bursts never crowd out or drop
// proposals, votes, or NewRoundStep advertisements.
func isConsensusPriorityMsg(msgType byte) bool {
	switch msgType {
	case MsgHello, MsgProposal, MsgPrevote, MsgPrecommit, MsgNewRoundStep, MsgEvidence, MsgGetBlocks, MsgVoteSetMaj23, MsgVoteSetBits:
		return true
	default:
		return false
	}
}

type asyncPeerWriter struct {
	onFrameErrorForTest func(string, error)

	session      *peerSession
	conn         net.Conn
	writeTimeout time.Duration
	stallTimeout time.Duration
	highMaxCount int
	highMaxBytes int
	lowMaxCount  int
	lowMaxBytes  int
	pull         peerPullSources

	mu     sync.Mutex
	cond   *sync.Cond
	closed bool
	highQ  sendQueue
	// Pacing repair traffic must never block votes or bulk sync. Its queue
	// shares the high-priority byte and count limits.
	repairQ         sendQueue
	repairOut       repairBucket
	repairWake      *time.Timer
	lowQ            sendQueue
	page            *syncPageV11
	nextPage        uint64
	blockRanges     []heightRange
	broadcastRanges []heightRange
	examPullQ       []examPullItem
	chunkPullQ      [][]ncrypto.Hash
	helloDone       chan struct{}
	helloOnce       sync.Once
}

func newAsyncPeerWriter(
	conn net.Conn,
	writeTimeout, stallTimeout time.Duration,
	highMaxCount, highMaxBytes, lowMaxCount, lowMaxBytes int,
) *asyncPeerWriter {
	if writeTimeout <= 0 {
		writeTimeout = DefaultWriteTimeout
	}
	if stallTimeout <= 0 {
		stallTimeout = DefaultSendStallTimeout
	}
	if highMaxCount <= 0 {
		highMaxCount = DefaultSendHighMaxCount
	}
	if highMaxBytes <= 0 {
		highMaxBytes = DefaultSendHighMaxBytes
	}
	if lowMaxCount <= 0 {
		lowMaxCount = DefaultSendLowMaxCount
	}
	if lowMaxBytes <= 0 {
		lowMaxBytes = DefaultSendLowMaxBytes
	}
	w := &asyncPeerWriter{
		conn:         conn,
		writeTimeout: writeTimeout,
		stallTimeout: stallTimeout,
		highMaxCount: highMaxCount,
		highMaxBytes: highMaxBytes,
		lowMaxCount:  lowMaxCount,
		lowMaxBytes:  lowMaxBytes,
		helloDone:    make(chan struct{}),
	}
	w.cond = sync.NewCond(&w.mu)
	return w
}

func (w *asyncPeerWriter) markHelloDone() {
	w.helloOnce.Do(func() {
		close(w.helloDone)
	})
}

func (w *asyncPeerWriter) waitHelloFlushed(stop <-chan struct{}, timeout time.Duration) {
	if w == nil {
		return
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-w.helloDone:
	case <-stop:
	case <-timer.C:
	}
}

func (w *asyncPeerWriter) effectiveIdleWriteTimeout() time.Duration {
	idle := w.writeTimeout
	if w.stallTimeout > 0 && (idle <= 0 || w.stallTimeout < idle) {
		idle = w.stallTimeout
	}
	if idle <= 0 {
		idle = DefaultWriteTimeout
	}
	return idle
}

// mergeHeightRange inserts [start, end] into a sorted slice of disjoint,
// non-adjacent height ranges, merging any overlapping or adjacent intervals.
// When inserting a new disjoint interval would exceed maxDisjoint:
//   - if coalesceOverflow is false (MsgGetBlocks pull), the overflow interval
//     is ignored to keep per-connection metadata strictly bounded;
//   - if coalesceOverflow is true (BroadcastBlock recovery), the last two
//     intervals are coalesced so newly broadcast blocks are never dropped.
func mergeHeightRange(ranges []heightRange, start, end uint64, maxDisjoint int, coalesceOverflow bool) []heightRange {
	if start == 0 || start > end {
		return ranges
	}
	if maxDisjoint <= 0 {
		maxDisjoint = maxPendingBlockRanges
	}
	// Check whether [start, end] merges with at least one existing interval.
	mergesExisting := false
	for _, r := range ranges {
		if r.end >= start-1 && (end == ^uint64(0) || r.start <= end+1) {
			mergesExisting = true
			break
		}
	}
	if !mergesExisting && len(ranges) >= maxDisjoint && !coalesceOverflow {
		return ranges
	}

	out := make([]heightRange, 0, len(ranges)+1)
	curStart, curEnd := start, end
	inserted := false
	for _, r := range ranges {
		if r.end < curStart-1 {
			out = append(out, r)
			continue
		}
		if curEnd != ^uint64(0) && r.start > curEnd+1 {
			if !inserted {
				out = append(out, heightRange{start: curStart, end: curEnd})
				inserted = true
			}
			out = append(out, r)
			continue
		}
		if r.start < curStart {
			curStart = r.start
		}
		if r.end > curEnd {
			curEnd = r.end
		}
	}
	if !inserted {
		out = append(out, heightRange{start: curStart, end: curEnd})
	}
	if len(out) > maxDisjoint && coalesceOverflow && len(out) >= 2 {
		out[len(out)-2].end = out[len(out)-1].end
		out = out[:len(out)-1]
	}
	return out
}

func (w *asyncPeerWriter) enqueue(msgType byte, raw []byte, onDrop func()) error {
	return w.enqueueFrame(msgType, queuedFrame{raw: raw, onDrop: onDrop})
}

func (w *asyncPeerWriter) enqueueFrame(msgType byte, frame queuedFrame) error {
	high := isConsensusPriorityMsg(msgType)

	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return net.ErrClosed
	}
	if high {
		count := w.highQ.len() + w.repairQ.len()
		canFit := count < w.highMaxCount && (w.highQ.bytes+w.repairQ.bytes+len(frame.raw) <= w.highMaxBytes || count == 0)
		if !canFit {
			w.mu.Unlock()
			return ErrSendQueueFull
		}
		queue := &w.highQ
		if msgType == MsgVoteSetMaj23 || msgType == MsgVoteSetBits {
			queue = &w.repairQ
		}
		queue.push(frame)
		w.cond.Signal()
		w.mu.Unlock()
		return nil
	}

	canFit := w.lowQ.len() < w.lowMaxCount && (w.lowQ.bytes+len(frame.raw) <= w.lowMaxBytes || w.lowQ.len() == 0)
	if !canFit {
		w.mu.Unlock()
		return ErrSendQueueFull
	}
	w.lowQ.push(frame)
	w.cond.Signal()
	w.mu.Unlock()
	return nil
}

func (w *asyncPeerWriter) enqueueBlockRange(start, end uint64, urgent bool) error {
	if start == 0 || start > end {
		return nil
	}
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return net.ErrClosed
	}
	if urgent {
		w.broadcastRanges = mergeHeightRange(w.broadcastRanges, start, end, maxPendingBlockRanges, true)
	} else {
		w.blockRanges = mergeHeightRange(w.blockRanges, start, end, maxPendingBlockRanges, false)
	}
	w.cond.Signal()
	w.mu.Unlock()
	return nil
}

func (w *asyncPeerWriter) enqueueExamEpochs(epochs []uint64, sendNil bool) error {
	if len(epochs) == 0 {
		return nil
	}
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return net.ErrClosed
	}
	for _, ep := range epochs {
		if ep == 0 {
			continue
		}
		found := false
		for i := range w.examPullQ {
			if w.examPullQ[i].epoch == ep {
				if sendNil {
					w.examPullQ[i].sendNil = true
				}
				found = true
				break
			}
		}
		if found {
			continue
		}
		if len(w.examPullQ) >= MaxExamBundlesPerSync {
			break
		}
		w.examPullQ = append(w.examPullQ, examPullItem{epoch: ep, sendNil: sendNil})
	}
	w.cond.Signal()
	w.mu.Unlock()
	return nil
}

func (w *asyncPeerWriter) enqueueChunkHashes(hashes []ncrypto.Hash) error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return net.ErrClosed
	}
	if len(w.chunkPullQ) >= maxPendingChunkRequests {
		w.mu.Unlock()
		return ErrSendQueueFull
	}
	cpLen := len(hashes)
	if cpLen > maxHashesPerChunkRequest {
		cpLen = maxHashesPerChunkRequest
	}
	cp := make([]ncrypto.Hash, cpLen)
	copy(cp, hashes[:cpLen])
	w.chunkPullQ = append(w.chunkPullQ, cp)
	w.cond.Signal()
	w.mu.Unlock()
	return nil
}

func (w *asyncPeerWriter) queuedBytes() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	total := w.highQ.bytes + w.repairQ.bytes + w.lowQ.bytes
	if w.page != nil {
		total += 8
	}
	if w.nextPage != 0 {
		total += 8
	}
	total += len(w.blockRanges) * 16
	total += len(w.broadcastRanges) * 16
	total += len(w.examPullQ) * 16
	for _, req := range w.chunkPullQ {
		total += len(req) * len(ncrypto.Hash{})
	}
	return total
}

func (w *asyncPeerWriter) hasPendingPullLocked() bool {
	return w.page != nil || len(w.examPullQ) > 0 || len(w.blockRanges) > 0 || len(w.broadcastRanges) > 0 || len(w.chunkPullQ) > 0
}

func (w *asyncPeerWriter) popExamPullLocked() (examPullItem, bool) {
	if len(w.examPullQ) == 0 {
		return examPullItem{}, false
	}
	it := w.examPullQ[0]
	copy(w.examPullQ, w.examPullQ[1:])
	w.examPullQ = w.examPullQ[:len(w.examPullQ)-1]
	return it, true
}

func popMinHeightFromRanges(ranges []heightRange) (uint64, []heightRange) {
	h := ranges[0].start
	if ranges[0].start == ranges[0].end {
		copy(ranges, ranges[1:])
		ranges = ranges[:len(ranges)-1]
	} else {
		ranges[0].start++
	}
	return h, ranges
}

func (w *asyncPeerWriter) popSyncBlockPullLocked() (uint64, bool) {
	if len(w.blockRanges) == 0 {
		return 0, false
	}
	h, br := popMinHeightFromRanges(w.blockRanges)
	w.blockRanges = br
	// If the same height was also queued for broadcast recovery, consume it
	// here so it is not sent twice.
	if len(w.broadcastRanges) > 0 && w.broadcastRanges[0].start == h {
		_, cr := popMinHeightFromRanges(w.broadcastRanges)
		w.broadcastRanges = cr
	}
	return h, true
}

func (w *asyncPeerWriter) popBroadcastBlockPullLocked() (uint64, bool) {
	if len(w.broadcastRanges) == 0 {
		return 0, false
	}
	h, cr := popMinHeightFromRanges(w.broadcastRanges)
	w.broadcastRanges = cr
	return h, true
}

func (w *asyncPeerWriter) popChunkPullLocked() ([]ncrypto.Hash, bool) {
	if len(w.chunkPullQ) == 0 {
		return nil, false
	}
	hashes := w.chunkPullQ[0]
	w.chunkPullQ[0] = nil
	copy(w.chunkPullQ, w.chunkPullQ[1:])
	w.chunkPullQ = w.chunkPullQ[:len(w.chunkPullQ)-1]
	return hashes, true
}

func (w *asyncPeerWriter) closeSend() {
	var callbacks []func()
	var conn net.Conn

	w.mu.Lock()
	if !w.closed {
		w.closed = true
		conn = w.conn
	}
	callbacks = w.highQ.drainCallbacks(callbacks)
	callbacks = w.repairQ.drainCallbacks(callbacks)
	if w.repairWake != nil {
		w.repairWake.Stop()
		w.repairWake = nil
	}
	callbacks = w.lowQ.drainCallbacks(callbacks)
	w.page = nil
	w.nextPage = 0
	w.blockRanges = nil
	w.broadcastRanges = nil
	w.examPullQ = nil
	w.chunkPullQ = nil
	w.cond.Broadcast()
	w.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
	}
	for _, cb := range callbacks {
		cb()
	}
}

// Admit repairs at transmission time, since queued frames can accumulate
// during a slow write. At most one timer wakes the writer for the next token.
func (w *asyncPeerWriter) popRepairLocked(now time.Time) (queuedFrame, bool) {
	if w.repairQ.len() == 0 || w.repairWake != nil {
		return queuedFrame{}, false
	}
	if w.repairOut.allow(now) {
		return w.repairQ.pop()
	}
	delay := w.repairOut.lastRefill.Add(repairInterval).Sub(now)
	w.repairWake = time.AfterFunc(delay, func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.repairWake = nil
		w.cond.Signal()
	})
	return queuedFrame{}, false
}

func (w *asyncPeerWriter) runWriteLoop() {
	defer w.markHelloDone()
	for {
		w.mu.Lock()
		for !w.closed && w.highQ.len() == 0 && w.lowQ.len() == 0 && (w.repairQ.len() == 0 || w.repairWake != nil) && !w.hasPendingPullLocked() {
			w.cond.Wait()
		}
		if w.closed {
			w.mu.Unlock()
			return
		}
		var frame queuedFrame
		var page *syncPageV11
		var pullKind uint8 // 0=queued frame, 1=exam, 2=block, 3=chunks
		var pullHeight uint64
		var pullExam examPullItem
		var pullChunks []ncrypto.Hash
		if f, ok := w.highQ.pop(); ok {
			frame = f
		} else if f, ok := w.popRepairLocked(time.Now()); ok {
			frame = f
		} else if w.page != nil {
			page = w.page
		} else if it, ok := w.popExamPullLocked(); ok {
			pullKind = 1
			pullExam = it
		} else if h, ok := w.popSyncBlockPullLocked(); ok {
			pullKind = 2
			pullHeight = h
		} else if f, ok := w.lowQ.pop(); ok {
			frame = f
		} else if h, ok := w.popBroadcastBlockPullLocked(); ok {
			pullKind = 2
			pullHeight = h
		} else if hashes, ok := w.popChunkPullLocked(); ok {
			pullKind = 3
			pullChunks = hashes
		} else {
			w.mu.Unlock()
			continue
		}
		conn := w.conn
		idleTimeout := w.effectiveIdleWriteTimeout()
		pull := w.pull
		w.mu.Unlock()

		if page != nil {
			if err := w.writePageStep(page); err != nil {
				w.closeSend()
				return
			}
			continue
		}
		if pullKind != 0 {
			var raw []byte
			var ok bool
			switch pullKind {
			case 1:
				if pull.fetchExamBundle != nil {
					raw, ok = pull.fetchExamBundle(pullExam.epoch, pullExam.sendNil)
				}
			case 2:
				if pull.fetchBlock != nil {
					raw, ok = pull.fetchBlock(pullHeight)
				}
			case 3:
				if pull.fetchChunks != nil {
					raw, ok = pull.fetchChunks(pullChunks)
				}
			}
			if !ok || len(raw) == 0 {
				continue
			}
			frame = queuedFrame{raw: raw}
		}

		if conn == nil {
			w.closeSend()
			if frame.onDrop != nil {
				frame.onDrop()
			}
			return
		}
		var err error
		if w.session == nil {
			err = writeFullChunked(conn, frame.raw, idleTimeout)
		} else {
			err = w.session.writeQueued(conn, frame.raw)
		}
		if err != nil {
			// Any write error (including zero-progress stall timeout or
			// partial-frame timeout) closes the connection immediately and
			// stops writing so no subsequent frame can ever follow a truncated
			// frame on the TCP stream.
			w.closeSend()
			if report := w.onFrameErrorForTest; report != nil {
				report("write", err)
			}
			if frame.onDrop != nil {
				frame.onDrop()
			}
			return
		}
		if frame.onSent != nil {
			frame.onSent()
		}
		// Frame #0 is always MsgHello; signal handshake flush so readLoop can
		// safely wait for our MsgHello to hit the socket before closing on a
		// handshake mismatch.
		w.markHelloDone()
	}
}

type peerConn struct {
	pages               *syncRequestsV11
	request             *syncRequestV11
	waitingPage         *syncRequestV11
	pageClosed          bool
	session             *peerSession
	conn                net.Conn
	connID              uint64 // Locally assigned monotonic connection ID (never peer-controlled)
	wmu                 sync.Mutex
	sendMu              sync.Mutex
	sendClosed          bool
	writer              peerSendDriver
	inbound             bool
	remoteIP            string
	dialedAddr          string // Set ONLY for outbound connections we initiated (never overwritten by remote Hello)
	helloSeen           bool
	helloComplete       bool // Set under peersMu after case MsgHello finishes (including missed-block catch-up scheduling)
	helloSentHeight     uint64
	remoteID            string
	remoteNetID         string
	remoteProto         uint32
	remoteMin           uint32
	remoteClient        string
	remoteListen        string
	remoteHeight        uint64
	score               int
	gbTokensMilli       int64
	gbLastRefill        time.Time
	lastGapGetBlocksH   uint64    // Outbound gap-triggered MsgGetBlocks coalescing (owned by readLoop)
	lastGapGetBlocksAt  time.Time // Coalesces duplicate MsgGetBlocks(needH) within 500ms on the same peer
	txTokensMilli       int64
	txLastRefill        time.Time
	writeTimeout        time.Duration
	voteMu              sync.Mutex
	repair              voteRepairState
	prsLastCommitRound  int64
	prsHeight           uint64
	prsRound            uint32
	prsStep             uint8
	voteHeight          uint64
	knownVotes          map[peerVoteKey]struct{}
	lastCommitBitHeight uint64
	lastCommitSentBits  []uint64 // CometBFT validator-index bit array for LastCommit precommit gossip (zero cap overflow)
}

func voteKeyFromMsg(vm BFTVoteMsg) peerVoteKey {
	return peerVoteKey{
		Height:    vm.Height,
		Round:     vm.Round,
		VoteType:  vm.VoteType,
		Validator: vm.Vote.ValidatorAddr,
		BlockHash: vm.BlockHash,
	}
}

// initPeerRoundState seeds a newly handshaked peer's PeerRoundState consensus height
// from MsgHello (committedHeight + 1) if no MsgNewRoundStep has been received yet.
func (pc *peerConn) initPeerRoundState(consensusHeight uint64) {
	if pc == nil || consensusHeight == 0 {
		return
	}
	pc.voteMu.Lock()
	defer pc.voteMu.Unlock()
	if pc.prsHeight == 0 {
		pc.prsHeight = consensusHeight
		pc.prsRound = 0
		pc.prsStep = 0
		pc.prsLastCommitRound = -1
		pc.voteHeight = consensusHeight
		pc.knownVotes = make(map[peerVoteKey]struct{}, 16)
	}
}

// updatePeerRoundState monotonically applies a CometBFT NewRoundStepMsg to this peer's
// PeerRoundState. Returns heightAdvanced=true when the peer advanced to a higher consensus
// height (clearing its per-height known-vote set so missed votes at the new height can be sent).
func (pc *peerConn) updatePeerRoundState(nrs NewRoundStepMsg) bool {
	return pc.updatePeerRoundStateWithCommit(nrs, -1)
}

func (pc *peerConn) updatePeerRoundStateWithCommit(nrs NewRoundStepMsg, lastRound int64) (heightAdvanced bool) {
	if pc == nil || nrs.Height == 0 {
		return false
	}
	pc.voteMu.Lock()
	defer pc.voteMu.Unlock()
	if nrs.Height < pc.prsHeight {
		return false
	}
	if nrs.Height > pc.prsHeight {
		pc.prsHeight = nrs.Height
		pc.prsRound = nrs.Round
		pc.prsStep = nrs.Step
		pc.prsLastCommitRound = lastRound
		pc.voteHeight = nrs.Height
		pc.knownVotes = make(map[peerVoteKey]struct{}, 16)
		return true
	}
	if nrs.Round > pc.prsRound || (nrs.Round == pc.prsRound && nrs.Step > pc.prsStep) ||
		(pc.session != nil && nrs.Round == pc.prsRound && nrs.Step == pc.prsStep && pc.prsLastCommitRound == -1) {
		pc.prsRound = nrs.Round
		pc.prsStep = nrs.Step
		pc.prsLastCommitRound = lastRound
	}
	return false
}

// peerRoundState returns a snapshot of this peer's announced CometBFT PeerRoundState.
func (pc *peerConn) peerRoundState() NewRoundStepMsg {
	if pc == nil {
		return NewRoundStepMsg{}
	}
	pc.voteMu.Lock()
	defer pc.voteMu.Unlock()
	return NewRoundStepMsg{
		Height: pc.prsHeight,
		Round:  pc.prsRound,
		Step:   pc.prsStep,
	}
}

// shouldSendVote reports whether vm should be transmitted to pc under CometBFT
// PeerRoundState filtering: ONLY when pc is currently deciding vm.Height and is
// not already recorded as holding vm.
func (pc *peerConn) shouldSendVote(vm BFTVoteMsg) bool {
	if pc == nil {
		return false
	}
	pc.voteMu.Lock()
	defer pc.voteMu.Unlock()
	if pc.prsHeight != vm.Height {
		return false
	}
	if pc.knownVotes != nil && pc.voteHeight == vm.Height {
		if _, ok := pc.knownVotes[voteKeyFromMsg(vm)]; ok {
			return false
		}
	}
	return true
}

// tryClaimVoteSend atomically checks that pc is at vm.Height and has not yet
// been sent vm, then marks vm in pc.knownVotes before transmission so concurrent
// gossip goroutines (e.g. MsgHello catch-up vs GossipCurrentBFTVotes) cannot
// double-send the same vote frame. Callers MUST call unclaimVoteSend if send fails.
func (pc *peerConn) tryClaimVoteSend(vm BFTVoteMsg) bool {
	if pc == nil {
		return false
	}
	pc.voteMu.Lock()
	defer pc.voteMu.Unlock()
	if pc.prsHeight != vm.Height {
		return false
	}
	k := voteKeyFromMsg(vm)
	if pc.knownVotes != nil && pc.voteHeight == vm.Height {
		if _, ok := pc.knownVotes[k]; ok {
			return false
		}
	} else {
		pc.voteHeight = vm.Height
		pc.knownVotes = make(map[peerVoteKey]struct{}, 16)
	}
	if len(pc.knownVotes) < 4096 {
		pc.knownVotes[k] = struct{}{}
	}
	return true
}

// unclaimVoteSend rolls back a claimed vote send when pc.send fails.
func (pc *peerConn) unclaimVoteSend(vm BFTVoteMsg) {
	if pc == nil {
		return
	}
	pc.voteMu.Lock()
	defer pc.voteMu.Unlock()
	if pc.knownVotes != nil && pc.voteHeight == vm.Height {
		delete(pc.knownVotes, voteKeyFromMsg(vm))
	}
}

// tryClaimLastCommitVoteSend atomically checks whether pc needs LastCommit
// precommits for height under CometBFT PeerRoundState rules:
//   - pc.prsHeight == height (peer is still deciding height and needs commit votes), OR
//   - pc.prsHeight == height+1 && pc.prsStep == StepPropose (peer just entered height+1
//     and is assembling LastCommit before prevoting height+1).
//
// Sent status is tracked in a per-peer validator-index bit array (1 bit per
// validator index 0..numVals-1) with NO fixed 4096-entry cap that could overflow
// into unbounded re-gossip (Round-14 P0 #1).
func (pc *peerConn) tryClaimLastCommitVoteSend(height uint64, valIdx int, numVals int) bool {
	if pc == nil || height == 0 || valIdx < 0 || valIdx >= numVals {
		return false
	}
	pc.voteMu.Lock()
	defer pc.voteMu.Unlock()
	if pc.prsHeight != height && (pc.session != nil || pc.prsHeight != height+1 || pc.prsStep != uint8(StepPropose)) {
		return false
	}
	words := (numVals + 63) / 64
	if pc.lastCommitBitHeight != height || len(pc.lastCommitSentBits) < words {
		pc.lastCommitBitHeight = height
		pc.lastCommitSentBits = make([]uint64, words)
	}
	word := valIdx / 64
	mask := uint64(1) << uint(valIdx%64)
	if pc.lastCommitSentBits[word]&mask != 0 {
		return false
	}
	pc.lastCommitSentBits[word] |= mask
	return true
}

// unclaimLastCommitVoteSend rolls back a claimed LastCommit bit when pc.send fails.
func (pc *peerConn) unclaimLastCommitVoteSend(height uint64, valIdx int) {
	if pc == nil || height == 0 || valIdx < 0 {
		return
	}
	pc.voteMu.Lock()
	defer pc.voteMu.Unlock()
	if pc.lastCommitBitHeight != height {
		return
	}
	word := valIdx / 64
	if word < len(pc.lastCommitSentBits) {
		pc.lastCommitSentBits[word] &^= uint64(1) << uint(valIdx%64)
	}
}

// markPeerHasLastCommitVote marks valIdx as already known to pc for LastCommit
// height so we never echo a LastCommit precommit back to its sender.
func (pc *peerConn) markPeerHasLastCommitVote(height uint64, valIdx int, numVals int) {
	if pc == nil || height == 0 || valIdx < 0 || valIdx >= numVals {
		return
	}
	pc.voteMu.Lock()
	defer pc.voteMu.Unlock()
	words := (numVals + 63) / 64
	if pc.lastCommitBitHeight != height || len(pc.lastCommitSentBits) < words {
		pc.lastCommitBitHeight = height
		pc.lastCommitSentBits = make([]uint64, words)
	}
	pc.lastCommitSentBits[valIdx/64] |= uint64(1) << uint(valIdx%64)
}

// markVoteSent records that vm was transmitted to pc ONLY if pc is still at
// pc.prsHeight == vm.Height (never marking votes sent to a lagging or ahead peer).
func (pc *peerConn) markVoteSent(vm BFTVoteMsg) {
	if pc == nil {
		return
	}
	pc.voteMu.Lock()
	defer pc.voteMu.Unlock()
	if pc.prsHeight != vm.Height {
		return
	}
	if pc.voteHeight != vm.Height || pc.knownVotes == nil {
		pc.voteHeight = vm.Height
		pc.knownVotes = make(map[peerVoteKey]struct{}, 16)
	}
	if len(pc.knownVotes) < 4096 {
		pc.knownVotes[voteKeyFromMsg(vm)] = struct{}{}
	}
}

// markPeerHasVote records that pc already holds vm (received directly from pc).
func (pc *peerConn) markPeerHasVote(vm BFTVoteMsg) {
	if pc == nil {
		return
	}
	pc.voteMu.Lock()
	defer pc.voteMu.Unlock()
	if pc.prsHeight != 0 && pc.prsHeight != vm.Height {
		return
	}
	if pc.prsHeight == 0 {
		pc.prsHeight = vm.Height
	}
	if pc.voteHeight != vm.Height || pc.knownVotes == nil {
		pc.voteHeight = vm.Height
		pc.knownVotes = make(map[peerVoteKey]struct{}, 16)
	}
	if len(pc.knownVotes) < 4096 {
		pc.knownVotes[voteKeyFromMsg(vm)] = struct{}{}
	}
}

func (pc *peerConn) allowTx(now time.Time, burst, refillPerSec int) bool {
	if burst <= 0 {
		burst = DefaultTxBurst
	}
	if refillPerSec <= 0 {
		refillPerSec = DefaultTxRefillPerSec
	}
	const tokenScale = 1000
	maxTokens := int64(burst) * tokenScale
	if pc.txLastRefill.IsZero() {
		pc.txTokensMilli = maxTokens
		pc.txLastRefill = now
	} else {
		elapsedMs := now.Sub(pc.txLastRefill).Milliseconds()
		if elapsedMs > 0 {
			add := elapsedMs * int64(refillPerSec)
			if add > maxTokens-pc.txTokensMilli {
				pc.txTokensMilli = maxTokens
			} else {
				pc.txTokensMilli += add
			}
			pc.txLastRefill = now
		}
	}
	if pc.txTokensMilli < tokenScale {
		return false
	}
	pc.txTokensMilli -= tokenScale
	return true
}

func (pc *peerConn) allowGetBlocks(now time.Time) bool {
	const tokenScale = 1000
	maxTokens := int64(DefaultGetBlocksBurst) * tokenScale
	if pc.gbLastRefill.IsZero() {
		pc.gbTokensMilli = maxTokens
		pc.gbLastRefill = now
	} else {
		elapsedMs := now.Sub(pc.gbLastRefill).Milliseconds()
		if elapsedMs > 0 {
			add := elapsedMs * int64(DefaultGetBlocksRefillPerSec)
			if add > maxTokens-pc.gbTokensMilli {
				pc.gbTokensMilli = maxTokens
			} else {
				pc.gbTokensMilli += add
			}
			pc.gbLastRefill = now
		}
	}
	if pc.gbTokensMilli < tokenScale {
		return false
	}
	pc.gbTokensMilli -= tokenScale
	return true
}

// rateLimitIPKey normalizes a remote IP address for per-IP connection limits
// and ban tracking: IPv4 (and IPv4-mapped IPv6) and loopback addresses (127.0.0.1,
// ::1) are keyed verbatim, while non-loopback IPv6 addresses are aggregated by
// their /64 prefix so a single /64 allocation cannot bypass per-IP limits by
// cycling interface identifiers.
func rateLimitIPKey(rawIP string) string {
	addr, err := netip.ParseAddr(rawIP)
	if err != nil {
		return rawIP
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is4() || addr.IsLoopback() {
		return addr.String()
	}
	return netip.PrefixFrom(addr, 64).Masked().String()
}

func remoteIPFromConn(conn net.Conn) string {
	if conn == nil || conn.RemoteAddr() == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return rateLimitIPKey(conn.RemoteAddr().String())
	}
	return rateLimitIPKey(host)
}

// isObjectiveInvalidEvidenceError returns true ONLY when err reflects objective
// cryptographic or committee invalidity for MsgEvidence (bad ML-DSA-65 signature,
// malformed/same-hash/cross-round/wrong-genesis proof, or non-committee offender
// at an already-committed height <= nextHeight). Stale/future-height/duplicate/
// pool-capacity/nothing-to-slash errors return false so honest relayers are never
// penalized or banned (Round-7 P0 #2).
func isObjectiveInvalidEvidenceError(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, ledger.ErrInvalidEvidence) ||
		errors.Is(err, ledger.ErrUnknownValidator)
}

// isObjectiveInvalidTxError returns true ONLY when err reflects objective
// cryptographic or structural invalidity (bad signature, address mismatch,
// malformed payload, or invalid equivocation evidence). State/nonce/window/fee/
// mempool-capacity races return false so honest peers relaying raced txs are
// never penalized or banned (P0 #4).
func isObjectiveInvalidTxError(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, ledger.ErrNilTx) ||
		errors.Is(err, ledger.ErrInvalidTxPayload) ||
		errors.Is(err, ledger.ErrInvalidEvidence) ||
		errors.Is(err, ncrypto.ErrAddressMismatch) ||
		errors.Is(err, ncrypto.ErrInvalidPublicKey) ||
		errors.Is(err, ncrypto.ErrInvalidSignature)
}

// UpgradeStatus summarizes decentralized upgrade signals observed from connected
// P2P peers. Nodes NEVER silently auto-execute remote binaries; instead, once a
// threshold of peers (>=30%) advertise a higher ProtocolVersion or require a
// higher MinPeerVersion, operators receive a clear advisory to verify
// SHA256SUMS + post-quantum release signatures and upgrade voluntarily.
type UpgradeStatus struct {
	NetworkID           string `json:"network_id"`
	LocalProtocol       uint32 `json:"local_protocol_version"`
	LocalClient         string `json:"local_client_version"`
	ConnectedPeers      int    `json:"connected_peers"`
	HigherVersionPeers  int    `json:"higher_version_peers"`
	HighestPeerProtocol uint32 `json:"highest_peer_protocol"`
	HighestPeerClient   string `json:"highest_peer_client,omitempty"`
	UpgradeRecommended  bool   `json:"upgrade_recommended"`
	UpgradeRequired     bool   `json:"upgrade_required"`
	Notice              string `json:"notice,omitempty"`
}

// preEncodedFrame lets callers pre-serialize a wire frame once (e.g. across
// peers in Broadcast*) and optionally attach an onDrop callback invoked iff an
// accepted frame is later dropped before complete wire transmission.
type preEncodedFrame struct {
	raw    []byte
	onDrop func()
}

// sendEncoded queues (or writes on bare test peerConns) a pre-encoded wire
// frame. If it returns a non-nil error, the frame was NOT accepted and onDrop
// is NOT called (caller handles rollback). If it returns nil, onDrop is called
// asynchronously if and only if the frame is later dropped on close or fails
// to finish writing onto the wire.
func (pc *peerConn) sendEncoded(msgType byte, raw []byte, onDrop func()) error {
	return pc.send(msgType, preEncodedFrame{raw: raw, onDrop: onDrop})
}

// sendWithOnDrop encodes payload and delivers it with the same onDrop contract
// as sendEncoded.
func (pc *peerConn) sendWithOnDrop(msgType byte, payload any, onDrop func()) error {
	if req, ok := payload.(GetBlocksMsg); ok && pc.pages != nil && msgType == MsgGetBlocks {
		return pc.writer.requestPage(pc, req, onDrop)
	}
	raw, err := encodeWireFrame(msgType, payload)
	if err != nil {
		return err
	}
	return pc.send(msgType, preEncodedFrame{raw: raw, onDrop: onDrop})
}

func (pc *peerConn) enqueueBlockRange(start, end uint64, urgent bool) error {
	if pc == nil || pc.writer == nil {
		return net.ErrClosed
	}
	return pc.writer.enqueueBlockRange(start, end, urgent)
}

func (pc *peerConn) enqueueExamEpochs(epochs []uint64, sendNil bool) error {
	if pc == nil || pc.writer == nil {
		return net.ErrClosed
	}
	return pc.writer.enqueueExamEpochs(epochs, sendNil)
}

func (pc *peerConn) enqueueChunkHashes(hashes []ncrypto.Hash) error {
	if pc == nil || pc.writer == nil {
		return net.ErrClosed
	}
	return pc.writer.enqueueChunkHashes(hashes)
}

func (pc *peerConn) queuedBytes() int {
	if pc == nil || pc.writer == nil {
		return 0
	}
	return pc.writer.queuedBytes()
}

func (pc *peerConn) closeSend() {
	if pc == nil {
		return
	}
	if pc.writer != nil {
		pc.writer.closeSend()
		return
	}
	pc.sendMu.Lock()
	var conn net.Conn
	if !pc.sendClosed {
		pc.sendClosed = true
		conn = pc.conn
	}
	pc.sendMu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

func (pc *peerConn) send(msgType byte, payload any) error {
	if pc == nil {
		return net.ErrClosed
	}
	if req, ok := payload.(GetBlocksMsg); ok && pc.pages != nil && msgType == MsgGetBlocks {
		return pc.writer.requestPage(pc, req, nil)
	}
	var raw []byte
	var onDrop func()
	if pf, ok := payload.(preEncodedFrame); ok {
		raw = pf.raw
		onDrop = pf.onDrop
	} else {
		var err error
		raw, err = encodeWireFrame(msgType, payload)
		if err != nil {
			return err
		}
	}
	if pc.writer != nil {
		return pc.writer.enqueue(msgType, raw, onDrop)
	}
	// Synchronous fallback for bare &peerConn{} unit-test fixtures that do not
	// attach a PeerNode writeLoop. Still strictly enforces close-on-write-error:
	// any write error (including partial-frame timeout) closes pc.conn and
	// permanently latches sendClosed so no further frame can be written.
	pc.wmu.Lock()
	defer pc.wmu.Unlock()
	pc.sendMu.Lock()
	closed := pc.sendClosed
	conn := pc.conn
	pc.sendMu.Unlock()
	if closed || conn == nil {
		return net.ErrClosed
	}
	wt := pc.writeTimeout
	if wt <= 0 {
		wt = DefaultWriteTimeout
	}
	_ = conn.SetWriteDeadline(time.Now().Add(wt))
	if err := pc.session.writeQueued(conn, raw); err != nil {
		pc.closeSend()
		return err
	}
	return nil
}

// PeerNode wraps a local ledger.Chain with a zero-dependency TCP gossip and
// block/brain synchronization server.
type PeerNode struct {
	transport               *peerTransport
	networkStarted          bool
	syncReads               syncReadBudget
	syncRequests            syncRequestsV11
	ID                      string
	NetworkID               string
	ProtocolVersion         uint32
	MinPeerVersion          uint32
	ClientVersion           string
	AdvertiseAddr           string // Optional public/service host:port advertised in HelloMsg for PEX behind 0.0.0.0/NAT
	AllowPrivateAddrs       bool   // Operator opt-in to admit RFC1918/ULA private IPs into PEX addrman (default false = public routable only)
	allowLoopbackPEXForTest bool   // Package-private test opt-in for local loopback PEX mesh unit tests only
	Chain                   *ledger.Chain
	chainMu                 *sync.RWMutex
	ln                      net.Listener
	peersMu                 sync.RWMutex
	peers                   map[*peerConn]struct{}
	nextConnID              uint64   // Locally assigned monotonic connection counter (never peer-controlled)
	fetchSecretKey          [32]byte // Node-local CSPRNG secret key for unpredictable fetch round-robin ranking (Round-14 P0 #1)
	addrBook                *pexAddrBook
	peersFilePath           string
	peersSaveMu             sync.Mutex    // Serializes peers.dat disk writes completely outside peersMu (Round-12 P1 #4)
	PeersSaveInterval       time.Duration // Optional periodic peers.dat flush interval (0 = DefaultPeersSaveInterval)
	// OnPeersSaveError reports a peers.dat save failure. To stop the node
	// from this hook, call Close in a separate goroutine. Periodic saves
	// run on a worker that Close must wait for.
	OnPeersSaveError  func(error)
	lastPeersSaveErr  error
	persistentPeers   map[string]struct{}
	incompatiblePeers map[string]struct{}
	bannedIPs         map[string]time.Time
	dialingAddrs      map[string]bool
	reconnectStarted  bool
	rejectedPeers     int
	policyMismatches  int
	lastAlertProto    uint32

	// Configurable transport limits (0 = Default*).
	MaxInboundPeers  int
	MaxConnsPerIP    int
	HandshakeTimeout time.Duration
	FrameReadTimeout time.Duration
	IdleReadTimeout  time.Duration
	WriteTimeout     time.Duration
	SendStallTimeout time.Duration
	SendHighMaxCount int
	SendHighMaxBytes int
	SendLowMaxCount  int
	SendLowMaxBytes  int
	BanThreshold     int
	BanDuration      time.Duration

	// Package-private test hooks (zero overhead when nil; never exposed via CLI/env).
	onFrameErrorForTest   func(string, error)
	onBlockDecodedForTest func(height uint64)
	onVoteVerifiedForTest func(vm BFTVoteMsg)

	// CometBFT PBTS validator-side proposal timestamp bounds (strictly in p2p/
	// voting decisions on fresh ValidRound == -1 proposals, never inside ledger.applyBlock).
	PBTSPrecision    time.Duration
	PBTSMsgDelay     time.Duration
	NowFunc          func() time.Time // Optional clock hook for deterministic tests (defaults to time.Now)
	DisablePBTSClock bool             // Test-only opt-out for historical fixed-timestamp fixtures

	// Tendermint Algorithm 1 liveness timeouts (strictly in p2p/, 0 = Default*).
	TimeoutPropose     time.Duration
	TimeoutPrevote     time.Duration
	TimeoutPrecommit   time.Duration
	TimeoutDelta       time.Duration
	VoteGossipInterval time.Duration
	DisableAutoTimers  bool // Test-only opt-out to drive OnTimeout* deterministically

	seenMu                 sync.Mutex
	seen                   *boundedHashSet
	seenTxMu               sync.Mutex
	seenTx                 *boundedHashSet
	rejectedTx             *rejectedTxLRU
	seenEvMu               sync.Mutex
	seenEvidence           *boundedHashSet
	dedupedEvidence        int
	TxBurst                int // Optional per-peer MsgTx token-bucket burst (0 = DefaultTxBurst)
	TxRefillPerSec         int // Optional per-peer MsgTx token-bucket refill/s (0 = DefaultTxRefillPerSec)
	rejected               int
	examMu                 sync.RWMutex
	examBundles            map[uint64]*miner.RealityBundle
	examCandidates         map[ncrypto.Hash]*miner.RealityBundle // Verified candidate bundles keyed by ExamRoot for H_exam+1 BFT convergence
	rejectedExams          int
	valSetFillMu           sync.Mutex
	bftMu                  sync.Mutex
	bft                    bftState
	fatalLatch             *FatalLatch                                                                                         // Single authoritative first-error-wins fatal latch shared across SignStateStore/PeerNode/DevnetNode (Round-14 P0 #1)
	OnPersistBlockLocked   func(*ledger.Block) error                                                                           // Optional hook invoked under chainMu BEFORE CommitPreparedBlock (CometBFT save-before-advance)
	OnBlockCommittedLocked func(*ledger.Block) error                                                                           // Optional hook invoked under chainMu immediately AFTER CommitPreparedBlock (indexes/lineage/snapshot)
	OnBlockApplied         func(*ledger.Block)                                                                                 // Optional hook invoked after a remote block is verified & applied
	OnTxDropped            func([]ledger.TxRejection)                                                                          // Optional hook invoked when mempool txs are rejected or dropped
	OnMempoolChanged       func()                                                                                              // Optional hook invoked when P2P gossip/eviction mutates Chain's mempool
	OnExamBundle           func(*miner.RealityBundle)                                                                          // Optional hook invoked after a verified Layer 1 RealityBundle arrives
	BuildExamPayload       func(epoch uint64, hCommitTs int64, futureBlockHash ncrypto.Hash) (*ledger.BlockExamPayload, error) // Off-consensus proposer-only callback invoked strictly before proposing H_exam+1
	OnUpgradeSignal        func(UpgradeStatus)                                                                                 // Optional hook invoked when peers signal a newer protocol version
	OnFatalConsensusError  func(error)                                                                                         // Optional hook invoked when applying a +2/3 committed BFT block fails (CometBFT fatal stop)
	stopOnce               sync.Once
	closeOnce              sync.Once
	closeErr               error
	fatalCallbackOnce      sync.Once
	// A connection reader must not synchronously write the entire committed
	// block back to another reader doing the same thing.
	relayOnce    sync.Once
	relayHeight  uint64 // protected by peersMu
	relayExclude *peerConn

	closed chan struct{}
	wg     sync.WaitGroup
}

// FatalLatch returns this PeerNode's single authoritative FatalLatch.
func (p *PeerNode) FatalLatch() *FatalLatch {
	if p == nil {
		return nil
	}
	p.bftMu.Lock()
	if p.fatalLatch == nil {
		p.fatalLatch = NewFatalLatch()
	}
	l := p.fatalLatch
	p.bftMu.Unlock()
	return l
}

// SetFatalLatch binds this PeerNode (and any attached SignStateStore) to an
// external shared FatalLatch (e.g. owned by DevnetNode) so all layers read and
// write literally one latch instance (Round-14 P0 #1).
func (p *PeerNode) SetFatalLatch(shared *FatalLatch) {
	if p == nil || shared == nil {
		return
	}
	p.bftMu.Lock()
	if p.fatalLatch != nil && p.fatalLatch != shared {
		if prev := p.fatalLatch.Err(); prev != nil {
			shared.Latch(prev)
		}
	}
	p.fatalLatch = shared
	if p.bft.signState != nil {
		p.bft.signState.AttachFatalLatch(shared)
	}
	p.bftMu.Unlock()
}

// FatalError returns the single latched unrecoverable consensus, WAL, or
// blockstore persistence error (always matching errors.Is(err, ErrFatalConsensusStop)),
// or nil if the node is healthy.
func (p *PeerNode) FatalError() error {
	if p == nil {
		return nil
	}
	return p.FatalLatch().Err()
}

// LatchFatalStop atomically latches an unrecoverable fatal error on the single
// authoritative FatalLatch under p.bftMu (setting p.bft.halted and stopping
// BFT timers) WITHOUT invoking external callbacks or closing listeners yet.
// Safe to call while holding p.chainMu (== node.mu) so halted is visible to
// all concurrent goroutines BEFORE chainMu is released (Round-13/14 P0 #1).
// Callers MUST subsequently invoke TriggerFatalConsensusStop(wrapped) after
// releasing chainMu to complete shutdown side effects.
func (p *PeerNode) LatchFatalStop(err error) error {
	if err == nil {
		return nil
	}
	p.bftMu.Lock()
	if p.fatalLatch == nil {
		p.fatalLatch = NewFatalLatch()
	}
	wrapped := p.fatalLatch.Latch(err)
	p.bft.halted = true
	if p.bft.signState != nil {
		p.bft.signState.AttachFatalLatch(p.fatalLatch)
	}
	p.stopBFTTimersLocked()
	p.bftMu.Unlock()
	return wrapped
}

// TriggerFatalConsensusStop records an unrecoverable consensus or blockstore
// persistence error, halts all BFT state transitions/voting/proposing, closes
// the node listener/shutdown channel, and notifies OnFatalConsensusError.
func (p *PeerNode) TriggerFatalConsensusStop(err error) {
	p.triggerFatalConsensusStop(err)
}

// triggerFatalConsensusStop records an unrecoverable consensus commit failure,
// halts BFT state transitions/timers, closes the shutdown channel and listener
// without deadlocking on wg.Wait(), and notifies OnFatalConsensusError.
func (p *PeerNode) triggerFatalConsensusStop(err error) {
	if err == nil {
		return
	}
	wrapped := p.LatchFatalStop(err)
	p.stopOnce.Do(func() {
		close(p.closed)
	})
	if p.ln != nil {
		_ = p.ln.Close()
	}
	p.fatalCallbackOnce.Do(func() {
		if cb := p.OnFatalConsensusError; cb != nil {
			cb(wrapped)
		}
	})
}

// ErrCSPRNGUnavailable is returned when the OS CSPRNG fails to supply entropy
// for node-local P2P secrets (fail-closed; never falls back to public IDs).
var ErrCSPRNGUnavailable = errors.New("p2p: OS CSPRNG unavailable")

func newFetchSecretKey(r io.Reader) ([32]byte, error) {
	var key [32]byte
	if r == nil {
		r = rand.Reader
	}
	if _, err := io.ReadFull(r, key[:]); err != nil {
		return [32]byte{}, fmt.Errorf("%w: fetch secret key: %v", ErrCSPRNGUnavailable, err)
	}
	return key, nil
}

// NewPeerNode is a legacy fixture constructor. Use NewSyncPeerV11 for live nodes.
func NewPeerNode(id string, chain *ledger.Chain) *PeerNode {
	return NewPeerNodeWithLock(id, chain, &sync.RWMutex{})
}

// NewPeerNodeWithLock initializes a P2P node sharing an external RWMutex with
// a host node (e.g. DevnetNode) so all concurrent Chain accesses are race-free.
// Panics fail-closed if OS CSPRNG is unavailable; production callers should
// prefer TryNewPeerNodeWithLock to handle errors explicitly.
func NewPeerNodeWithLock(id string, chain *ledger.Chain, mu *sync.RWMutex) *PeerNode {
	pn, err := TryNewPeerNodeWithLock(id, chain, mu)
	if err != nil {
		panic(err)
	}
	return pn
}

// TryNewPeerNodeWithLock initializes a P2P node sharing an external RWMutex and
// returns an explicit error if OS CSPRNG fails (Round-15 P0 #3).
func TryNewPeerNodeWithLock(id string, chain *ledger.Chain, mu *sync.RWMutex) (*PeerNode, error) {
	if chain == nil {
		return nil, errors.New("p2p: missing chain")
	}
	if legacytest.Signer == nil {
		return nil, errors.New("p2p: legacy chain disabled, use NewSyncPeerV11")
	}
	return newPeerNodeWithRand(id, chain, mu, rand.Reader)
}

func newPeerNodeWithRand(id string, chain *ledger.Chain, mu *sync.RWMutex, entropy io.Reader) (*PeerNode, error) {
	if mu == nil {
		mu = &sync.RWMutex{}
	}
	fetchKey, err := newFetchSecretKey(entropy)
	if err != nil {
		return nil, err
	}
	seen := newBoundedHashSet(DefaultMaxSeenBlocks)
	if chain != nil {
		chain.InstallPackingPolicy(WirePackingPolicy{})
	}
	if chain != nil && chain.BlockCount() > 0 {
		cnt := chain.BlockCount()
		from := uint64(0)
		if cnt > DefaultMaxSeenBlocks {
			from = uint64(cnt - DefaultMaxSeenBlocks)
		}
		end := uint64(cnt - 1)
		for cur := from; cur <= end; {
			batch := chain.BlockRange(cur, end)
			if len(batch) == 0 {
				break
			}
			for _, b := range batch {
				seen.Add(b.Hash())
			}
			cur = batch[len(batch)-1].Header.Height + 1
		}
	}
	return &PeerNode{
		ID:                id,
		NetworkID:         DefaultNetworkID,
		ProtocolVersion:   CurrentProtocolVersion,
		MinPeerVersion:    DefaultMinPeerVersion,
		ClientVersion:     CurrentClientVersion,
		Chain:             chain,
		chainMu:           mu,
		peers:             make(map[*peerConn]struct{}),
		fetchSecretKey:    fetchKey,
		addrBook:          newPEXAddrBook(id),
		persistentPeers:   make(map[string]struct{}),
		incompatiblePeers: make(map[string]struct{}),
		bannedIPs:         make(map[string]time.Time),
		dialingAddrs:      make(map[string]bool),
		seen:              seen,
		seenTx:            newBoundedHashSet(DefaultMaxSeenTxs),
		rejectedTx:        newRejectedTxLRU(DefaultMaxRejectedTxs),
		seenEvidence:      newBoundedHashSet(DefaultMaxSeenEvidence),
		examBundles:       make(map[uint64]*miner.RealityBundle),
		examCandidates:    make(map[ncrypto.Hash]*miner.RealityBundle),
		bft:               newBFTState(),
		fatalLatch:        NewFatalLatch(),
		closed:            make(chan struct{}),
	}, nil
}

// fetchTimeoutLRU is a bounded least-recently-used counter map for cross-height
// fetch timeout demotion keyed by remote IP/subnet group (Round-14 P0 #1).
// Evicts strictly the least-recently-used single entry at capacity (never bulk-clearing).
type fetchTimeoutLRU struct {
	cap   int
	order *list.List
	items map[string]*list.Element
}

type fetchTimeoutEntry struct {
	key   string
	count int
}

func newFetchTimeoutLRU(capacity int) *fetchTimeoutLRU {
	if capacity <= 0 {
		capacity = 1024
	}
	return &fetchTimeoutLRU{
		cap:   capacity,
		order: list.New(),
		items: make(map[string]*list.Element, 64),
	}
}

func (l *fetchTimeoutLRU) Get(key string) int {
	if l == nil || key == "" {
		return 0
	}
	if el, ok := l.items[key]; ok {
		return el.Value.(*fetchTimeoutEntry).count
	}
	return 0
}

func (l *fetchTimeoutLRU) Record(key string) int {
	if l == nil || key == "" {
		return 0
	}
	if el, ok := l.items[key]; ok {
		ent := el.Value.(*fetchTimeoutEntry)
		ent.count++
		l.order.MoveToFront(el)
		return ent.count
	}
	if l.order.Len() >= l.cap {
		if back := l.order.Back(); back != nil {
			l.order.Remove(back)
			delete(l.items, back.Value.(*fetchTimeoutEntry).key)
		}
	}
	ent := &fetchTimeoutEntry{key: key, count: 1}
	el := l.order.PushFront(ent)
	l.items[key] = el
	return 1
}

// Clear removes key from the cross-height timeout LRU (called when a peer in
// that group successfully delivers a valid block, Round-15 P0 #3).
func (l *fetchTimeoutLRU) Clear(key string) {
	if l == nil || key == "" {
		return
	}
	if el, ok := l.items[key]; ok {
		l.order.Remove(el)
		delete(l.items, key)
	}
}

// fetchRemoteGroupKey derives an unauthenticated, reconnect-invariant network
// group key strictly from the TCP remote IP: IPv4 exact IP, loopback verbatim
// ("127.0.0.1"/"::1"), and non-loopback IPv6 aggregated by plain /32 prefix
// after Unmap().WithZone("") (so an attacker owning a /48 cannot mint fresh
// timeout groups per reconnect; unlike Bitcoin Core's addrman, this helper
// does NOT extract embedded IPv4 addresses from 6to4 2002::/16, Teredo
// 2001::/32, or RFC 6052 NAT64 prefixes). Prior to Wire v11 STS authentication,
// this NEVER incorporates self-reported HelloMsg.PeerID or ephemeral ports
// (Round-14 P0 #1 B1-2 / Round-15 P0 #3 / Round-16 #72).
func fetchRemoteGroupKey(pc *peerConn) string {
	if pc == nil {
		return ""
	}
	rawIP := pc.remoteIP
	if rawIP == "" && pc.conn != nil && pc.conn.RemoteAddr() != nil {
		rawIP = remoteIPFromConn(pc.conn)
	}
	if rawIP == "" {
		return ""
	}
	var addr netip.Addr
	if a, err := netip.ParseAddr(rawIP); err == nil {
		addr = a
	} else if pfx, err := netip.ParsePrefix(rawIP); err == nil {
		addr = pfx.Addr()
	} else {
		return rawIP
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is4() || addr.IsLoopback() {
		return addr.String()
	}
	return netip.PrefixFrom(addr, 32).Masked().String()
}

// fetchBadPeerKey returns the reconnect-invariant key used to cool down peers
// that served a commitment-failing block body for a pending quorum hash:
//   - For non-loopback peers: exact remote IP (IPv4) or /64 prefix (IPv6) —
//     distinct from fetchRemoteGroupKey's /32 timeout grouping so a single bad
//     IPv6 host does not cool down unrelated /64 neighbors in the same /32
//     (Round-16 #72).
//   - For loopback peers (co-located local/test nodes on 127.0.0.1/::1):
//     outbound dials key on the locally dialed listening address (dialedAddr);
//     inbound loopback connections key on the locally assigned connID.
//
// Never uses self-reported PeerID or remote ephemeral ports.
func fetchBadPeerKey(pc *peerConn) string {
	if pc == nil {
		return ""
	}
	rawIP := pc.remoteIP
	if rawIP == "" && pc.conn != nil && pc.conn.RemoteAddr() != nil {
		rawIP = remoteIPFromConn(pc.conn)
	}
	if rawIP == "" {
		return ""
	}
	var addr netip.Addr
	if a, err := netip.ParseAddr(rawIP); err == nil {
		addr = a
	} else if pfx, err := netip.ParsePrefix(rawIP); err == nil {
		addr = pfx.Addr()
	} else {
		return rawIP
	}
	addr = addr.Unmap().WithZone("")
	if addr.IsLoopback() {
		if pc.dialedAddr != "" {
			return "loopback:out:" + pc.dialedAddr
		}
		return fmt.Sprintf("loopback:in:%d", pc.connID)
	}
	if addr.Is4() {
		return addr.String()
	}
	return netip.PrefixFrom(addr, 64).Masked().String()
}

// fetchPeerRank computes a node-local secret keyed rank for round-robin fetch
// ordering (analogous to addrman nKey). Because the key is a 32-byte local
// CSPRNG secret and the input uses only the remote IP/subnet group + locally
// assigned connID (never self-reported PeerID), a remote peer cannot choose
// its position in the rotation ring (Round-14 P0 #1 B1-2).
func fetchPeerRank(secretKey [32]byte, groupKey string, connID uint64) ncrypto.Hash {
	buf := make([]byte, 0, 32+4+len(groupKey)+8)
	buf = append(buf, secretKey[:]...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(groupKey)))
	buf = append(buf, groupKey...)
	buf = binary.BigEndian.AppendUint64(buf, connID)
	return ncrypto.DomainHash("noegesis/v0/fetch-rank", buf)
}

// KnownPeers returns a sorted snapshot of validated peer addresses learned via
// static config, DNS seeds, or decentralized Peer Exchange (PEX).
func (p *PeerNode) KnownPeers() []string {
	p.peersMu.RLock()
	defer p.peersMu.RUnlock()
	return p.addrBook.All()
}

// RequestPeers broadcasts a MsgGetPeers PEX query to all currently connected peers.
func (p *PeerNode) RequestPeers() {
	p.peersMu.RLock()
	targets := make([]*peerConn, 0, len(p.peers))
	for pc := range p.peers {
		targets = append(targets, pc)
	}
	p.peersMu.RUnlock()
	for _, pc := range targets {
		_ = pc.send(MsgGetPeers, GetPeersMsg{MaxCount: MaxPEXShare})
	}
}

// SetProtocolIdentity overrides the network isolation ID and protocol/client
// version advertised in P2P Hello handshakes.
func (p *PeerNode) SetProtocolIdentity(networkID string, protoVer, minPeerVer uint32, clientVer string) {
	p.peersMu.Lock()
	defer p.peersMu.Unlock()
	if networkID != "" {
		p.NetworkID = networkID
	}
	if protoVer > 0 {
		p.ProtocolVersion = protoVer
	}
	if minPeerVer >= DefaultMinPeerVersion {
		p.MinPeerVersion = minPeerVer
	} else if p.MinPeerVersion < DefaultMinPeerVersion {
		p.MinPeerVersion = DefaultMinPeerVersion
	}
	if clientVer != "" {
		p.ClientVersion = clientVer
	}
}

// PolicyMismatchCount returns the number of peers disconnected during
// MsgHello specifically because their NichePolicy.PolicyHash differed.
func (p *PeerNode) PolicyMismatchCount() int {
	p.peersMu.RLock()
	defer p.peersMu.RUnlock()
	return p.policyMismatches
}

// RejectedPeers returns the count of peers disconnected for incompatible
// NetworkID, GenesisHash, or protocol version requirements.
func (p *PeerNode) RejectedPeers() int {
	p.peersMu.RLock()
	defer p.peersMu.RUnlock()
	return p.rejectedPeers
}

// UpgradeStatus inspects all handshaked peers and computes whether decentralized
// peer version signals recommend or require a node software upgrade.
func (p *PeerNode) UpgradeStatus() UpgradeStatus {
	p.peersMu.RLock()
	defer p.peersMu.RUnlock()
	return p.computeUpgradeStatusLocked()
}

func (p *PeerNode) computeUpgradeStatusLocked() UpgradeStatus {
	st := UpgradeStatus{
		NetworkID:     p.NetworkID,
		LocalProtocol: p.ProtocolVersion,
		LocalClient:   p.ClientVersion,
	}
	for pc := range p.peers {
		if !pc.helloSeen {
			continue
		}
		st.ConnectedPeers++
		if pc.remoteProto > st.HighestPeerProtocol {
			st.HighestPeerProtocol = pc.remoteProto
			st.HighestPeerClient = pc.remoteClient
		}
		if pc.remoteProto > p.ProtocolVersion {
			st.HigherVersionPeers++
		}
		if pc.remoteMin > p.ProtocolVersion {
			st.UpgradeRequired = true
		}
	}
	if st.ConnectedPeers > 0 && st.HigherVersionPeers > 0 && st.HigherVersionPeers*100 >= st.ConnectedPeers*30 {
		st.UpgradeRecommended = true
	}
	switch {
	case st.UpgradeRequired:
		st.Notice = fmt.Sprintf(
			"UPGRADE ADVISORY (non-security peer signal, Sybil-spoofable): peer(s) require protocol >= v%d (%s); local is v%d (%s). Do NOT trust peer count alone—verify official releases with `noegesis-node check-update -manifest <url> -trusted-signer <pinned_noe1_addr> -verify-file <binary>`.",
			st.HighestPeerProtocol, st.HighestPeerClient, st.LocalProtocol, st.LocalClient,
		)
	case st.UpgradeRecommended:
		st.Notice = fmt.Sprintf(
			"UPGRADE ADVISORY (non-security peer signal, Sybil-spoofable): %d/%d peers advertise protocol v%d (%s); local is v%d (%s). Verify official releases with `noegesis-node check-update -manifest <url> -trusted-signer <pinned_noe1_addr> -verify-file <binary>`.",
			st.HigherVersionPeers, st.ConnectedPeers, st.HighestPeerProtocol, st.HighestPeerClient, st.LocalProtocol, st.LocalClient,
		)
	}
	return st
}

// Start binds a TCP listener on listenAddr (e.g. "127.0.0.1:0") and accepts peers.
func (p *PeerNode) Start(listenAddr string) error {
	p.peersMu.Lock()
	p.networkStarted = true
	p.peersMu.Unlock()
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("p2p: listen %s: %w", listenAddr, err)
	}
	p.ln = ln
	if p.syncRuntimeV11() == nil || p.syncRuntimeV11().voting {
		p.startBFTVoteGossipLoop()
	}
	p.wg.Add(1)
	go p.acceptLoop()
	return nil
}

// Addr returns the bound TCP address (host:port).
func (p *PeerNode) Addr() string {
	if p.ln == nil {
		return ""
	}
	return p.ln.Addr().String()
}

// advertiseAddr returns the dialable address advertised to remote peers for PEX.
func (p *PeerNode) advertiseAddr() string {
	if p.AdvertiseAddr != "" {
		return p.AdvertiseAddr
	}
	return p.Addr()
}

// Height returns the node's current chain height safely under read lock.
func (p *PeerNode) Height() uint64 {
	p.chainMu.RLock()
	defer p.chainMu.RUnlock()
	return p.heightLocked()
}

// RejectedBlocks returns the count of invalid/Byzantine blocks rejected over P2P.
func (p *PeerNode) RejectedBlocks() int {
	p.chainMu.RLock()
	defer p.chainMu.RUnlock()
	return p.rejected
}

// PeerCount returns the number of active, handshaked (helloSeen) P2P connections.
// Pre-handshake TCP sockets that have not yet completed MsgHello validation
// (NetworkID, GenesisHash, MinPeerVersion) are excluded so callers and
// Broadcast* paths share the exact same connectedness definition. Note that
// legacy simultaneous mutual dials can keep both connections open. V11
// admits only one connection per authenticated identity.
func (p *PeerNode) PeerCount() int {
	p.peersMu.RLock()
	defer p.peersMu.RUnlock()
	n := 0
	for pc := range p.peers {
		if pc.helloSeen {
			n++
		}
	}
	return n
}

// handshakesCompleteCount returns the number of active connections that have
// finished the entire case MsgHello handler (including post-Hello missed-block
// catch-up scheduling).
func (p *PeerNode) handshakesCompleteCount() int {
	p.peersMu.RLock()
	defer p.peersMu.RUnlock()
	n := 0
	for pc := range p.peers {
		if pc.helloComplete {
			n++
		}
	}
	return n
}

// ConnectedPeerIDs returns the sorted distinct remote PeerIDs of all active,
// handshaked (helloSeen) peer connections.
// SECURITY NOTE: prior to Wire v11 STS mutual authentication (SPEC PR #35),
// these PeerIDs are unauthenticated, self-reported HelloMsg.PeerID strings
// (not cryptographically bound to a node key) and MUST NOT be used for access
// control, peer eviction, or identity trust decisions.
func (p *PeerNode) ConnectedPeerIDs() []string {
	p.peersMu.RLock()
	defer p.peersMu.RUnlock()
	seen := make(map[string]struct{}, len(p.peers))
	for pc := range p.peers {
		if pc.helloSeen && pc.remoteID != "" {
			seen[pc.remoteID] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// activeConnCount returns the total number of open TCP sockets tracked in
// p.peers, including pre-handshake inbound connections not yet counted by PeerCount.
func (p *PeerNode) activeConnCount() int {
	p.peersMu.RLock()
	defer p.peersMu.RUnlock()
	return len(p.peers)
}

// MarkSeen records a locally produced block hash so gossip echoes are ignored.
func (p *PeerNode) MarkSeen(h ncrypto.Hash) {
	p.markSeen(h)
}

// BroadcastTx gossips a signed Fast/Slow Layer transaction across all connected
// peers (excluding exclude) so whichever rotating BFT validator proposes the next
// block includes it in consensus.
func (p *PeerNode) BroadcastTx(tx *ledger.Tx, exclude *peerConn) {
	if tx == nil {
		return
	}
	wt, err := toWireTx(tx)
	if err != nil {
		return
	}
	raw, err := encodeWireFrame(MsgTx, TxMsg{Tx: wt})
	if err != nil {
		return
	}
	p.peersMu.RLock()
	targets := make([]*peerConn, 0, len(p.peers))
	for pc := range p.peers {
		if pc != exclude && pc.helloSeen {
			targets = append(targets, pc)
		}
	}
	p.peersMu.RUnlock()
	if len(targets) > 0 && p.syncRuntimeV11() == nil {
		txID := tx.ID()
		p.seenTxMu.Lock()
		p.seenTx.Add(txID)
		p.seenTxMu.Unlock()
	}
	for _, pc := range targets {
		_ = pc.sendEncoded(MsgTx, raw, nil)
	}
}

// BroadcastEvidence gossips verified BFT double-sign evidence directly to all
// handshaked peers (excluding exclude) via MsgEvidence (Round-6 P0 #2).
func (p *PeerNode) BroadcastEvidence(ev *ledger.EquivocationEvidence, exclude *peerConn) {
	if ev == nil {
		return
	}
	if p.syncRuntimeV11() != nil {
		p.markSeenEvidence(ev.HashV11())
	} else {
		p.markSeenEvidence(ev.Hash())
	}
	targets := p.connectedPeers(exclude)
	msg := EvidenceMsg{Evidence: ev.Clone()}
	raw, err := encodeWireFrame(MsgEvidence, msg)
	if err != nil {
		return
	}
	for _, pc := range targets {
		_ = pc.sendEncoded(MsgEvidence, raw, nil)
	}
}

func (p *PeerNode) hasSeenEvidence(h ncrypto.Hash) bool {
	p.seenEvMu.Lock()
	defer p.seenEvMu.Unlock()
	if p.seenEvidence == nil {
		return false
	}
	return p.seenEvidence.Has(h)
}

func (p *PeerNode) markSeenEvidence(h ncrypto.Hash) {
	p.seenEvMu.Lock()
	defer p.seenEvMu.Unlock()
	if p.seenEvidence == nil {
		p.seenEvidence = newBoundedHashSet(DefaultMaxSeenEvidence)
	}
	p.seenEvidence.Add(h)
}

// DedupedEvidence returns how many incoming MsgEvidence frames were skipped
// before ML-DSA-65 verification because their exact evidence hash was already seen.
func (p *PeerNode) DedupedEvidence() int {
	p.seenEvMu.Lock()
	defer p.seenEvMu.Unlock()
	return p.dedupedEvidence
}

// PutExamBundle verifies and caches a canonical Layer 1 RealityBundle for P2P
// serving and gossip. Returns (true, nil) if newly stored, (false, nil) if an
// identical ExamRoot is already cached, or an error on verification/equivocation failure.
func (p *PeerNode) PutExamBundle(b *miner.RealityBundle) (bool, error) {
	if err := miner.VerifyRealityBundleIntegrity(b); err != nil {
		p.examMu.Lock()
		p.rejectedExams++
		p.examMu.Unlock()
		return false, err
	}
	p.examMu.Lock()
	defer p.examMu.Unlock()
	if p.examCandidates == nil {
		p.examCandidates = make(map[ncrypto.Hash]*miner.RealityBundle)
	}
	p.examCandidates[b.ExamRoot] = b
	if existing, ok := p.examBundles[b.Epoch]; ok {
		if existing.ExamRoot == b.ExamRoot && existing.FutureBlockHash == b.FutureBlockHash {
			return false, nil
		}
		if existing.FutureBlockHash == b.FutureBlockHash {
			// Refuse silent overwrite of the primary cached bundle for the same (epoch, futureBH);
			// the verified bundle remains available in examCandidates strictly for H_exam+1 BFT consensus adoption.
			p.rejectedExams++
			return false, miner.ErrRealityBundleMismatch
		}
	}
	p.examBundles[b.Epoch] = b
	return true, nil
}

// GetExamBundleByRoot returns a verified Layer 1 RealityBundle matching
// (epoch, expectedFutureBH, expectedExamRoot) from either the primary or
// pre-finality candidate cache.
func (p *PeerNode) GetExamBundleByRoot(epoch uint64, expectedFutureBH, expectedExamRoot ncrypto.Hash) (*miner.RealityBundle, bool) {
	if expectedExamRoot.IsZero() {
		return nil, false
	}
	p.examMu.RLock()
	defer p.examMu.RUnlock()
	if b, ok := p.examBundles[epoch]; ok && b != nil && b.ExamRoot == expectedExamRoot {
		if expectedFutureBH.IsZero() || b.FutureBlockHash == expectedFutureBH {
			return b, true
		}
	}
	if b, ok := p.examCandidates[expectedExamRoot]; ok && b != nil && b.Epoch == epoch {
		if expectedFutureBH.IsZero() || b.FutureBlockHash == expectedFutureBH {
			return b, true
		}
	}
	return nil, false
}

// LockCanonicalExamBundle promotes a cryptographically verified RealityBundle
// to the canonical primary cache for its epoch once H_exam+1 finalizes with QC.
func (p *PeerNode) LockCanonicalExamBundle(b *miner.RealityBundle) {
	if b == nil || miner.VerifyRealityBundleIntegrity(b) != nil {
		return
	}
	p.examMu.Lock()
	if p.examCandidates == nil {
		p.examCandidates = make(map[ncrypto.Hash]*miner.RealityBundle)
	}
	p.examCandidates[b.ExamRoot] = b
	p.examBundles[b.Epoch] = b
	p.examMu.Unlock()
}

// FetchExamBundleByRootFromPeers queries known dialable peers for a verified
// RealityBundle matching (epoch, expectedFutureBH, expectedExamRoot).
func (p *PeerNode) FetchExamBundleByRootFromPeers(epoch uint64, expectedFutureBH, expectedExamRoot ncrypto.Hash) (*miner.RealityBundle, bool) {
	if b, ok := p.GetExamBundleByRoot(epoch, expectedFutureBH, expectedExamRoot); ok {
		return b, true
	}
	selfAddr := p.advertiseAddr()
	p.peersMu.RLock()
	seenAddr := make(map[string]bool)
	if selfAddr != "" {
		seenAddr[selfAddr] = true
	}
	var addrs []string
	for pc := range p.peers {
		if pc.remoteListen != "" && !seenAddr[pc.remoteListen] {
			seenAddr[pc.remoteListen] = true
			addrs = append(addrs, pc.remoteListen)
		}
	}
	sort.Strings(addrs)
	// Append randomized 50/50 tried/new addrman candidates (NEVER lexicographic All()).
	addrs = append(addrs, p.addrBook.SelectMany(MaxAutoDialPeers, seenAddr)...)
	p.peersMu.RUnlock()

	for _, addr := range addrs {
		b, err := p.fetchExamBundle(addr, epoch, expectedFutureBH)
		if err != nil || b == nil {
			continue
		}
		if b.ExamRoot == expectedExamRoot {
			p.examMu.Lock()
			if p.examCandidates == nil {
				p.examCandidates = make(map[ncrypto.Hash]*miner.RealityBundle)
			}
			p.examCandidates[b.ExamRoot] = b
			p.examMu.Unlock()
			return b, true
		}
	}
	return nil, false
}

// GetExamBundle returns a cached, verified Layer 1 RealityBundle matching epoch
// and expectedFutureBH (or any futureBH if expectedFutureBH is the zero hash).
func (p *PeerNode) GetExamBundle(epoch uint64, expectedFutureBH ncrypto.Hash) (*miner.RealityBundle, bool) {
	p.examMu.RLock()
	defer p.examMu.RUnlock()
	b, ok := p.examBundles[epoch]
	if !ok || b == nil {
		return nil, false
	}
	var zero ncrypto.Hash
	if expectedFutureBH != zero && b.FutureBlockHash != expectedFutureBH {
		return nil, false
	}
	return b, true
}

// ExamBundleCount returns the number of verified Layer 1 exam bundles cached on this peer.
func (p *PeerNode) ExamBundleCount() int {
	p.examMu.RLock()
	defer p.examMu.RUnlock()
	return len(p.examBundles)
}

// RejectedExamBundles returns the count of tampered/invalid MsgExamBundle payloads rejected.
func (p *PeerNode) RejectedExamBundles() int {
	p.examMu.RLock()
	defer p.examMu.RUnlock()
	return p.rejectedExams
}

// BroadcastExamBundle gossips a verified Layer 1 RealityBundle to all connected peers except exclude.
func (p *PeerNode) BroadcastExamBundle(b *miner.RealityBundle, exclude *peerConn) {
	wb, err := toWireExamBundle(b)
	if err != nil {
		return
	}
	raw, err := encodeWireFrame(MsgExamBundle, ExamBundleMsg{Bundle: wb})
	if err != nil {
		return
	}
	p.peersMu.RLock()
	targets := make([]*peerConn, 0, len(p.peers))
	for pc := range p.peers {
		if pc != exclude {
			targets = append(targets, pc)
		}
	}
	p.peersMu.RUnlock()
	for _, pc := range targets {
		_ = pc.sendEncoded(MsgExamBundle, raw, nil)
	}
}

// RequestExamBundle sends MsgGetExamBundle(epoch) to all currently connected peers.
func (p *PeerNode) RequestExamBundle(epoch uint64) {
	raw, err := encodeWireFrame(MsgGetExamBundle, GetExamBundleMsg{Epoch: epoch})
	if err != nil {
		return
	}
	p.peersMu.RLock()
	targets := make([]*peerConn, 0, len(p.peers))
	for pc := range p.peers {
		targets = append(targets, pc)
	}
	p.peersMu.RUnlock()
	for _, pc := range targets {
		_ = pc.sendEncoded(MsgGetExamBundle, raw, nil)
	}
}

func (p *PeerNode) snapshotExamBundleEpochs(maxCount int) []uint64 {
	p.examMu.RLock()
	defer p.examMu.RUnlock()
	epochs := make([]uint64, 0, len(p.examBundles))
	for ep := range p.examBundles {
		epochs = append(epochs, ep)
	}
	sort.Slice(epochs, func(i, j int) bool { return epochs[i] < epochs[j] })
	if maxCount > 0 && len(epochs) > maxCount {
		epochs = epochs[len(epochs)-maxCount:]
	}
	return epochs
}

func (p *PeerNode) snapshotExamBundles(maxCount int) []*miner.RealityBundle {
	p.examMu.RLock()
	defer p.examMu.RUnlock()
	epochs := make([]uint64, 0, len(p.examBundles))
	for ep := range p.examBundles {
		epochs = append(epochs, ep)
	}
	sort.Slice(epochs, func(i, j int) bool { return epochs[i] < epochs[j] })
	if maxCount > 0 && len(epochs) > maxCount {
		epochs = epochs[len(epochs)-maxCount:]
	}
	out := make([]*miner.RealityBundle, 0, len(epochs))
	for _, ep := range epochs {
		out = append(out, p.examBundles[ep])
	}
	return out
}

// FetchExamBundleFromPeers queries known dialable peers over short-lived TCP
// connections for a verified Layer 1 RealityBundle matching (epoch, expectedFutureBH).
// Using an ephemeral dial guarantees zero deadlock even if invoked while chainMu is held.
func (p *PeerNode) FetchExamBundleFromPeers(epoch uint64, expectedFutureBH ncrypto.Hash) (*miner.RealityBundle, bool) {
	if b, ok := p.GetExamBundle(epoch, expectedFutureBH); ok {
		return b, true
	}
	selfAddr := p.advertiseAddr()
	p.peersMu.RLock()
	seenAddr := make(map[string]bool)
	if selfAddr != "" {
		seenAddr[selfAddr] = true
	}
	var addrs []string
	for pc := range p.peers {
		if pc.remoteListen != "" && !seenAddr[pc.remoteListen] {
			seenAddr[pc.remoteListen] = true
			addrs = append(addrs, pc.remoteListen)
		}
	}
	sort.Strings(addrs)
	// Append randomized 50/50 tried/new addrman candidates (NEVER lexicographic All()).
	addrs = append(addrs, p.addrBook.SelectMany(MaxAutoDialPeers, seenAddr)...)
	p.peersMu.RUnlock()

	for _, addr := range addrs {
		b, err := p.fetchExamBundle(addr, epoch, expectedFutureBH)
		if err != nil || b == nil {
			continue
		}
		if _, err := p.PutExamBundle(b); err != nil {
			continue
		}
		return b, true
	}
	return nil, false
}

// FetchExamBundle connects to remoteAddr over a short-lived TCP connection,
// completes the mandatory MsgHello handshake, sends MsgGetExamBundle(epoch),
// verifies the returned Layer 1 RealityBundle against expectedFutureBH and
// canonical ExamRoot, and returns it.
func FetchExamBundle(remoteAddr string, epoch uint64, expectedFutureBH ncrypto.Hash) (*miner.RealityBundle, error) {
	return (*PeerNode)(nil).fetchExamBundle(remoteAddr, epoch, expectedFutureBH)
}

func (p *PeerNode) fetchExamBundle(remoteAddr string, epoch uint64, expectedFutureBH ncrypto.Hash) (*miner.RealityBundle, error) {
	conn, err := net.DialTimeout("tcp", remoteAddr, 2*time.Second)
	if err != nil {
		return nil, fmt.Errorf("p2p: fetch exam bundle dial %s: %w", remoteAddr, err)
	}
	defer conn.Close()
	session, err := p.clientHello(conn, "exam-fetcher", 3*time.Second)
	if err != nil {
		return nil, err
	}
	if err := session.clientWrite(conn, MsgGetExamBundle, GetExamBundleMsg{Epoch: epoch}); err != nil {
		return nil, err
	}
	for {
		msgType, payload, err := session.clientRead(conn)
		if err != nil {
			return nil, err
		}
		if msgType == MsgHello || msgType == MsgGetPeers || msgType == MsgGetExamBundle || msgType == MsgNewRoundStep || (session != nil && msgType == MsgGetBlocks) {
			continue
		}
		if msgType != MsgExamBundle {
			return nil, fmt.Errorf("%w: expected MsgExamBundle, got 0x%02x", ErrUnknownMsg, msgType)
		}
		var em ExamBundleMsg
		if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&em); err != nil {
			return nil, err
		}
		if em.Bundle == nil {
			return nil, nil
		}
		b, err := fromWireExamBundle(em.Bundle)
		if err != nil {
			return nil, err
		}
		if epoch > 0 && b.Epoch != epoch {
			return nil, miner.ErrRealityBundleMismatch
		}
		var zero ncrypto.Hash
		if expectedFutureBH != zero && b.FutureBlockHash != expectedFutureBH {
			return nil, miner.ErrRealityBundleMismatch
		}
		return b, nil
	}
}

// Close shuts down the listener and all active peer connections cleanly.
// isPEXAddrRoutable enforces Bitcoin Core IsRoutable filtering on all PEX
// ingress/egress/dialing paths: rejects 0/8, 127/8, 169.254/16, 224/4, 240/4,
// 255.255.255.255, ::, ::1, fe80::/10, ff00::/8, and RFC1918/CGNAT/ULA private
// space unless operator-enabled via AllowPrivateAddrs.
func (p *PeerNode) isPEXAddrRoutable(addr string) bool {
	norm, ok := ValidatePeerAddr(addr)
	if !ok {
		return false
	}
	host, _, err := net.SplitHostPort(norm)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if IsRoutableIP(ip, p.AllowPrivateAddrs) {
		return true
	}
	return p.allowLoopbackPEXForTest && ip.IsLoopback()
}

// LastPeersSaveError returns the most recent error encountered when persisting
// peers.dat (periodic or shutdown flush), or nil if no save error occurred.
func (p *PeerNode) LastPeersSaveError() error {
	if p == nil {
		return nil
	}
	p.peersMu.RLock()
	defer p.peersMu.RUnlock()
	return p.lastPeersSaveErr
}

func (p *PeerNode) reportPeersSaveError(err error) {
	if err == nil {
		return
	}
	p.peersMu.Lock()
	p.lastPeersSaveErr = err
	cb := p.OnPeersSaveError
	p.peersMu.Unlock()
	fmt.Fprintf(os.Stderr, "[P2P] ERROR: failed to save peers.dat: %v\n", err)
	if cb != nil {
		cb(err)
	}
}

// SignalClose immediately closes p.closed so blocking consensus/P2P waits
// (such as ProposeBFTBlockOverP2PForRound) wake up immediately when node
// shutdown begins.
func (p *PeerNode) SignalClose() {
	if p == nil {
		return
	}
	p.stopOnce.Do(func() {
		close(p.closed)
	})
}

func (p *PeerNode) Close() error {
	var saveErr error
	var saveErrCB func(error)
	p.closeOnce.Do(func() {
		p.SignalClose()
		p.bftMu.Lock()
		p.bft.timersClosed = true
		p.stopBFTTimersLocked()
		var timerDone chan struct{}
		if p.bft.activeTimerCallbacks > 0 {
			timerDone = make(chan struct{})
			p.bft.timerCallbacksDone = timerDone
		}
		p.bftMu.Unlock()
		var err error
		if p.ln != nil {
			if cerr := p.ln.Close(); cerr != nil && !errors.Is(cerr, net.ErrClosed) {
				err = cerr
			}
		}
		p.peersMu.Lock()
		pending := p.transport.pendingSockets()
		toClose := make([]*peerConn, 0, len(p.peers))
		for pc := range p.peers {
			toClose = append(toClose, pc)
		}
		p.peersMu.Unlock()
		for _, conn := range pending {
			_ = conn.Close()
		}
		for _, pc := range toClose {
			pc.closeSend()
		}
		// Wait for any already-running time.AfterFunc BFT timer callbacks WITHOUT
		// holding bftMu or chainMu (and without racing WaitGroup Add vs Wait).
		if timerDone != nil {
			<-timerDone
		}
		p.wg.Wait()
		p.peersMu.Lock()
		peersPath := p.peersFilePath
		var rawPeers []byte
		if peersPath != "" {
			rawPeers, saveErr = p.addrBook.MarshalBinary()
		}
		saveErrCB = p.OnPeersSaveError
		p.peersMu.Unlock()
		if peersPath != "" && saveErr == nil {
			p.peersSaveMu.Lock()
			saveErr = writePeersFileAtomic(peersPath, rawPeers)
			p.peersSaveMu.Unlock()
		}
		if saveErr != nil {
			p.peersMu.Lock()
			p.lastPeersSaveErr = saveErr
			p.peersMu.Unlock()
			fmt.Fprintf(os.Stderr, "[P2P] ERROR: failed to save peers.dat on shutdown: %v\n", saveErr)
		}
		p.closeErr = errors.Join(err, saveErr)
	})
	if saveErr != nil && saveErrCB != nil {
		saveErrCB(saveErr)
	}
	return p.closeErr
}

// Connect dials a remote peer, registers the connection, and exchanges Hello.
// Atomically checks already-connected / in-flight dial state under p.peersMu
// before dialing so concurrent Connect / PEX / reconnect calls never open
// duplicate TCP sockets to the same address (Round-5 #11).
func (p *PeerNode) Connect(remoteAddr string) error {
	norm := remoteAddr
	if n, ok := ValidateDialAddr(remoteAddr); ok {
		norm = n
	}
	selfAddr := p.advertiseAddr()
	p.peersMu.Lock()
	p.networkStarted = true
	if norm != "" && (norm == selfAddr || p.transport.isSelf(norm)) {
		p.peersMu.Unlock()
		return fmt.Errorf("p2p: refusing self-dial to %s", remoteAddr)
	}
	if p.isOutboundConnectedToLocked(norm) || p.dialingAddrs[norm] {
		p.peersMu.Unlock()
		return nil
	}
	p.dialingAddrs[norm] = true
	p.peersMu.Unlock()

	defer func() {
		p.peersMu.Lock()
		delete(p.dialingAddrs, norm)
		p.peersMu.Unlock()
	}()
	return p.connectReserved(norm, 5*time.Second)
}

// connectReserved dials target assuming the caller already reserved p.dialingAddrs[target].
func (p *PeerNode) connectReserved(remoteAddr string, timeout time.Duration) error {
	conn, err := net.DialTimeout("tcp", remoteAddr, timeout)
	if err != nil {
		return fmt.Errorf("p2p: dial %s: %w", remoteAddr, err)
	}
	attached, dup := p.attachConnStatus(conn, remoteAddr, false)
	if !attached {
		_ = conn.Close()
		if dup {
			// Another connection (e.g. PEX auto-dial or inbound mutual dial) already
			// connected to this peer while DialTimeout was in flight; treat Connect as idempotent.
			return nil
		}
		return fmt.Errorf("p2p: connection to %s rejected by local peer limits", remoteAddr)
	}
	return nil
}

// ProduceAndBroadcast seals a new block on this node (gating on halted/fatal,
// persisting to disk under chainMu BEFORE advancing in-memory tip when hooks
// are wired) and gossips it to all peers (Round-13 P0 #1).
func (p *PeerNode) ProduceAndBroadcast(proposer *ncrypto.KeyPair, timestampUnix int64) (*ledger.Block, error) {
	if ferr := p.FatalError(); ferr != nil {
		return nil, ferr
	}
	if p.IsBFTHalted() {
		return nil, ErrFatalConsensusCommit
	}
	p.chainMu.RLock()
	nextH := p.Chain.Height() + 1
	curEp := p.Chain.ActiveEpochNumber()
	_, hCommit, hExam, _, _ := p.Chain.Schedule().Bounds(curEp)
	tipHash := p.Chain.Tip().Hash()
	var hCommitTs int64
	if b, ok := p.Chain.BlockAt(hCommit); ok {
		hCommitTs = b.Header.TimestampUnix
	}
	builder := p.BuildExamPayload
	p.chainMu.RUnlock()

	var examPayload *ledger.BlockExamPayload
	if nextH == hExam+1 {
		if builder == nil {
			return nil, ledger.ErrExamPayloadInvalid
		}
		var err error
		examPayload, err = builder(curEp, hCommitTs, tipHash)
		if err != nil {
			return nil, err
		}
	}

	p.chainMu.Lock()
	if p.IsBFTHalted() || p.FatalError() != nil {
		ferr := p.FatalError()
		if ferr == nil {
			ferr = ErrFatalConsensusCommit
		}
		p.chainMu.Unlock()
		return nil, ferr
	}
	blk, prepared, err := p.Chain.PrepareProducedBlockWithExam(proposer, 0, timestampUnix, examPayload)
	if err != nil {
		p.chainMu.Unlock()
		return nil, err
	}
	if serr := CheckProducedBlockSize(blk, p.Chain.ValidatorCount()); serr != nil {
		p.chainMu.Unlock()
		return nil, serr
	}
	if persist := p.OnPersistBlockLocked; persist != nil {
		if perr := persist(blk); perr != nil {
			wrapped := p.LatchFatalStop(perr)
			p.chainMu.Unlock()
			p.triggerFatalConsensusStop(wrapped)
			return nil, wrapped
		}
	}
	p.Chain.CommitPreparedBlock(prepared)
	if post := p.OnBlockCommittedLocked; post != nil {
		if cerr := post(blk); cerr != nil {
			wrapped := p.LatchFatalStop(cerr)
			p.chainMu.Unlock()
			p.triggerFatalConsensusStop(wrapped)
			return nil, wrapped
		}
	}
	p.chainMu.Unlock()

	p.markSeen(blk.Hash())
	if cb := p.OnBlockApplied; cb != nil {
		cb(blk)
	}
	if ferr := p.FatalError(); ferr != nil || p.IsBFTHalted() {
		return nil, ferr
	}
	p.BroadcastBlock(blk, nil)
	return blk, nil
}

// connectedPeers returns a snapshot of handshaked peer connections except exclude.
func (p *PeerNode) connectedPeers(exclude *peerConn) []*peerConn {
	p.peersMu.RLock()
	targets := make([]*peerConn, 0, len(p.peers))
	for pc := range p.peers {
		if pc != exclude && pc.helloSeen {
			targets = append(targets, pc)
		}
	}
	p.peersMu.RUnlock()
	return targets
}

// queueBlockRelay retains one pending tip, never a backlog of model bytes.
// A peer missing intermediate heights asks for them via MsgGetBlocks.
func (p *PeerNode) queueBlockRelay(height uint64, exclude *peerConn) {
	p.peersMu.Lock()
	defer p.peersMu.Unlock()
	if height <= p.relayHeight {
		return
	}
	p.relayHeight, p.relayExclude = height, exclude
}

// A network-only gossip tick drains the latest tip. No timer, channel
// operation or goroutine launch occurs on the commit path.
func (p *PeerNode) relayCommittedBlocks() {
	defer p.wg.Done()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	var sent uint64
	for {
		select {
		case <-p.closed:
			return
		case <-ticker.C:
		}
		p.peersMu.Lock()
		height, exclude := p.relayHeight, p.relayExclude
		p.relayExclude = nil
		p.peersMu.Unlock()
		if height <= sent {
			continue
		}
		sent = height
		p.chainMu.RLock()
		blk, ok := p.Chain.BlockAt(height)
		p.chainMu.RUnlock()
		if ok {
			p.BroadcastBlock(blk, exclude)
		}
	}
}

// BroadcastBlock sends a block (including canonical .noe reveal brains) to all
// handshaked peers except exclude.
func (p *PeerNode) BroadcastBlock(blk *ledger.Block, exclude *peerConn) {
	wb, err := toWireBlock(blk)
	if err != nil {
		return
	}
	raw, err := encodeWireFrame(MsgBlock, wb)
	if err != nil {
		return
	}
	p.peersMu.RLock()
	targets := make([]*peerConn, 0, len(p.peers))
	for pc := range p.peers {
		if pc != exclude && pc.helloSeen {
			targets = append(targets, pc)
		}
	}
	p.peersMu.RUnlock()

	height := blk.Header.Height
	for _, pc := range targets {
		if err := pc.sendEncoded(MsgBlock, raw, nil); errors.Is(err, ErrSendQueueFull) && height > 0 {
			// If lowQ is full, record the block height in pc's on-demand pull
			// range so writeLoop fetches and sends it automatically once
			// earlier frames drain — without waiting for another new block.
			_ = pc.enqueueBlockRange(height, height, true)
		}
	}
}

// BannedCount returns the number of currently active IP bans for misbehavior.
func (p *PeerNode) BannedCount() int {
	now := time.Now()
	p.peersMu.RLock()
	defer p.peersMu.RUnlock()
	count := 0
	for _, until := range p.bannedIPs {
		if now.Before(until) {
			count++
		}
	}
	return count
}

func (p *PeerNode) handshakeTimeout() time.Duration {
	if p.HandshakeTimeout > 0 {
		return p.HandshakeTimeout
	}
	return DefaultHandshakeTimeout
}

func (p *PeerNode) frameReadTimeout() time.Duration {
	if p.FrameReadTimeout > 0 {
		return p.FrameReadTimeout
	}
	return DefaultFrameReadTimeout
}

func (p *PeerNode) idleReadTimeout() time.Duration {
	if p.IdleReadTimeout > 0 {
		return p.IdleReadTimeout
	}
	return DefaultIdleReadTimeout
}

func (p *PeerNode) banThreshold() int {
	if p.BanThreshold > 0 {
		return p.BanThreshold
	}
	return DefaultBanThreshold
}

func (p *PeerNode) banDuration() time.Duration {
	if p.BanDuration > 0 {
		return p.BanDuration
	}
	return DefaultBanDuration
}

func (p *PeerNode) penalizePeer(pc *peerConn, points int) bool {
	if points <= 0 {
		return false
	}
	p.peersMu.Lock()
	defer p.peersMu.Unlock()
	pc.score += points
	if pc.score >= p.banThreshold() {
		if pc.remoteIP != "" {
			if p.bannedIPs == nil {
				p.bannedIPs = make(map[string]time.Time)
			}
			p.bannedIPs[pc.remoteIP] = time.Now().Add(p.banDuration())
		}
		p.rejectedPeers++
		return true
	}
	return false
}

// completeClientHello performs the client side of the mandatory MsgHello
// handshake for ephemeral helper connections (FetchExamBundle, SyncBaselineDelta).
func completeClientHello(conn net.Conn, peerID string) error {
	msgType, payload, err := readFrame(conn)
	if err != nil {
		return err
	}
	if msgType != MsgHello {
		return fmt.Errorf("%w: expected server MsgHello, got 0x%02x", ErrUnknownMsg, msgType)
	}
	var srv HelloMsg
	if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&srv); err != nil {
		return err
	}
	return writeFrame(conn, MsgHello, HelloMsg{
		PeerID:          peerID,
		NetworkID:       srv.NetworkID,
		ProtocolVersion: CurrentProtocolVersion,
		MinPeerVersion:  DefaultMinPeerVersion,
		ClientVersion:   CurrentClientVersion,
		PolicyHash:      srv.PolicyHash,
		GenesisHash:     srv.GenesisHash,
		Height:          0,
	})
}

func (p *PeerNode) acceptLoop() {
	defer p.wg.Done()
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			select {
			case <-p.closed:
				return
			default:
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
		}
		if !p.attachConn(conn, "", true) {
			_ = conn.Close()
		}
	}
}

func (p *PeerNode) attachConn(conn net.Conn, dialedAddr string, inbound bool) bool {
	attached, _ := p.attachConnStatus(conn, dialedAddr, inbound)
	return attached
}

func (p *PeerNode) attachConnStatus(conn net.Conn, dialedAddr string, inbound bool) (attached bool, duplicate bool) {
	ip := remoteIPFromConn(conn)
	pc := &peerConn{
		conn:         conn,
		inbound:      inbound,
		remoteIP:     ip,
		writeTimeout: p.WriteTimeout,
	}
	if !inbound {
		if norm, ok := ValidatePeerAddr(dialedAddr); ok {
			pc.dialedAddr = norm
			pc.remoteListen = norm
		} else if _, port, err := net.SplitHostPort(dialedAddr); err == nil && ip != "" {
			if ipNorm, ok := ValidatePeerAddr(net.JoinHostPort(ip, port)); ok {
				pc.dialedAddr = ipNorm
				pc.remoteListen = ipNorm
			}
		}
	}
	p.chainMu.RLock()
	helloPolicyHash, helloGenesisHash, helloHeight := p.helloChainLocked()
	p.chainMu.RUnlock()

	now := time.Now()
	p.peersMu.Lock()
	select {
	case <-p.closed:
		p.peersMu.Unlock()
		return false, false
	default:
	}
	p.networkStarted = true
	if inbound {
		if until, banned := p.bannedIPs[ip]; banned {
			if now.Before(until) {
				p.rejectedPeers++
				p.peersMu.Unlock()
				return false, false
			}
			delete(p.bannedIPs, ip)
		}
		maxIn := p.MaxInboundPeers
		if maxIn <= 0 {
			maxIn = DefaultMaxInboundPeers
		}
		maxPerIP := p.MaxConnsPerIP
		if maxPerIP <= 0 {
			maxPerIP = DefaultMaxConnsPerIP
		}
		inCount, ipCount := p.transport.inboundCounts(ip)
		for existing := range p.peers {
			if existing.inbound {
				inCount++
				if ip != "" && existing.remoteIP == ip {
					ipCount++
				}
			}
		}
		if inCount >= maxIn || (ip != "" && ipCount >= maxPerIP) {
			p.rejectedPeers++
			p.peersMu.Unlock()
			return false, false
		}
	} else if pc.dialedAddr != "" && p.isOutboundConnectedToLocked(pc.dialedAddr) {
		// Another outbound connection to this exact target completed while dialing.
		p.peersMu.Unlock()
		return false, true
	}
	if p.transport != nil {
		p.beginHandshakeLocked(pc, dialedAddr, helloPolicyHash, helloGenesisHash, helloHeight)
		p.peersMu.Unlock()
		return true, false
	}
	writer := p.initWriter(pc)
	pc.helloSentHeight = helloHeight
	hello := HelloMsg{
		PeerID:          p.ID,
		NetworkID:       p.NetworkID,
		ProtocolVersion: p.ProtocolVersion,
		MinPeerVersion:  p.MinPeerVersion,
		ClientVersion:   p.ClientVersion,
		ListenAddr:      p.advertiseAddr(),
		PolicyHash:      helloPolicyHash,
		GenesisHash:     helloGenesisHash,
		Height:          helloHeight,
	}
	// Enqueue MsgHello BEFORE registering pc in p.peers so no concurrent
	// broadcast can ever race ahead of the mandatory handshake frame.
	_ = pc.send(MsgHello, hello)

	p.registerLocked(pc)
	p.peersMu.Unlock()

	go p.writeLoop(writer)
	go p.readLoop(pc)
	return true, false
}

func (p *PeerNode) initWriter(pc *peerConn) *asyncPeerWriter {
	writer := newAsyncPeerWriter(
		pc.conn,
		p.WriteTimeout,
		p.SendStallTimeout,
		p.SendHighMaxCount,
		p.SendHighMaxBytes,
		p.SendLowMaxCount,
		p.SendLowMaxBytes,
	)
	writer.pull = p.newPeerPullSources()
	writer.onFrameErrorForTest = p.onFrameErrorForTest
	writer.session = pc.session
	if pc.session != nil {
		pc.pages = &p.syncRequests
	}
	pc.writer = writer
	return writer
}

func (p *PeerNode) registerLocked(pc *peerConn) {
	p.nextConnID++
	pc.connID = p.nextConnID
	p.peers[pc] = struct{}{}
	// Track BOTH readLoop and writeLoop in p.wg BEFORE unlocking peersMu:
	// Close() closes p.closed before acquiring peersMu and only calls p.wg.Wait()
	// after releasing it, eliminating post-close leaks and wg.Add/wg.Wait races.
	p.wg.Add(2)
	if pc.remoteListen != "" && p.isPEXAddrRoutable(pc.remoteListen) {
		p.addrBook.Add(pc.remoteListen, pexNetGroup(pc.remoteListen))
	}
}

func (p *PeerNode) newPeerPullSources() peerPullSources {
	if rt := p.syncRuntimeV11(); rt != nil {
		return rt.pullSources(p)
	}
	return peerPullSources{
		tip: p.Height,
		blockEpoch: func(h uint64) (uint64, bool) {
			p.chainMu.RLock()
			defer p.chainMu.RUnlock()
			sum, ok := p.Chain.BlockSummaryAt(h)
			if !ok {
				return 0, false
			}
			return sum.Header.Epoch, true
		},
		fetchBlock: func(height uint64) ([]byte, bool) {
			p.chainMu.RLock()
			blk, ok := p.Chain.BlockAt(height)
			p.chainMu.RUnlock()
			if !ok || blk == nil {
				return nil, false
			}
			wb, err := toWireBlock(blk)
			if err != nil {
				return nil, false
			}
			raw, err := encodeWireFrame(MsgBlock, wb)
			if err != nil {
				return nil, false
			}
			return raw, true
		},
		fetchExamBundle: func(epoch uint64, sendNil bool) ([]byte, bool) {
			var zeroHash ncrypto.Hash
			if b, ok := p.GetExamBundle(epoch, zeroHash); ok {
				if wb, err := toWireExamBundle(b); err == nil {
					if raw, err := encodeWireFrame(MsgExamBundle, ExamBundleMsg{Bundle: wb}); err == nil {
						return raw, true
					}
				}
			}
			if !sendNil {
				return nil, false
			}
			raw, err := encodeWireFrame(MsgExamBundle, ExamBundleMsg{Bundle: nil})
			if err != nil {
				return nil, false
			}
			return raw, true
		},
		fetchChunks: func(hashes []ncrypto.Hash) ([]byte, bool) {
			var chunks []storage.StoredChunk
			p.chainMu.RLock()
			for _, h := range hashes {
				if idx, t, ok := p.Chain.GetDAChunkWithIndex(h); ok {
					chunks = append(chunks, storage.StoredChunk{Hash: h, TensorIndex: idx, Tensor: t})
				}
			}
			p.chainMu.RUnlock()
			raw, err := encodeWireFrame(MsgChunks, ChunksMsg{Chunks: chunks})
			if err != nil {
				return nil, false
			}
			return raw, true
		},
	}
}

func (p *PeerNode) writeLoop(w *asyncPeerWriter) {
	defer p.wg.Done()
	w.runWriteLoop()
}

// finishHelloLocked publishes the peer metadata, releases peersMu, then
// schedules exactly the same initial requests on both transports.
func (p *PeerNode) finishHelloLocked(pc *peerConn, h HelloMsg, myHeight uint64) {
	// Record peer version metadata and evaluate decentralized upgrade signaling.
	// Round-8 P0 #4: Prior to cryptographic mutual peer authentication
	// (Wire v11 MsgHelloAuth, SPEC-003 §4.2), NEVER disconnect, evict, or
	// reject any peer connection based on an unauthenticated self-reported
	// HelloMsg.PeerID (defeating the PEX impersonation eclipse primitive).
	var trigger *UpgradeStatus
	selfAddr := p.advertiseAddr()
	// Seed PeerRoundState consensus height from Hello before publishing helloSeen=true
	// so BroadcastBFTVote immediately knows the peer's active consensus height.
	pc.initPeerRoundState(h.Height + 1)
	pc.helloSeen = true
	pc.remoteID = h.PeerID
	pc.remoteNetID = h.NetworkID
	pc.remoteProto = h.ProtocolVersion
	pc.remoteMin = h.MinPeerVersion
	pc.remoteClient = h.ClientVersion
	pc.remoteHeight = h.Height
	if !pc.inbound && pc.remoteListen != "" && pc.remoteListen != selfAddr && p.isPEXAddrRoutable(pc.remoteListen) {
		// Verified outbound connection completed MsgHello handshake:
		// promote to the eclipse-resistant `tried` table (Bitcoin addrman MarkGood).
		p.addrBook.MarkGood(pc.remoteListen)
	}
	// Resolve advertised ListenAddr strictly to a routable IP literal: if the
	// peer advertised a hostname (e.g. Docker service name), bind its
	// advertised port to the observed TCP remote IP so hostnames never
	// enter PEX/addrman, and enforce IsRoutable filtering.
	advertisedIPAddr, advertisedOK := ValidatePeerAddr(h.ListenAddr)
	if !advertisedOK && h.ListenAddr != "" {
		if _, port, err := net.SplitHostPort(strings.TrimSpace(h.ListenAddr)); err == nil && pc.remoteIP != "" {
			advertisedIPAddr, advertisedOK = ValidatePeerAddr(net.JoinHostPort(pc.remoteIP, port))
		}
	}
	if advertisedOK && advertisedIPAddr != selfAddr && p.isPEXAddrRoutable(advertisedIPAddr) {
		if !pc.inbound && advertisedIPAddr == pc.remoteListen {
			// Already promoted to `tried` above.
		} else {
			pc.remoteListen = advertisedIPAddr
			srcGroup := pexNetGroup(pc.conn.RemoteAddr().String())
			p.addrBook.Add(advertisedIPAddr, srcGroup)
		}
	}
	st := p.computeUpgradeStatusLocked()
	if (st.UpgradeRecommended || st.UpgradeRequired) && st.HighestPeerProtocol > p.lastAlertProto {
		p.lastAlertProto = st.HighestPeerProtocol
		cp := st
		trigger = &cp
	}
	p.peersMu.Unlock()
	if trigger != nil && p.OnUpgradeSignal != nil {
		p.OnUpgradeSignal(*trigger)
	}

	// Ask handshaked peer for its known peer table (PEX) and announce our
	// current CometBFT PeerRoundState (Height, Round, Step) in BFT mode.
	// On the legacy transport PeerID is self-reported;
	// cryptographic authenticity is enforced on blocks/txs/votes via ML-DSA-65.
	_ = pc.send(MsgGetPeers, GetPeersMsg{MaxCount: MaxPEXShare})
	p.chainMu.RLock()
	bftEnabled := p.Chain != nil && p.Chain.HasValidators() || p.syncRuntimeV11() != nil && p.syncRuntimeV11().voting
	p.chainMu.RUnlock()
	if bftEnabled {
		if nrs := p.currentNewRoundStep(); nrs.Height > 0 {
			if pc.session != nil {
				_ = pc.send(MsgNewRoundStep, p.roundStepForV11(nrs))
			} else {
				_ = pc.send(MsgNewRoundStep, nrs)
			}
		}
		p.gossipActiveVotesToPeer(pc, h.Height+1)
	}

	if h.Height > myHeight {
		_ = pc.send(MsgGetBlocks, GetBlocksMsg{FromHeight: myHeight + 1})
	} else if p.syncRuntimeV11() == nil {
		// Proactively sync any cached Layer 1 exam bundles from equal-height peers
		_ = pc.send(MsgGetExamBundle, GetExamBundleMsg{Epoch: 0})
	}
	// Close the handshake-vs-BroadcastBlock race window: if local blocks were
	// committed AFTER we sent our initial Hello(helloSentHeight) and BEFORE we
	// set pc.helloSeen=true (so BroadcastBlock skipped pc while handshake was
	// still in flight), schedule those missed heights on the on-demand block
	// pull path so readLoop never blocks or buffers full block bodies.
	p.chainMu.RLock()
	curHeight := p.heightLocked()
	p.chainMu.RUnlock()
	startH := pc.helloSentHeight
	if h.Height > startH {
		startH = h.Height
	}
	if curHeight > startH && pc.session != nil {
		pc.writer.(*asyncPeerWriter).enqueuePage(startH + 1)
	} else if curHeight > startH {
		endH := curHeight
		if maxEnd := startH + MaxBlocksPerResponse; endH > maxEnd {
			endH = maxEnd
		}
		_ = pc.enqueueBlockRange(startH+1, endH, false)
	}
	p.peersMu.Lock()
	pc.helloComplete = true
	p.peersMu.Unlock()
}

func (p *PeerNode) readLoop(pc *peerConn) {
	defer p.wg.Done()
	p.relayOnce.Do(func() {
		p.wg.Add(1)
		go p.relayCommittedBlocks()
	})
	var page <-chan syncFrame
	stopReads := make(chan struct{})
	var reportInbound repairBucket
	techReports := pc.session != nil && p.syncRuntimeV11() != nil && p.NetworkID == protocol.TechTestnetID
	if techReports {
		p.wg.Add(1)
		go p.gossipReports(pc, stopReads)
	}
	defer func() {
		close(stopReads)
		if pc.pages != nil {
			pc.pages.disconnect(pc)
		}
		p.peersMu.Lock()
		delete(p.peers, pc)
		p.peersMu.Unlock()
		pc.closeSend()
		if page != nil {
			for f := range page {
				p.syncReads.used.Add(-f.charge())
			}
		}
	}()

	for {
		if page == nil && pc.pages != nil && pc.pages.outstanding(pc) {
			page = p.syncReads.readSyncBatch(pc.conn, p.idleReadTimeout(), p.frameReadTimeout(), stopReads, pc.session)
		}
		var msgType byte
		var payload []byte
		var err error
		if page != nil {
			f, ok := <-page
			if !ok {
				page = nil
				continue
			}
			p.syncReads.used.Add(-f.charge())
			select {
			case <-p.closed:
				return
			default:
			}
			msgType, payload, err = f.typ, f.payload, f.err
			if f.last {
				page = nil
			}
			if f.size != 0 {
				// The handoff is terminal. Let the first block start a new
				// batch before verification, even under budget pressure.
				page = nil
				msgType, payload, err = pc.session.body(pc.conn, f.size, 0)
			}
		} else if !pc.helloSeen {
			// Enforce strict handshake deadline before any protocol messages are allowed.
			ht := p.handshakeTimeout()
			msgType, payload, err = readFrameWithTimeout(pc.conn, ht, ht)
		} else {
			msgType, payload, err = pc.session.read(pc.conn, p.idleReadTimeout(), p.frameReadTimeout())
		}
		if err != nil {
			if report := p.onFrameErrorForTest; report != nil {
				report("read", err)
			}
			if pc.session != nil {
				p.handleTransportError(pc, err)
			}
			return
		}
		// P0 handshake gate: BEFORE MsgHello succeeds, NO other message type is permitted.
		if !pc.helloSeen && msgType != MsgHello {
			p.peersMu.Lock()
			p.rejectedPeers++
			p.peersMu.Unlock()
			_ = p.penalizePeer(pc, 50)
			return
		}
		if p.syncRuntimeV11() != nil {
			// V11 peers share framing, but own no v10 chain. Only validators
			// dispatch consensus messages, and both roles admit signed transactions.
			switch msgType {
			case MsgNoExamReport:
				if techReports && len(payload) == ledger.NoExamReportSize && reportInbound.allow(time.Now()) {
					p.chainMu.Lock()
					p.syncRuntimeV11().admitReport(payload)
					p.chainMu.Unlock()
				}
				continue
			case MsgGetPeers, MsgPeers, MsgGetBlocks, MsgBlocksEnd, MsgBlock, MsgTx:
			case MsgEvidence:
				if p.syncRuntimeV11().solo != nil {
					continue
				}
			case MsgProposal, MsgPrevote, MsgPrecommit, MsgNewRoundStep, MsgVoteSetMaj23, MsgVoteSetBits:
				if !p.syncRuntimeV11().voting {
					continue
				}
			default:
				continue
			}
		}
		// Vote verification can wait for the consensus lock. Keep draining
		// this connection while it waits, without dispatching a later frame
		// ahead of the vote or competing with an active sync reader.
		if page == nil && (msgType == MsgPrevote || msgType == MsgPrecommit) {
			page = p.syncReads.readBatch(pc.conn, p.idleReadTimeout(), p.frameReadTimeout(), stopReads, pc.session, false)
		}
		switch msgType {
		case MsgHello:
			// Round-9 P0 #3: A second MsgHello on an already-handshaked connection
			// is an immediate protocol violation (disconnect + penalize).
			if pc.helloSeen {
				p.peersMu.Lock()
				p.rejectedPeers++
				p.peersMu.Unlock()
				_ = p.penalizePeer(pc, 50)
				return
			}
			var h HelloMsg
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&h); err != nil {
				p.peersMu.Lock()
				p.rejectedPeers++
				p.peersMu.Unlock()
				_ = p.penalizePeer(pc, 50)
				return
			}
			p.peersMu.RLock()
			myNetID := p.NetworkID
			myMinVer := p.MinPeerVersion
			p.peersMu.RUnlock()

			p.chainMu.RLock()
			myPolicyHash := p.Chain.Policy().PolicyHash()
			myGenesis := p.Chain.GenesisHash()
			myHeight := p.Chain.Height()
			p.chainMu.RUnlock()

			markIncompatibleOutbound := func() {
				// Round-9 P0 #3: incompatiblePeers MUST record ONLY our own outbound
				// dialedAddr, NEVER an unauthenticated peer-advertised ListenAddr.
				if !pc.inbound && pc.dialedAddr != "" {
					p.incompatiblePeers[pc.dialedAddr] = struct{}{}
				}
			}

			flushHelloBeforeReject := func() {
				// Allow writeLoop a brief bounded window to flush our own
				// queued MsgHello onto the TCP socket before closing on
				// mismatch, so honest peers observe the mismatch symmetrically
				// instead of seeing an abrupt EOF.
				if w, ok := pc.writer.(*asyncPeerWriter); ok {
					w.waitHelloFlushed(p.closed, 100*time.Millisecond)
				}
			}

			// Enforce strict NetworkID isolation (prevents mainnet <-> testnet cross-talk)
			if h.NetworkID != "" && myNetID != "" && h.NetworkID != myNetID {
				p.peersMu.Lock()
				p.rejectedPeers++
				markIncompatibleOutbound()
				p.peersMu.Unlock()
				flushHelloBeforeReject()
				return
			}
			// Enforce local MinPeerVersion unconditionally (rejects legacy/v7 and zero versions).
			if h.ProtocolVersion < myMinVer {
				p.peersMu.Lock()
				p.rejectedPeers++
				markIncompatibleOutbound()
				p.peersMu.Unlock()
				flushHelloBeforeReject()
				return
			}
			// SPEC-003 §3.8 & §4.2: Explicitly verify NichePolicy commitment before GenesisHash
			// so economic parameter drift surfaces cleanly at handshake instead of late StateRoot forks.
			if h.PolicyHash != myPolicyHash {
				p.peersMu.Lock()
				p.rejectedPeers++
				p.policyMismatches++
				markIncompatibleOutbound()
				p.peersMu.Unlock()
				flushHelloBeforeReject()
				return
			}
			if h.GenesisHash != myGenesis {
				p.peersMu.Lock()
				p.rejectedPeers++
				markIncompatibleOutbound()
				p.peersMu.Unlock()
				flushHelloBeforeReject()
				return // incompatible chain
			}

			p.peersMu.Lock()
			p.finishHelloLocked(pc, h, myHeight)

		case MsgGetBlocks:
			var req GetBlocksMsg
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&req); err != nil {
				if p.penalizePeer(pc, 35) {
					return
				}
				continue
			}
			if !pc.allowGetBlocks(time.Now()) {
				if p.penalizePeer(pc, 20) {
					return
				}
				continue
			}
			// P0 #4: Validate requested block range FIRST before scheduling anything,
			// and schedule cached exam bundles ONLY for epochs covered by the requested
			// range. Both exam bundles and blocks are fetched on demand by writeLoop
			// one frame at a time so readLoop never blocks and unsent blocks occupy
			// zero queue memory and are never dropped.
			p.chainMu.RLock()
			tipH := p.heightLocked()
			if req.FromHeight == 0 || req.FromHeight > tipH {
				p.chainMu.RUnlock()
				// Round-10 P0 #2: If a peer observed a +2/3 precommit quorum for
				// tipH+1 without having received the candidate block body yet,
				// re-send any cached ProposalMsg(s) we hold for height tipH+1 so
				// it can verify and finalize via commitWithQC.
				if req.FromHeight == tipH+1 && p.syncRuntimeV11() != nil {
					p.sendProposalsV11(pc, req.FromHeight)
				} else if req.FromHeight == tipH+1 {
					for _, pm := range p.cachedProposalsForHeight(req.FromHeight) {
						_ = pc.send(MsgProposal, *pm)
					}
				}
				continue
			}
			if pc.session != nil {
				p.chainMu.RUnlock()
				pc.writer.(*asyncPeerWriter).enqueuePage(req.FromHeight)
				continue
			}
			endH := tipH
			if maxEnd := req.FromHeight + MaxBlocksPerResponse - 1; endH > maxEnd {
				endH = maxEnd
			}
			epochSet := make(map[uint64]struct{})
			var reqEpochs []uint64
			for h := req.FromHeight; h <= endH; h++ {
				if sum, ok := p.Chain.BlockSummaryAt(h); ok {
					if _, seenEp := epochSet[sum.Header.Epoch]; !seenEp {
						epochSet[sum.Header.Epoch] = struct{}{}
						reqEpochs = append(reqEpochs, sum.Header.Epoch)
					}
				}
			}
			p.chainMu.RUnlock()

			sort.Slice(reqEpochs, func(i, j int) bool { return reqEpochs[i] < reqEpochs[j] })
			if len(reqEpochs) > MaxExamBundlesPerSync {
				reqEpochs = reqEpochs[:MaxExamBundlesPerSync]
			}
			_ = pc.enqueueExamEpochs(reqEpochs, false)
			_ = pc.enqueueBlockRange(req.FromHeight, endH, false)

		case MsgBlocksEnd:
			if pc.session == nil {
				if p.penalizePeer(pc, 50) {
					return
				}
				continue
			}
			var end BlocksEndMsg
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&end); err != nil || !end.valid() {
				if p.penalizePeer(pc, 35) {
					return
				}
				continue
			}
			p.finishSyncPage(pc, end)

		case MsgBlock:
			if pc.session != nil && p.transport.blocks != nil {
				if p.transport.blocks.receive(pc, msgType, payload) {
					return
				}
				continue
			}
			// Round-11 P0 #2: halted gate MUST cover the plain MsgBlock sync apply path.
			if p.IsBFTHalted() || p.FatalError() != nil {
				return
			}
			var wb WireBlock
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&wb); err != nil {
				if p.penalizePeer(pc, 35) {
					return
				}
				continue
			}
			blk, err := fromWireBlock(&wb)
			if err != nil {
				p.chainMu.Lock()
				p.rejected++
				p.chainMu.Unlock()
				if p.penalizePeer(pc, 50) {
					return
				}
				continue
			}
			if page == nil && pc.remoteHeight > blk.Header.Height {
				page = p.syncReads.readSyncBatch(pc.conn, p.idleReadTimeout(), p.frameReadTimeout(), stopReads, pc.session)
			}
			if cb := p.onBlockDecodedForTest; cb != nil {
				cb(blk.Header.Height)
			}
			bHash := blk.Hash()
			if p.hasSeen(bHash) {
				continue
			}

			// Round-11/13 P0 #1: If we already observed a +2/3 precommit quorum for
			// (blk.Header.Height, bHash) while missing the block body, run the shared
			// stateless block-body gate BEFORE commitWithQC. A commitment/signature
			// mismatch is strictly a peer fault (reject & penalize sender; ONLY
			// clear in-flight and rotate if pc IS the in-flight request target,
			// never letting unsolicited pushes trigger a fetch storm).
			if pendingQC := p.pendingQuorumQCFor(blk.Header.Height, bHash); pendingQC != nil {
				p.chainMu.RLock()
				sched := p.Chain.Schedule()
				p.chainMu.RUnlock()
				if err := validateBlockBodyStateless(blk, &sched, false); err != nil {
					p.chainMu.Lock()
					p.rejected++
					p.chainMu.Unlock()
					wasTarget := p.markPendingFetchPeerBad(pc, bHash)
					banned := p.penalizePeer(pc, 50)
					if wasTarget {
						p.requestPendingQuorumBlockIfNeeded(false, true)
					}
					if banned {
						return
					}
					continue
				}
				// Valid body matched the +2/3 quorum hash: reset cross-height fetch
				// demotion for this peer's group BEFORE committing height so callers
				// observing height+1 immediately see the cleared counter.
				p.clearFetchGlobalTimeout(pc)
				_, _ = p.commitWithQC(blk, pendingQC)
				continue
			}

			// Round-14 P0 #2: Stage-based classification on the MsgBlock sync path
			// (no sentinel guessing via errors.Is):
			//   Stage 1: Verify Height/PrevHash chain link and +2/3 QuorumCertificate
			//            (failure => peer fault, +50 penalty, discard).
			//   Stage 2: Run shared stateless block-body gate validateBlockBodyStateless
			//            (failure => peer fault, +50 penalty, discard).
			//   Stage 3: Execute PrepareBlock + OnPersistBlockLocked + CommitPreparedBlock
			//            + OnBlockCommittedLocked under chainMu. Once Stages 1 & 2 pass
			//            with a verified +2/3 QC, ANY execution error (regardless of
			//            wrapped sentinel) is local consensus divergence => LockOutFatal
			//            with ZERO peer penalty, matching commitWithQC identically.
			p.chainMu.RLock()
			curHPre := p.Chain.Height()
			tipHashPre := p.Chain.TipHash()
			hasValsPre := p.Chain.HasValidators()
			var vsPre *ledger.ValidatorSet
			var genHashPre ncrypto.Hash
			if hasValsPre {
				vsPre = p.Chain.Validators()
				genHashPre = p.Chain.GenesisHash()
			}
			schedSync := p.Chain.Schedule()
			p.chainMu.RUnlock()
			if blk.Header.Height > curHPre+1 {
				// We are missing intermediate blocks -> request catch-up from peer,
				// coalescing identical FromHeight requests within 500ms so a burst of
				// out-of-order future blocks never trips the peer's allowGetBlocks limit.
				needH := curHPre + 1
				now := time.Now()
				if pc.lastGapGetBlocksH != needH || now.Sub(pc.lastGapGetBlocksAt) >= 500*time.Millisecond {
					pc.lastGapGetBlocksH = needH
					pc.lastGapGetBlocksAt = now
					_ = pc.send(MsgGetBlocks, GetBlocksMsg{FromHeight: needH})
				}
				continue
			}
			if blk.Header.Height <= curHPre {
				continue
			}
			// Stage 1 (pre-lock): chain link + QuorumCertificate verification.
			if blk.Header.PrevHash != tipHashPre {
				p.chainMu.Lock()
				p.rejected++
				p.chainMu.Unlock()
				if p.penalizePeer(pc, 50) {
					return
				}
				continue
			}
			qcVerifiedPre := false
			if hasValsPre {
				if vsPre == nil || blk.QC == nil || ledger.VerifyQuorumCertificate(vsPre, genHashPre, blk.Header, blk.QC) != nil {
					p.chainMu.Lock()
					p.rejected++
					p.chainMu.Unlock()
					if p.penalizePeer(pc, 50) {
						return
					}
					continue
				}
				qcVerifiedPre = true
			}
			// Stage 2 (pre-lock): shared stateless block-body gate.
			if err := validateBlockBodyStateless(blk, &schedSync, false); err != nil {
				p.chainMu.Lock()
				p.rejected++
				p.chainMu.Unlock()
				if p.penalizePeer(pc, 50) {
					return
				}
				continue
			}

			p.chainMu.Lock()
			if p.IsBFTHalted() || p.FatalError() != nil {
				p.chainMu.Unlock()
				return
			}
			curH := p.Chain.Height()
			if blk.Header.Height > curH+1 {
				// We are missing intermediate blocks -> request catch-up from peer
				p.chainMu.Unlock()
				needH := curH + 1
				now := time.Now()
				if pc.lastGapGetBlocksH != needH || now.Sub(pc.lastGapGetBlocksAt) >= 500*time.Millisecond {
					pc.lastGapGetBlocksH = needH
					pc.lastGapGetBlocksAt = now
					_ = pc.send(MsgGetBlocks, GetBlocksMsg{FromHeight: needH})
				}
				continue
			}
			if blk.Header.Height <= curH {
				p.chainMu.Unlock()
				continue
			}
			// Re-check Stage 1 link/QC under write lock in case tip advanced concurrently.
			if blk.Header.PrevHash != p.Chain.TipHash() {
				p.rejected++
				p.chainMu.Unlock()
				if p.penalizePeer(pc, 50) {
					return
				}
				continue
			}
			qcVerified := false
			if p.Chain.HasValidators() {
				if qcVerifiedPre && curH == curHPre && p.Chain.TipHash() == tipHashPre {
					qcVerified = true
				} else {
					vsCur := p.Chain.Validators()
					if vsCur == nil || blk.QC == nil || ledger.VerifyQuorumCertificate(vsCur, p.Chain.GenesisHash(), blk.Header, blk.QC) != nil {
						p.rejected++
						p.chainMu.Unlock()
						if p.penalizePeer(pc, 50) {
							return
						}
						continue
					}
					qcVerified = true
				}
			}
			// Stage 3 (CometBFT ordering under single chainMu lock):
			// dry-run validate -> persist to disk -> advance in-memory tip -> post-commit.
			prepared, applyErr := p.Chain.PrepareBlock(blk)
			if applyErr != nil {
				// With no validator set there is no QC. A local DAS invariant
				// failure still belongs to this node, never to the sending peer.
				if qcVerified || errors.Is(applyErr, protocol.ErrInternalDASInvariant) {
					fatalErr := fmt.Errorf("%w: sync height=%d hash=%s: %w", ErrFatalConsensusCommit, blk.Header.Height, bHash.Short(), applyErr)
					wrapped := p.LatchFatalStop(fatalErr)
					p.chainMu.Unlock()
					p.triggerFatalConsensusStop(wrapped)
					return
				}
				p.rejected++
				p.chainMu.Unlock()
				if p.penalizePeer(pc, 50) {
					return
				}
				continue
			}
			if persist := p.OnPersistBlockLocked; persist != nil {
				if perr := persist(blk); perr != nil {
					wrapped := p.LatchFatalStop(perr)
					p.chainMu.Unlock()
					p.triggerFatalConsensusStop(wrapped)
					return
				}
			}
			p.Chain.CommitPreparedBlock(prepared)
			if post := p.OnBlockCommittedLocked; post != nil {
				if cerr := post(blk); cerr != nil {
					wrapped := p.LatchFatalStop(cerr)
					p.chainMu.Unlock()
					p.triggerFatalConsensusStop(wrapped)
					return
				}
			}
			newH := p.Chain.Height()
			p.chainMu.Unlock()

			p.markSeen(bHash)
			p.clearFetchGlobalTimeout(pc)
			if cb := p.OnBlockApplied; cb != nil {
				cb(blk)
			}
			if p.IsBFTHalted() || p.FatalError() != nil {
				return
			}
			p.onBFTHeightCommitted(blk)
			// If catching up across batched >MaxBlocksPerResponse sync, request next page.
			if pc.session == nil && newH%MaxBlocksPerResponse == 0 && pc.remoteHeight > newH {
				_ = pc.send(MsgGetBlocks, GetBlocksMsg{FromHeight: newH + 1})
			}
			// Gossip valid block onward to other peers
			p.queueBlockRelay(blk.Header.Height, pc)

		case MsgGetManifest:
			p.chainMu.RLock()
			manifest := p.Chain.ActiveEpochBaselineManifest()
			p.chainMu.RUnlock()
			_ = pc.send(MsgManifest, ManifestMsg{Manifest: manifest})

		case MsgGetChunks:
			var req GetChunksMsg
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&req); err != nil {
				continue
			}
			_ = pc.enqueueChunkHashes(req.Hashes)

		case MsgGetPeers:
			var req GetPeersMsg
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&req); err != nil {
				continue
			}
			limit := req.MaxCount
			if limit <= 0 || limit > MaxPEXShare {
				limit = MaxPEXShare
			}
			selfAddr := p.advertiseAddr()
			p.peersMu.RLock()
			requesterAddr := pc.remoteListen
			addrs := p.addrBook.ShareAddrs(selfAddr, requesterAddr, limit)
			p.peersMu.RUnlock()
			_ = pc.send(MsgPeers, PeersMsg{Addrs: addrs})

		case MsgPeers:
			var pm PeersMsg
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&pm); err != nil {
				continue
			}
			// Round-11 P1 #6: MsgPeers NEVER dials peer-supplied addresses directly.
			// Valid, routable addresses are ONLY admitted into addrman's `new` table
			// (subject to IsRoutable + per-/16 bucket caps); all outbound PEX dials
			// happen exclusively through addrman.Select in the reconnect loop.
			selfAddr := p.advertiseAddr()
			srcGroup := pexNetGroup(pc.conn.RemoteAddr().String())
			p.peersMu.Lock()
			for i, raw := range pm.Addrs {
				if i >= MaxPEXShare {
					break // bound per-message processing against PEX flooding
				}
				norm, ok := ValidatePeerAddr(raw)
				if !ok || norm == selfAddr || !p.isPEXAddrRoutable(norm) {
					continue
				}
				p.addrBook.Add(norm, srcGroup)
			}
			p.peersMu.Unlock()

		case MsgGetExamBundle:
			var req GetExamBundleMsg
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&req); err != nil {
				continue
			}
			if req.Epoch == 0 {
				_ = pc.enqueueExamEpochs(p.snapshotExamBundleEpochs(MaxExamBundlesPerSync), false)
				continue
			}
			_ = pc.enqueueExamEpochs([]uint64{req.Epoch}, true)

		case MsgExamBundle:
			var em ExamBundleMsg
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&em); err != nil {
				if p.penalizePeer(pc, 35) {
					return
				}
				continue
			}
			if em.Bundle == nil {
				continue
			}
			b, err := fromWireExamBundle(em.Bundle)
			if err != nil {
				p.examMu.Lock()
				p.rejectedExams++
				p.examMu.Unlock()
				if p.penalizePeer(pc, 35) {
					return
				}
				continue
			}
			added, err := p.PutExamBundle(b)
			if err != nil || !added {
				continue
			}
			if cb := p.OnExamBundle; cb != nil {
				cb(b)
			}
			if p.IsBFTHalted() || p.FatalError() != nil {
				return
			}
			p.BroadcastExamBundle(b, pc)

		case MsgProposal:
			if pc.session != nil && p.transport.blocks != nil {
				if p.transport.blocks.receive(pc, msgType, payload) {
					return
				}
				continue
			}
			if pts := p.handleProposal(pc, payload); pts > 0 {
				if p.penalizePeer(pc, pts) {
					return
				}
			}

		case MsgPrevote:
			if p.handleBFTVote(pc, MsgPrevote, payload) {
				if p.penalizePeer(pc, 25) {
					return
				}
			}

		case MsgPrecommit:
			if p.handleBFTVote(pc, MsgPrecommit, payload) {
				if p.penalizePeer(pc, 25) {
					return
				}
			}

		case MsgVoteSetMaj23, MsgVoteSetBits:
			if pc.session != nil && p.handleVoteRepair(pc, msgType, payload, time.Now()) && p.penalizePeer(pc, 25) {
				return
			}

		case MsgNewRoundStep:
			if p.handleNewRoundStep(pc, payload) {
				if p.penalizePeer(pc, 25) {
					return
				}
			}

		case MsgEvidence:
			var em EvidenceMsg
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&em); err != nil || em.Evidence == nil {
				if p.penalizePeer(pc, 25) {
					return
				}
				continue
			}
			// Round-7 P0 #2: Before signature verification, deduplicate strictly by
			// the exact canonical evidence hash (NEVER by (offender, height)) so a
			// forged proof cannot poison the real proof, while re-gossiped identical
			// evidence skips ML-DSA-65 verification with zero penalty.
			if rt := p.syncRuntimeV11(); rt != nil {
				stop, invalid := rt.receiveEvidence(p, pc, em.Evidence)
				if stop || (invalid && p.penalizePeer(pc, 25)) {
					return
				}
				continue
			}
			evHash := em.Evidence.Hash()
			p.seenEvMu.Lock()
			alreadySeen := p.seenEvidence != nil && p.seenEvidence.Has(evHash)
			if alreadySeen {
				p.dedupedEvidence++
			}
			p.seenEvMu.Unlock()
			if alreadySeen {
				continue
			}

			p.chainMu.Lock()
			err := p.Chain.SubmitEvidence(em.Evidence)
			p.chainMu.Unlock()
			if err != nil {
				if isObjectiveInvalidEvidenceError(err) {
					if p.penalizePeer(pc, 25) {
						return
					}
				} else if errors.Is(err, ledger.ErrDuplicateEvidence) {
					// Valid proof for an already-pooled or already-slashed offense:
					// cache its exact hash only and never penalize the honest relayer.
					p.markSeenEvidence(evHash)
				}
				continue
			}
			p.markSeenEvidence(evHash)
			p.BroadcastEvidence(em.Evidence, pc)

		case MsgTx:
			if !pc.allowTx(time.Now(), p.TxBurst, p.TxRefillPerSec) {
				continue
			}
			// Round-5 P0 #5 (Bitcoin wtxid semantics, SPEC-003 §4.5.6):
			// Key rejectedTxLRU by the hash of the full wire payload bytes
			// (covering SenderPubKey, Signature, and framing) before gob decode
			// or ML-DSA-65 verify. Cache hits drop silently with ZERO penalty
			// so pubkey-substitution poisoning cannot censor genuine txs or
			// punish honest relayers.
			wtxid := wireTxHash(payload)
			p.chainMu.RLock()
			curHCheck := p.heightLocked()
			p.chainMu.RUnlock()
			p.seenTxMu.Lock()
			wasRej := false
			if p.rejectedTx != nil {
				wasRej, _ = p.rejectedTx.IsRejected(wtxid, curHCheck)
			}
			p.seenTxMu.Unlock()
			if wasRej {
				continue
			}
			var tm TxMsg
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&tm); err != nil || tm.Tx == nil {
				p.seenTxMu.Lock()
				if p.rejectedTx != nil {
					p.rejectedTx.Add(wtxid, curHCheck, true)
				}
				p.seenTxMu.Unlock()
				if p.penalizePeer(pc, 20) {
					return
				}
				continue
			}
			tx, err := fromWireTx(tm.Tx)
			if err != nil {
				p.seenTxMu.Lock()
				if p.rejectedTx != nil {
					p.rejectedTx.Add(wtxid, curHCheck, true)
				}
				p.seenTxMu.Unlock()
				if p.penalizePeer(pc, 20) {
					return
				}
				continue
			}
			if p.syncRuntimeV11() != nil {
				_, err := p.submitTxV11(tx, pc)
				if err != nil {
					objective := isObjectiveInvalidTxError(err)
					p.seenTxMu.Lock()
					if p.rejectedTx != nil {
						p.rejectedTx.Add(wtxid, curHCheck, objective)
					}
					p.seenTxMu.Unlock()
					if objective && p.penalizePeer(pc, 20) {
						return
					}
				}
				continue
			}
			txID := tx.ID()
			// P0 #4: Check read-only seenTx BEFORE invoking SubmitTx/ML-DSA verify;
			// ONLY mark seenTx AFTER SubmitTx succeeds so state-raced txs stay retryable on next height.
			p.seenTxMu.Lock()
			already := p.seenTx.Has(txID)
			p.seenTxMu.Unlock()
			if already {
				continue
			}
			p.chainMu.Lock()
			err = p.Chain.SubmitTx(tx)
			curH := p.Chain.Height()
			curEp := p.Chain.ActiveEpochNumber()
			p.chainMu.Unlock()
			if err != nil {
				objInvalid := isObjectiveInvalidTxError(err)
				p.seenTxMu.Lock()
				if p.rejectedTx != nil {
					p.rejectedTx.Add(wtxid, curH, objInvalid)
				}
				p.seenTxMu.Unlock()
				if cb := p.OnTxDropped; cb != nil {
					cb([]ledger.TxRejection{{
						TxID:   txID,
						Type:   tx.Type,
						Sender: tx.Sender,
						Nonce:  tx.Nonce,
						Height: curH + 1,
						Epoch:  curEp,
						Reason: err.Error(),
					}})
				}
				// P0 #4: Penalize peer ONLY on first-seen objective cryptographic/structural invalidity,
				// never on state/nonce/window/balance/fee/mempool-capacity races or wtxid cache hits!
				if objInvalid {
					if p.penalizePeer(pc, 20) {
						return
					}
				}
				continue
			}
			p.seenTxMu.Lock()
			newlySeen := p.seenTx.Add(txID)
			p.seenTxMu.Unlock()
			if cb := p.OnMempoolChanged; cb != nil {
				cb()
			}
			if newlySeen {
				p.BroadcastTx(tx, pc)
			}
		}
	}
}

// DeltaSyncStats reports exact bandwidth savings from cross-generation delta
// chunk synchronization over TCP.
type DeltaSyncStats struct {
	TotalChunks            int
	ReusedLocalChunks      int
	FetchedChunks          int
	TotalWeightBytes       uint64
	TransferredWeightBytes uint64
	SavedBytes             uint64
}

// SyncBaselineDelta performs a zero-trust, content-addressed delta sync of the
// remote peer's active winning brain into localStore:
//  1. Fetches the compact BrainManifest and verifies ArchHash + WeightRoot against
//     the trusted 32-byte on-chain roots.
//  2. Diffs ChunkHashes against localStore, requesting ONLY missing delta chunks
//     over TCP (skipping unchanged weight layers from prior generations).
//  3. Verifies every downloaded chunk's SHA-256 hash bit-for-bit before storing,
//     then reconstructs and verifies the full executable evalvm.Brain.
func SyncBaselineDelta(
	remoteAddr string,
	localStore *storage.CASStore,
	expectedArchHash ncrypto.Hash,
	expectedWeightRoot ncrypto.Hash,
) (*evalvm.Brain, DeltaSyncStats, error) {
	return (*PeerNode)(nil).syncBaselineDelta(remoteAddr, localStore, expectedArchHash, expectedWeightRoot)
}

func (p *PeerNode) syncBaselineDelta(
	remoteAddr string,
	localStore *storage.CASStore,
	expectedArchHash ncrypto.Hash,
	expectedWeightRoot ncrypto.Hash,
) (*evalvm.Brain, DeltaSyncStats, error) {
	if localStore == nil {
		return nil, DeltaSyncStats{}, errors.New("p2p: nil local CASStore")
	}
	conn, err := net.DialTimeout("tcp", remoteAddr, 5*time.Second)
	if err != nil {
		return nil, DeltaSyncStats{}, fmt.Errorf("p2p: delta sync dial %s: %w", remoteAddr, err)
	}
	defer conn.Close()
	session, err := p.clientHello(conn, "delta-sync", 10*time.Second)
	if err != nil {
		return nil, DeltaSyncStats{}, err
	}
	if err := session.clientWrite(conn, MsgGetManifest, GetManifestMsg{}); err != nil {
		return nil, DeltaSyncStats{}, err
	}

	var manifest *storage.BrainManifest
	for {
		msgType, payload, err := session.clientRead(conn)
		if err != nil {
			return nil, DeltaSyncStats{}, err
		}
		if msgType == MsgHello || msgType == MsgGetPeers || msgType == MsgGetExamBundle || msgType == MsgGetBlocks || msgType == MsgNewRoundStep {
			continue
		}
		if msgType != MsgManifest {
			return nil, DeltaSyncStats{}, fmt.Errorf("%w: expected MsgManifest, got 0x%02x", ErrUnknownMsg, msgType)
		}
		var mm ManifestMsg
		if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&mm); err != nil {
			return nil, DeltaSyncStats{}, err
		}
		manifest = mm.Manifest
		break
	}

	if manifest == nil {
		return nil, DeltaSyncStats{}, errors.New("p2p: peer has no active BrainManifest (DAS not enabled)")
	}
	if manifest.ArchHash != expectedArchHash || manifest.WeightRoot != expectedWeightRoot {
		return nil, DeltaSyncStats{}, storage.ErrManifestMismatch
	}

	stats := DeltaSyncStats{TotalChunks: len(manifest.ChunkHashes)}
	var missing []ncrypto.Hash
	seenMissing := make(map[ncrypto.Hash]bool)
	for _, h := range manifest.ChunkHashes {
		if localStore.HasChunk(h) {
			stats.ReusedLocalChunks++
		} else if !seenMissing[h] {
			seenMissing[h] = true
			missing = append(missing, h)
		}
	}

	if len(missing) > 0 {
		if err := session.clientWrite(conn, MsgGetChunks, GetChunksMsg{Hashes: missing}); err != nil {
			return nil, DeltaSyncStats{}, err
		}
		for {
			msgType, payload, err := session.clientRead(conn)
			if err != nil {
				return nil, DeltaSyncStats{}, err
			}
			if msgType == MsgHello || msgType == MsgGetPeers || msgType == MsgGetExamBundle || msgType == MsgGetBlocks {
				continue
			}
			if msgType != MsgChunks {
				return nil, DeltaSyncStats{}, fmt.Errorf("%w: expected MsgChunks, got 0x%02x", ErrUnknownMsg, msgType)
			}
			var cm ChunksMsg
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&cm); err != nil {
				return nil, DeltaSyncStats{}, err
			}
			for _, ch := range cm.Chunks {
				if err := localStore.PutChunk(ch.TensorIndex, ch.Hash, ch.Tensor); err != nil {
					return nil, DeltaSyncStats{}, err
				}
				stats.FetchedChunks++
				stats.TransferredWeightBytes += ch.Tensor.ByteSize()
			}
			break
		}
	}

	brain, err := localStore.GetBrain(manifest)
	if err != nil {
		return nil, DeltaSyncStats{}, err
	}
	stats.TotalWeightBytes = brain.Weights.TotalBytes()
	if stats.TotalWeightBytes > stats.TransferredWeightBytes {
		stats.SavedBytes = stats.TotalWeightBytes - stats.TransferredWeightBytes
	}
	return brain, stats, nil
}

func (p *PeerNode) hasSeen(h ncrypto.Hash) bool {
	p.seenMu.Lock()
	defer p.seenMu.Unlock()
	return p.seen.Has(h)
}

func (p *PeerNode) markSeen(h ncrypto.Hash) {
	p.seenMu.Lock()
	defer p.seenMu.Unlock()
	p.seen.Add(h)
}

// SetDefaultBFTTimeouts configures unset (<= 0) Tendermint Algorithm 1 liveness
// timeout fields under p.bftMu so concurrent proposal/vote handlers reading
// timeout*Duration() never race with node startup.
func (p *PeerNode) SetDefaultBFTTimeouts(propose, prevote, precommit, delta time.Duration) {
	if p == nil {
		return
	}
	p.bftMu.Lock()
	defer p.bftMu.Unlock()
	if p.TimeoutPropose <= 0 && propose > 0 {
		p.TimeoutPropose = propose
	}
	if p.TimeoutPrevote <= 0 && prevote > 0 {
		p.TimeoutPrevote = prevote
	}
	if p.TimeoutPrecommit <= 0 && precommit > 0 {
		p.TimeoutPrecommit = precommit
	}
	if p.TimeoutDelta <= 0 && delta > 0 {
		p.TimeoutDelta = delta
	}
}
