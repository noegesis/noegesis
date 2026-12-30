package p2p

import (
	"net"
	"sync/atomic"
	"time"
)

// The budget is shared across the whole node, not multiplied by peer count.
// Charge backing capacity (including the message tag), not just payload length.
// This is a limit on queued data, separate from the frame currently executing.
const syncReadLimit = 128 << 20

type syncReadBudget struct{ used atomic.Int64 }

func (b *syncReadBudget) reserve(n int64) bool {
	for {
		used := b.used.Load()
		if n > syncReadLimit-used {
			return false
		}
		if b.used.CompareAndSwap(used, used+n) {
			return true
		}
	}
}

type syncFrame struct {
	// On the final buffered frame the producer has relinquished the socket.
	// A vote at the batch boundary can therefore start the next read immediately.
	last    bool
	typ     byte
	payload []byte
	err     error
	// A nonzero size hands a validated header back to the consumer without
	// buffering its body. Only the last entry in a batch can do this.
	size     int
	overhead int64
}

func (f syncFrame) charge() int64 {
	if f.payload == nil {
		return 0
	}
	return int64(cap(f.payload)) + 1 + f.overhead
}

// readSyncBatch temporarily owns the socket's read side. Control frames can
// interleave with blocks, including after the last advertised block. Preserve
// their exact position and leave all decoding and state changes to readLoop.
// Each read has a channel slot, so cancellation never waits on the consumer.
func (b *syncReadBudget) readSyncBatch(conn net.Conn, idle, body time.Duration, stop <-chan struct{}, sessions ...*peerSession) <-chan syncFrame {
	var session *peerSession
	if len(sessions) > 0 {
		session = sessions[0]
	}
	return b.readBatch(conn, idle, body, stop, session, true)
}

// During vote processing a peer can send round updates, votes and a forwarded
// proposal back-to-back. Bound speculative reads by both a small frame count
// and the same node-wide byte budget as block sync. Only authenticated sync
// pages may continue until MsgBlocksEnd without a fixed frame count.
const voteReadWindow = 8

func (b *syncReadBudget) readBatch(conn net.Conn, idle, body time.Duration, stop <-chan struct{}, session *peerSession, syncPage bool) <-chan syncFrame {
	limit := voteReadWindow
	if syncPage {
		limit = MaxBlocksPerResponse
	}
	untilEnd := syncPage && session != nil
	frames := make(chan syncFrame, limit)
	var result <-chan syncFrame = frames
	if untilEnd {
		result = queuePageFrames(frames)
	}
	go func() {
		defer close(frames)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			n, err := session.header(conn, idle)
			if err != nil {
				frames <- syncFrame{err: err}
				return
			}
			// No credit is held waiting for a header. Allow spare capacity for
			// incremental growth, then refund the difference on completion.
			reserve := 2 * int64(n)
			if session != nil {
				// AEAD opens in place in an exactly sized ciphertext buffer.
				reserve = int64(n)
				// Interleaved tiny control frames also consume queue memory.
				// A flood must exhaust the shared budget before exhausting RAM.
				if i >= cap(frames) {
					reserve = max(reserve, 128)
				}
			}
			if !b.reserve(reserve) {
				// The payload clock starts on header receipt even when the
				// consumer must finish this frame itself.
				if body > 0 {
					_ = conn.SetReadDeadline(time.Now().Add(body))
				}
				frames <- syncFrame{size: n}
				return
			}
			typ, payload, err := session.body(conn, n, body)
			f := syncFrame{typ: typ, payload: payload, err: err}
			// Slice growth is implementation-defined. Keep the queue bound
			// even if append allocated more than twice the declared size.
			if f.charge() > reserve {
				f.payload = make([]byte, len(payload))
				copy(f.payload, payload)
			}
			if session != nil && i >= cap(frames) && f.payload != nil {
				f.overhead = max(0, 128-f.charge())
			}
			b.used.Add(f.charge() - reserve)
			f.last = (!untilEnd && i+1 == cap(frames)) || (session != nil && typ == MsgBlocksEnd)
			frames <- f
			if err != nil || f.last {
				return
			}
		}
	}()
	return result
}

// While the consumer verifies a block, accept further frames until the
// authenticated page end or the shared byte budget hands back a header.
// A frame-count ceiling would stall a valid 128-block page with bundles.
func queuePageFrames(input <-chan syncFrame) <-chan syncFrame {
	output := make(chan syncFrame)
	go func() {
		defer close(output)
		var pending []syncFrame
		for input != nil || len(pending) != 0 {
			var send chan syncFrame
			var first syncFrame
			if len(pending) != 0 {
				send, first = output, pending[0]
			}
			select {
			case frame, ok := <-input:
				if !ok {
					input = nil
					continue
				}
				pending = append(pending, frame)
			case send <- first:
				pending[0] = syncFrame{}
				pending = pending[1:]
			}
		}
	}()
	return output
}
