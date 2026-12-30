package p2p

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// The voter owns the consensus lock until the next proposal has crossed
// an unbuffered pipe. With a synchronous reader the proposal writer times
// out. Both malformed messages must still reach their original handlers.
func TestR17ProposalBehindBusyVote(t *testing.T) {
	for _, mode := range []string{"plain", "v11"} {
		t.Run(mode, func(t *testing.T) {
			p := NewPeerNode("receiver", newUpgradeTestChain(t))
			defer func() {
				p.Close()
				if n := p.syncReads.used.Load(); n != 0 {
					t.Errorf("leaked %d queued bytes", n)
				}
			}()
			a, b := net.Pipe()
			defer a.Close()
			pc := &peerConn{conn: b, helloSeen: true}
			write := func(tag byte, data []byte) error {
				raw := make([]byte, 5+len(data))
				binary.BigEndian.PutUint32(raw, uint32(len(data)+1))
				raw[4] = tag
				copy(raw[5:], data)
				return writeFull(a, raw)
			}
			if mode == "v11" {
				enable19(t, p)
				i, r := v11Configs(t)
				tx, rx := v11Connected(t, a, b, i, r)
				pc.session = &peerSession{rx}
				write = tx.WriteMsg
			}
			p.peers[pc] = struct{}{}
			p.wg.Add(1)
			go p.readLoop(pc)
			func() {
				p.bftMu.Lock()
				defer p.bftMu.Unlock()
				if err := a.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Fatal(err)
				}
				if err := write(MsgPrevote, []byte{0}); err != nil {
					t.Fatal(err)
				}
				body := make([]byte, 256<<10)
				if err := write(MsgProposal, body); err != nil {
					t.Fatalf("proposal stalled behind prevote: %v", err)
				}
				if n := p.syncReads.used.Load(); n < int64(len(body)) || n > syncReadLimit {
					t.Fatalf("unaccounted proposal: %d", n)
				}
			}()
			waitExamCond(t, 5*time.Second, func() bool { return p.RejectedVotes() == 1 && p.RejectedProposals() == 1 }, "both rejected")
			if p.PeerCount() != 1 || p.BannedCount() != 0 {
				t.Fatalf("peers=%d bans=%d", p.PeerCount(), p.BannedCount())
			}
		})
	}
}

// A stream of tiny valid frame headers must not turn a vote into an
// unbounded page. Stop before reading the next header, including on v11.
func TestR17VoteReadWindow(t *testing.T) {
	for _, mode := range []string{"plain", "v11"} {
		t.Run(mode, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			var send, recv *peerSession
			if mode == "v11" {
				i, r := v11Configs(t)
				tx, rx := v11Connected(t, a, b, i, r)
				send, recv = &peerSession{tx}, &peerSession{rx}
			}
			var budget syncReadBudget
			done := make(chan error, 1)
			go func() {
				for i := 0; i <= voteReadWindow; i++ {
					if err := send.writeQueued(a, []byte{0, 0, 0, 2, MsgPrecommit, byte(i)}); err != nil {
						done <- err
						return
					}
				}
				done <- nil
			}()
			frames := budget.readBatch(b, 5*time.Second, 5*time.Second, nil, recv, false)
			count := 0
			for f := range frames {
				if f.err != nil || f.typ != MsgPrecommit || len(f.payload) != 1 || int(f.payload[0]) != count || f.last != (count == voteReadWindow-1) {
					t.Fatalf("frame %d: %+v", count, f)
				}
				budget.used.Add(-f.charge())
				count++
			}
			if count != voteReadWindow || budget.used.Load() != 0 {
				t.Fatalf("frames=%d used=%d", count, budget.used.Load())
			}
			tag, data, err := recv.read(b, 5*time.Second, 5*time.Second)
			if err != nil || tag != MsgPrecommit || len(data) != 1 || int(data[0]) != voteReadWindow {
				t.Fatalf("next frame: %d %x %v", tag, data, err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Prior sync work may leave no room for a forwarded proposal. Consume
// only its header and leave the original body deadline in force.
func TestR17VoteReadBudgetHandoff(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	var budget syncReadBudget
	if !budget.reserve(syncReadLimit) {
		t.Fatal("reserve budget")
	}
	defer budget.used.Add(-syncReadLimit)
	frames := budget.readBatch(b, 5*time.Second, 5*time.Second, nil, nil, false)
	if err := a.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Write([]byte{0, 0, 0, 2}); err != nil {
		t.Fatal(err)
	}
	f := <-frames
	if f.size != 2 || f.err != nil || f.payload != nil {
		t.Fatalf("expected header handoff: %+v", f)
	}
	if _, ok := <-frames; ok || budget.used.Load() != syncReadLimit {
		t.Fatal("overran global budget")
	}
	done := make(chan error, 1)
	go func() { _, err := a.Write([]byte{MsgProposal, 7}); done <- err }()
	tag, data, err := readFramePayload(b, f.size, 0)
	if err != nil || tag != MsgProposal || len(data) != 1 || data[0] != 7 {
		t.Fatalf("proposal body: %d %x %v", tag, data, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
