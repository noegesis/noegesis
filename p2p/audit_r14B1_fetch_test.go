package p2p

import (
	"fmt"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

// B1-2 attack: the fetch "peer key" is self-reported HelloMsg.PeerID + "@" +
// remote ip:port. A single attacker connection that, whenever it is picked as
// the in-flight target, drops and re-dials with a PeerID sorting immediately
// after its previous key gets a fresh key (heightTimeouts=0, globalTimeouts=0)
// placed right after pendingFetchLastKey, so it is picked again forever and
// the connected honest server holding the block is never asked.
func TestAuditR14B1_ReconnectingSybilStarvesHonestServer(t *testing.T) {
	t.Parallel()
	for _, reconnect := range []bool{false, true} {
		reconnect := reconnect
		t.Run(fmt.Sprintf("reconnect=%v", reconnect), func(t *testing.T) {
			t.Parallel()
			e := newR11IEnv(t, "r14b1-starve", true)
			var asked atomic.Int64
			seq := &r13b1Log{}
			var stop atomic.Bool
			t.Cleanup(func() { stop.Store(true) })
			var mu sync.Mutex
			var conns []net.Conn
			t.Cleanup(func() {
				mu.Lock()
				for _, c := range conns {
					_ = c.Close()
				}
				mu.Unlock()
			})
			var dial func(id string)
			dial = func(id string) {
				conn, err := net.Dial("tcp", e.victim.Addr())
				if err != nil {
					return
				}
				if err := completeClientHello(conn, id); err != nil {
					_ = conn.Close()
					return
				}
				mu.Lock()
				conns = append(conns, conn)
				mu.Unlock()
				go func() {
					for {
						mt, _, err := readFrame(conn)
						if err != nil {
							return
						}
						if mt == MsgGetBlocks {
							asked.Add(1)
							seq.add("atk")
							if reconnect && !stop.Load() {
								_ = conn.Close()
								dial(id + "A") // 'A'(0x41) > '@'(0x40): sorts right after previous key
								return
							}
						}
					}
				}()
			}
			dial("a")
			waitExamCond(t, 3*time.Second, func() bool { return e.victim.PeerCount() == 2 }, "attacker connected")
			// Observer stands in for an honest server already connected (whose
			// one-shot proposal push was missed): a raw peer counting GetBlocks.
			obs := r13b1Dial(t, e.victim.Addr(), "r14b1-starve-obs", seq)
			waitExamCond(t, 3*time.Second, func() bool { return e.victim.PeerCount() == 3 }, "observer connected")
			const (
				maxAttackerAsks = 8
				maxWait         = 90 * time.Second
			)
			start := time.Now()
			deadline := start.Add(maxWait)
			var (
				order    []string
				atkAsks  int
				obsAfter int
				timedOut bool
			)
			for {
				order = seq.snapshot()
				atkAsks = 0
				obsAfter = 0
				atkSeen := false
				for _, id := range order {
					if id == "atk" {
						atkSeen = true
						atkAsks++
					} else if atkSeen {
						obsAfter++
					}
				}
				if obsAfter > 0 {
					break
				}
				if atkAsks >= maxAttackerAsks {
					break
				}
				if time.Now().After(deadline) {
					timedOut = true
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			elapsed := time.Since(start)
			stop.Store(true)
			t.Logf("reconnect=%v: attacker GetBlocks=%d, honest-observer GetBlocks=%d in %s", reconnect, asked.Load(), obs.gets.Load(), elapsed.Round(time.Millisecond))
			t.Logf("GetBlocks order (atk=attacker, other=observer): %v; observer asks after attacker first picked = %d", order, obsAfter)
			if timedOut {
				t.Errorf("timed out after %s waiting for honest peer after attacker; full GetBlocks order: %v", maxWait, order)
			}
			if obsAfter == 0 {
				t.Errorf("honest peer never asked again after attacker was first picked: one reconnecting attacker slot (self-reported PeerID + new ephemeral port = new key, heightTimeouts/globalTimeouts reset) is re-picked every time")
			}
		})
	}
}

// 51bb51f: GossipCurrentBFTVotes re-gossips EVERY archived LastCommit precommit
// (all rounds 0..lastCommitRound) every gossip tick; per-peer dedup
// (knownLastCommitVotes) stops recording at 4096 entries, so anything beyond
// is re-sent every 200ms forever. Two validators signing a (non-equivocating)
// precommit at every round 1..4096 for the last height suffice.
func TestAuditR14B1_LastCommitRegossipAmplification(t *testing.T) {
	t.Parallel()
	e := newR11IEnv(t, "r14b1-amp", true)
	h := r13b1Node(t, e, "r14b1-amp-honest")
	h.processProposalMsg(nil, e.pm)
	if err := e.victim.Connect(h.Addr()); err != nil {
		t.Fatal(err)
	}
	waitExamCond(t, 8*time.Second, func() bool {
		e.victim.chainMu.RLock()
		defer e.victim.chainMu.RUnlock()
		return e.victim.Chain.Height() == 1
	}, "victim commits h=1")
	const rounds = 4096
	kps := e.kps[2:]
	totalVotes := len(kps) * rounds
	preSigned := make([]BFTVoteMsg, totalVotes)
	workers := runtime.GOMAXPROCS(0)
	if workers < 1 {
		workers = 1
	}
	var signErr atomic.Pointer[error]
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for idx := w; idx < totalVotes; idx += workers {
				ki := idx / rounds
				r := uint32(idx%rounds + 1)
				kp := kps[ki]
				bh := ncrypto.DomainHash("r14b1/amp", []byte{byte(r), byte(r >> 8), kp.Address[0]})
				cv, err := ledger.SignBFTVote(kp, e.gen, 1, r, ledger.VoteTypeCommit, bh)
				if err != nil {
					signErr.CompareAndSwap(nil, &err)
					return
				}
				preSigned[idx] = BFTVoteMsg{Height: 1, Round: r, VoteType: ledger.VoteTypeCommit, BlockHash: bh, Vote: cv}
			}
		}(w)
	}
	wg.Wait()
	if errPtr := signErr.Load(); errPtr != nil {
		t.Fatal(*errPtr)
	}
	for _, vm := range preSigned {
		e.victim.processBFTVote(nil, MsgPrecommit, vm)
	}
	injected := len(preSigned)
	archived := len(e.victim.LastCommitPrecommits(1))
	t.Logf("injected %d late precommits; archived LastCommit precommits = %d", injected, archived)

	conn, err := net.Dial("tcp", e.victim.Addr())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := completeClientHello(conn, "r14b1-amp-observer"); err != nil {
		t.Fatal(err)
	}
	_ = writeFrame(conn, MsgNewRoundStep, NewRoundStepMsg{Height: 2, Round: 0, Step: 1})
	var frames, bytesIn atomic.Int64
	go func() {
		for {
			mt, payload, err := readFrame(conn)
			if err != nil {
				return
			}
			if mt == MsgPrecommit {
				frames.Add(1)
				bytesIn.Add(int64(len(payload)))
			}
		}
	}()
	time.Sleep(2 * time.Second) // first full pass
	f0, b0 := frames.Load(), bytesIn.Load()
	time.Sleep(3 * time.Second)
	f1, b1 := frames.Load(), bytesIn.Load()
	steady := float64(f1-f0) / 3
	t.Logf("first 2s: %d precommit frames (%d KiB); steady state next 3s: %.0f frames/s, %.1f MiB/s to ONE peer", f0, b0/1024, steady, float64(b1-b0)/3/1024/1024)
	if steady > 50 {
		t.Errorf("LastCommit re-gossip is unbounded: %.0f precommit frames/s re-sent to a single peer in steady state", steady)
	}
}
