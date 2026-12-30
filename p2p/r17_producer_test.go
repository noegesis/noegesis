package p2p

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

type r17Net struct {
	keys  []*ncrypto.KeyPair
	users []*ncrypto.KeyPair
	nodes []*PeerNode
	mk    func() *ledger.Chain
	pol   protocol.NichePolicy
}

func r17World(t *testing.T, extraReveal bool) *r17Net {
	t.Helper()
	sched := ledger.DefaultTestnetSchedule()
	// Reserve heights 7 and 8 for packing without running the end-of-window
	// screening benchmark over millions of repeated StateRegs in this fixture.
	if extraReveal {
		sched.RevealBlocks++
	}
	w := &r17Net{pol: protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())}
	bals := map[ncrypto.Address]uint64{}
	var vals []ledger.Validator
	for i := 0; i < 4; i++ {
		kp := p2pSecKey(t, fmt.Sprintf("r17b1-v%d", i))
		w.keys = append(w.keys, kp)
		vals = append(vals, ledger.Validator{Address: kp.Address, PubKey: kp.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE})
		bals[kp.Address] = 5_000 * protocol.NoetsPerNOE
		u := p2pSecKey(t, fmt.Sprintf("r17b1-u%d", i))
		w.users = append(w.users, u)
		bals[u.Address] = 5_000 * protocol.NoetsPerNOE
	}
	vs, err := ledger.NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	w.mk = func() *ledger.Chain {
		c, err := ledger.NewChainWithCommittee(sched, w.pol, w.keys[0], bals, testfixtures.NewGenesisUniformBrain(), vs)
		if err != nil {
			t.Fatal(err)
		}
		c.EnableBFT(vs)
		return c
	}
	started := time.Now()
	var frameMu sync.Mutex
	var frameErrors []string
	for i := 0; i < 4; i++ {
		n := NewPeerNode(fmt.Sprintf("r17-val-%d", i), w.mk())
		// Either deadline can leave the same four committed tips and a
		// missing link. Log the socket error before the final mesh snapshot.
		n.onFrameErrorForTest = func(op string, err error) {
			if !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) {
				frameMu.Lock()
				frameErrors = append(frameErrors, fmt.Sprintf("%s frame %s after %s: %v", n.ID, op, time.Since(started), err))
				frameMu.Unlock()
			}
		}
		n.BuildExamPayload = makeDeterministicExamPayload
		n.DisableAutoTimers = true
		n.NowFunc = func() time.Time { return time.Unix(1770000005, 0) }
		n.SetValidatorKey(w.keys[i])
		if err := n.InitSignStatePath(filepath.Join(t.TempDir(), "s.json"), 0); err != nil {
			t.Fatal(err)
		}
		if err := n.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.Close() })
		w.nodes = append(w.nodes, n)
	}
	for i := 1; i < 4; i++ {
		for j := 0; j < i; j++ {
			if err := w.nodes[i].Connect(w.nodes[j].Addr()); err != nil {
				t.Fatal(err)
			}
		}
	}
	waitExamCond(t, 5*time.Second, func() bool {
		for _, n := range w.nodes {
			if n.PeerCount() < 3 {
				return false
			}
		}
		return true
	}, "mesh")
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		frameMu.Lock()
		for _, msg := range frameErrors {
			t.Log(msg)
		}
		frameMu.Unlock()
		for _, n := range w.nodes {
			n.bftMu.Lock()
			hr := hrKey{Height: n.bft.height, Round: n.bft.round}
			step, pv, pc := n.bft.step, len(n.bft.prevotes[hr]), len(n.bft.precommits[hr])
			n.bftMu.Unlock()
			var heights []uint64
			queued := 0
			for _, peer := range n.connectedPeers(nil) {
				heights = append(heights, peer.peerRoundState().Height)
				queued += peer.queuedBytes()
			}
			t.Logf("%s tip=%d height=%d round=%d step=%d prevotes=%d precommits=%d peerHeights=%v queuedBytes=%d bans=%d",
				n.ID, n.Height(), hr.Height, hr.Round, step, pv, pc, heights, queued, n.BannedCount())
		}
	})
	return w
}

func (w *r17Net) proposer(t *testing.T, h uint64) *PeerNode {
	n := w.nodes[0]
	n.chainMu.RLock()
	defer n.chainMu.RUnlock()
	v := mustProposerForHeight(t, n.Chain.Validators(), h, n.Chain.TipHash())
	for i, k := range w.keys {
		if k.Address == v.Address {
			return w.nodes[i]
		}
	}
	t.Fatal("no proposer")
	return nil
}

func (w *r17Net) advance(t *testing.T, from, to uint64) {
	t.Helper()
	for h := from; h <= to; h++ {
		if _, err := w.proposer(t, h).ProposeBFTBlockOverP2P(int64(1770000000+h), 30*time.Second); err != nil {
			t.Fatalf("h=%d: %v", h, err)
		}
		for _, n := range w.nodes {
			n := n
			// Applying a block precedes the peer round-state announcements.
			// tryClaimVoteSend requires the advertised height to match the
			// vote. Do not start the next proposal on a half-ready mesh.
			waitExamCond(t, 20*time.Second, func() bool {
				if n.Height() < h {
					return false
				}
				peers := n.connectedPeers(nil)
				if len(peers) != len(w.nodes)-1 {
					return false
				}
				for _, pc := range peers {
					if pc.peerRoundState().Height != h+1 {
						return false
					}
				}
				return true
			}, fmt.Sprintf("%s h=%d, full mesh ready for %d", n.ID, h, h+1))
		}
	}
}

func TestR17BFTProducerChecksBeforeSigning(t *testing.T) {
	w := r17World(t, false)
	w.advance(t, 1, 5)
	p := w.proposer(t, 6)
	p.BuildExamPayload = func(ep uint64, ts int64, bh ncrypto.Hash) (*ledger.BlockExamPayload, error) {
		payload, err := makeDeterministicExamPayload(ep, ts, bh)
		payload.Name = strings.Repeat("x", ProposalBlockLimit(4))
		return payload, err
	}
	_, err := p.ProposeBFTBlockOverP2PForRound(0, 1770000006, 5*time.Second)
	if !errors.Is(err, ErrBlockEncodedTooLarge) || p.Height() != 5 || p.bft.signState.State().LastHeight >= 6 {
		t.Fatalf("pre-sign gate: height=%d err=%v", p.Height(), err)
	}
}

// Stop reading in the middle of the first frame. While that write is
// blocked, later commits must be able to publish a single newer tip.
func TestR17BlockedRelayCoalescesCommittedTips(t *testing.T) {
	w := r15BuildWorld(t)
	p := NewPeerNode("relay", w.gen)
	a, b := net.Pipe()
	defer p.Close()
	defer b.Close()
	pc := &peerConn{conn: a, helloSeen: true}
	p.peers[pc] = struct{}{}
	p.wg.Add(1)
	go p.relayCommittedBlocks()
	p.queueBlockRelay(1, nil)
	if err := b.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var first [1]byte
	if _, err := io.ReadFull(b, first[:]); err != nil {
		t.Fatal(err)
	}
	p.queueBlockRelay(2, nil)
	p.queueBlockRelay(4, nil)
	p.queueBlockRelay(3, pc)
	for i, h := range []uint64{1, 4} {
		var reader io.Reader = b
		if i == 0 {
			reader = io.MultiReader(bytes.NewReader(first[:]), b)
		}
		tag, raw, err := readFrame(reader)
		if err != nil || tag != MsgBlock {
			t.Fatalf("want block %d, tag=%d err=%v", h, tag, err)
		}
		blk, err := DecodeBlock(raw)
		if err != nil {
			t.Fatal(err)
		}
		if blk.Header.Height != h || blk.Hash() != w.blocks[h-1].Hash() {
			t.Fatalf("want committed height %d, got %d", h, blk.Header.Height)
		}
	}
}
