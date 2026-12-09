package p2p

import (
	"bytes"
	"encoding/binary"
	"encoding/gob"
	"io"
	"net"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

func p2pSecKey(t *testing.T, label string) *ncrypto.KeyPair {
	t.Helper()
	kp, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("p2p-sec-test", []byte(label)))
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

// TestP2PRejectsMessagesBeforeHello verifies P0 #1: a TCP peer that skips
// MsgHello and immediately sends MsgGetBlocks (or any non-Hello message) MUST
// receive zero blocks and be disconnected immediately.
func TestP2PRejectsMessagesBeforeHello(t *testing.T) {
	proposer := p2pSecKey(t, "hello-prop")
	chain, err := ledger.NewChain(
		ledger.DefaultTestnetSchedule(),
		protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()),
		proposer,
		map[ncrypto.Address]uint64{proposer.Address: 100 * protocol.NoetsPerNOE},
		testfixtures.NewGenesisUniformBrain(),
	)
	if err != nil {
		t.Fatal(err)
	}
	for h := int64(1); h <= 3; h++ {
		if _, err := chain.ProduceBlock(proposer, 1770000000+h); err != nil {
			t.Fatal(err)
		}
	}

	node := NewPeerNode("victim-hello-gate", chain)
	if err := node.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer node.Close()

	conn, err := net.DialTimeout("tcp", node.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	// Read server's initial MsgHello.
	mt, _, err := readFrame(conn)
	if err != nil || mt != MsgHello {
		t.Fatalf("expected server MsgHello, got mt=0x%02x err=%v", mt, err)
	}

	// Do NOT send MsgHello; immediately send MsgGetBlocks.
	if err := writeFrame(conn, MsgGetBlocks, GetBlocksMsg{FromHeight: 1}); err != nil {
		t.Fatal(err)
	}

	// Server MUST close the connection without returning any MsgBlock!
	mt2, _, err := readFrame(conn)
	if err == nil {
		t.Fatalf("expected disconnect on pre-Hello MsgGetBlocks, instead received frame 0x%02x", mt2)
	}
	if node.RejectedPeers() < 1 {
		t.Fatalf("expected RejectedPeers >= 1, got %d", node.RejectedPeers())
	}
}

// TestP2PMaliciousBlockOverTCPAtomicAndBanned verifies P0 #2 + P2 #7 end-to-end
// over real TCP: an attacker completing Hello and sending a bad-StateRoot block
// and a rogue-proposer non-BFT block leaves the victim's chain state bit-exact
// unchanged and gets disconnected + temporarily IP-banned.
func TestP2PMaliciousBlockOverTCPAtomicAndBanned(t *testing.T) {
	proposer := p2pSecKey(t, "tcp-atomic-prop")
	attacker := p2pSecKey(t, "tcp-atomic-evil")
	alice := p2pSecKey(t, "tcp-atomic-alice")
	bob := p2pSecKey(t, "tcp-atomic-bob")

	balances := map[ncrypto.Address]uint64{
		alice.Address: 100 * protocol.NoetsPerNOE,
	}
	prodChain, err := ledger.NewChain(ledger.DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), proposer, balances, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	victimChain, err := ledger.NewChain(ledger.DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), proposer, balances, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	rootBefore := victimChain.ComputeStateRoot()

	tx, _ := ledger.NewTransferTx(alice, bob.Address, 10*protocol.NoetsPerNOE, 1_000, 0)
	if err := prodChain.SubmitTx(tx); err != nil {
		t.Fatal(err)
	}
	goodBlk, err := prodChain.ProduceBlock(proposer, 1770000001)
	if err != nil {
		t.Fatal(err)
	}

	// Bad Block #1: valid tx inside, corrupted StateRoot, signed by proposer.
	badStateBlk := *goodBlk
	badStateBlk.Header.StateRoot[0] ^= 0xff
	badStateBlk.ProposerSig, _ = proposer.SignDeterministic(ledger.ContextBlock, badStateBlk.Header.Encode())

	// Bad Block #2: signed by an unauthorized random attacker key.
	rogueHdr := goodBlk.Header
	rogueHdr.Proposer = attacker.Address
	rogueSig, _ := attacker.SignDeterministic(ledger.ContextBlock, rogueHdr.Encode())
	rogueBlk := &ledger.Block{
		Header:         rogueHdr,
		Txs:            goodBlk.Txs,
		ProposerPubKey: attacker.PublicKeyBytes(),
		ProposerSig:    rogueSig,
	}

	victim := NewPeerNode("victim-tcp-atomic", victimChain)
	victim.BanThreshold = 100 // 2 bad blocks (50 pts each) -> disconnect + IP ban
	victim.BanDuration = 30 * time.Second
	if err := victim.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer victim.Close()

	conn, err := net.DialTimeout("tcp", victim.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if err := completeClientHello(conn, "evil-peer"); err != nil {
		t.Fatalf("client hello: %v", err)
	}

	wb1, err := toWireBlock(&badStateBlk)
	if err != nil {
		t.Fatal(err)
	}
	wb2, err := toWireBlock(rogueBlk)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(conn, MsgBlock, wb1); err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(conn, MsgBlock, wb2); err != nil {
		t.Fatal(err)
	}

	// Drain any PEX/exam messages until server closes the banned connection.
	for {
		if _, _, err := readFrame(conn); err != nil {
			break
		}
	}

	if victim.RejectedBlocks() != 2 {
		t.Fatalf("expected 2 rejected blocks, got %d", victim.RejectedBlocks())
	}
	if victim.BannedCount() < 1 {
		t.Fatalf("expected attacker IP to be banned, got BannedCount=%d", victim.BannedCount())
	}
	if victim.Height() != 0 || victimChain.ComputeStateRoot() != rootBefore || victimChain.BalanceOf(bob.Address) != 0 {
		t.Fatalf("victim state corrupted after rejected TCP blocks: height=%d bob=%d", victim.Height(), victimChain.BalanceOf(bob.Address))
	}

	// Reconnecting from the banned IP MUST be rejected immediately (no MsgHello).
	conn2, err := net.DialTimeout("tcp", victim.Addr(), 2*time.Second)
	if err == nil {
		defer conn2.Close()
		_ = conn2.SetDeadline(time.Now().Add(500 * time.Millisecond))
		if mt, _, rerr := readFrame(conn2); rerr == nil {
			t.Fatalf("banned IP should be closed immediately, but received frame 0x%02x", mt)
		}
	}
}

// TestP2PGetBlocksCappedAtMaxBlocksPerResponse verifies P1 #3: a single
// MsgGetBlocks request returns at most MaxBlocksPerResponse (128) blocks.
func TestP2PGetBlocksCappedAtMaxBlocksPerResponse(t *testing.T) {
	proposer := p2pSecKey(t, "cap-prop")
	// Use a large epoch schedule so we can quickly seal 135 empty blocks without H_exam payloads.
	sched := ledger.EpochSchedule{
		CommitBlocks:      200,
		FutureDelayBlocks: 10,
		RevealBlocks:      10,
		ChallengeBlocks:   10,
	}
	chain, err := ledger.NewChain(
		sched,
		protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations()),
		proposer,
		map[ncrypto.Address]uint64{proposer.Address: 100 * protocol.NoetsPerNOE},
		testfixtures.NewGenesisUniformBrain(),
	)
	if err != nil {
		t.Fatal(err)
	}
	const totalBlocks = MaxBlocksPerResponse + 7
	for h := int64(1); h <= totalBlocks; h++ {
		if _, err := chain.ProduceBlock(proposer, 1770000000+h); err != nil {
			t.Fatalf("produce block %d: %v", h, err)
		}
	}

	node := NewPeerNode("cap-server", chain)
	if err := node.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer node.Close()

	conn, err := net.DialTimeout("tcp", node.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if err := completeClientHello(conn, "sync-client"); err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(conn, MsgGetBlocks, GetBlocksMsg{FromHeight: 1}); err != nil {
		t.Fatal(err)
	}

	blocksReceived := 0
	for {
		_ = conn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		mt, payload, err := readFrame(conn)
		if err != nil {
			break
		}
		if mt == MsgBlock {
			var wb WireBlock
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&wb); err != nil {
				t.Fatal(err)
			}
			blocksReceived++
		}
	}
	if blocksReceived != MaxBlocksPerResponse {
		t.Fatalf("expected exactly MaxBlocksPerResponse=%d blocks, got %d", MaxBlocksPerResponse, blocksReceived)
	}
}

// TestP2PInboundPerIPLimitsAndSlowlorisTimeout verifies P1 #4: per-IP inbound
// connection caps and handshake/frame read timeouts kill stalled 16 MiB header
// slowloris connections promptly without leaking goroutines or allocating 16 MiB.
func TestP2PInboundPerIPLimitsAndSlowlorisTimeout(t *testing.T) {
	proposer := p2pSecKey(t, "dos-prop")
	chain, err := ledger.NewChain(
		ledger.DefaultTestnetSchedule(),
		protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()),
		proposer,
		map[ncrypto.Address]uint64{proposer.Address: 100 * protocol.NoetsPerNOE},
		testfixtures.NewGenesisUniformBrain(),
	)
	if err != nil {
		t.Fatal(err)
	}

	node := NewPeerNode("dos-victim", chain)
	node.MaxConnsPerIP = 2
	node.MaxInboundPeers = 4
	node.HandshakeTimeout = 250 * time.Millisecond
	node.FrameReadTimeout = 250 * time.Millisecond
	if err := node.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer node.Close()

	// 1. Open 2 connections from 127.0.0.1 (fills MaxConnsPerIP=2).
	c1, err := net.DialTimeout("tcp", node.Addr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, err := net.DialTimeout("tcp", node.Addr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()

	// Wait until server registers both pre-handshake inbound sockets (PeerCount
	// MUST stay 0 since neither socket completed MsgHello).
	deadline := time.Now().Add(time.Second)
	for node.activeConnCount() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if node.activeConnCount() != 2 {
		t.Fatalf("expected 2 registered inbound sockets, got %d", node.activeConnCount())
	}
	if node.PeerCount() != 0 {
		t.Fatalf("unhandshaked sockets must not be counted by PeerCount(), got %d", node.PeerCount())
	}

	// 3rd connection from same IP MUST be closed immediately without MsgHello.
	c3, err := net.DialTimeout("tcp", node.Addr(), time.Second)
	if err == nil {
		defer c3.Close()
		_ = c3.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		if mt, _, rerr := readFrame(c3); rerr == nil {
			t.Fatalf("expected 3rd connection from same IP to be rejected, got frame 0x%02x", mt)
		}
	}

	// 2. Slowloris: send a 16 MiB length header on c1 and stall. Server MUST drop it after HandshakeTimeout.
	var slowHdr [5]byte
	binary.BigEndian.PutUint32(slowHdr[0:4], MaxFrameBytes)
	slowHdr[4] = MsgHello
	_, _ = c1.Write(slowHdr[:])

	// Wait for HandshakeTimeout to reap both idle/stalled sockets (c1 and c2).
	reapDeadline := time.Now().Add(2 * time.Second)
	for node.activeConnCount() > 0 && time.Now().Before(reapDeadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if node.activeConnCount() != 0 {
		t.Fatalf("expected stalled slowloris connections to be reaped by timeout, still have %d open sockets", node.activeConnCount())
	}
}

// TestBoundedHashSetEvictsOldEntries verifies P1 #5: seen / seenTx caches stay
// strictly bounded under arbitrary growth.
func TestBoundedHashSetEvictsOldEntries(t *testing.T) {
	const limit = 16
	s := newBoundedHashSet(limit)
	var hashes [limit * 4]ncrypto.Hash
	for i := range hashes {
		hashes[i] = ncrypto.DomainHash("seen-bound", []byte{byte(i), byte(i >> 8)})
		if !s.Add(hashes[i]) {
			t.Fatalf("first Add(%d) returned false", i)
		}
		if s.Len() > limit {
			t.Fatalf("boundedHashSet grew past limit %d: got %d", limit, s.Len())
		}
	}
	if s.Has(hashes[0]) {
		t.Fatalf("expected oldest hash[0] to be evicted")
	}
	if !s.Has(hashes[len(hashes)-1]) {
		t.Fatalf("expected newest hash to remain cached")
	}
	// Duplicate add of newest entry is a no-op returning false.
	if s.Add(hashes[len(hashes)-1]) {
		t.Fatalf("duplicate Add returned true")
	}

	// Ensure truncated 16 MiB header in readFrame returns ErrUnexpectedEOF cleanly without OOM.
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], MaxFrameBytes)
	if _, _, err := readFrame(bytes.NewReader(hdr[:])); err != io.ErrUnexpectedEOF {
		t.Fatalf("expected io.ErrUnexpectedEOF on truncated 16 MiB frame, got %v", err)
	}
}
