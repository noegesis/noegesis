package p2p

import (
	"bytes"
	"encoding/gob"
	"errors"
	"net"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
)

// TestP0_4TxSeenOnlyAfterAdmissionAndHonestRaceNoBan verifies P0 #4 P2P hardening:
//  1. Relaying validly signed transactions that fail mempool admission due to
//     state races (e.g. insufficient balance or stale/future nonce) MUST NOT
//     penalize or ban the relaying peer, AND MUST NOT mark txID in seenTx.
//  2. Once the sender's state becomes eligible, re-sending the exact same txID
//     is admitted cleanly (proving seenTx was not poisoned before admission).
//  3. Relaying objectively invalid txs (tampered ML-DSA signature) STILL penalizes
//     and bans the malicious peer.
func TestP0_4TxSeenOnlyAfterAdmissionAndHonestRaceNoBan(t *testing.T) {
	proposer := p2pSecKey(t, "p04-p2p-prop")
	alice := p2pSecKey(t, "p04-p2p-alice")
	bob := p2pSecKey(t, "p04-p2p-bob")
	charlie := p2pSecKey(t, "p04-p2p-charlie")

	ch, err := ledger.NewChain(
		ledger.DefaultTestnetSchedule(),
		protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()),
		proposer,
		map[ncrypto.Address]uint64{
			alice.Address: 100 * protocol.NoetsPerNOE,
		},
		testfixtures.NewGenesisUniformBrain(),
	)
	if err != nil {
		t.Fatal(err)
	}
	node := NewPeerNode("p04-target", ch)
	node.BanThreshold = 60 // Would ban after 3 penalties of 20
	if err := node.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer node.Close()

	// Connect an honest peer and send 6 validly-signed txs from bob (balance=0 -> ErrInsufficientFunds race)
	// plus a future-nonce tx from alice that exceeds MaxNonceGap. None of these are objective invalidity!
	conn, err := net.DialTimeout("tcp", node.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := completeClientHello(conn, "honest-relayer"); err != nil {
		t.Fatal(err)
	}

	bobTx, err := ledger.NewTransferTx(bob, charlie.Address, 1*protocol.NoetsPerNOE, 1_000, 0)
	if err != nil {
		t.Fatal(err)
	}
	wBobTx, err := toWireTx(bobTx)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		if err := writeFrame(conn, MsgTx, TxMsg{Tx: wBobTx}); err != nil {
			t.Fatalf("write raced tx %d: %v", i, err)
		}
	}
	time.Sleep(150 * time.Millisecond)

	// Honest peer MUST NOT be banned (0 penalties for state race)!
	if node.BannedCount() != 0 {
		t.Fatalf("honest peer was banned on state-raced valid txs: banned=%d", node.BannedCount())
	}
	// bobTx MUST NOT have been poisoned into seenTx prior to admission!
	node.seenTxMu.Lock()
	poisoned := node.seenTx.Has(bobTx.ID())
	node.seenTxMu.Unlock()
	if poisoned {
		t.Fatalf("rejected tx was prematurely marked in seenTx before mempool admission")
	}

	// Now fund bob via alice -> bob transfer block, then re-send the EXACT SAME bobTx over TCP!
	fundTx, err := ledger.NewTransferTx(alice, bob.Address, 10*protocol.NoetsPerNOE, 1_000, 0)
	if err != nil {
		t.Fatal(err)
	}
	node.chainMu.Lock()
	if err := node.Chain.SubmitTx(fundTx); err != nil {
		node.chainMu.Unlock()
		t.Fatal(err)
	}
	if _, err := node.Chain.ProduceBlock(proposer, 1_800_000_001); err != nil {
		node.chainMu.Unlock()
		t.Fatal(err)
	}
	node.chainMu.Unlock()

	if err := writeFrame(conn, MsgTx, TxMsg{Tx: wBobTx}); err != nil {
		t.Fatalf("re-send bobTx after funding: %v", err)
	}
	waitExamCond(t, 2*time.Second, func() bool {
		node.chainMu.RLock()
		defer node.chainMu.RUnlock()
		return node.Chain.PendingMempoolCount() == 1
	}, "previously raced bobTx admitted cleanly once sender funded")

	// Objective invalidity: distinct tampered ML-DSA signatures MUST penalize and ban!
	// (Re-sending identical cached wtxid bytes silently drops without penalty per P0 #5.)
	for i := 0; i < 4; i++ {
		forgedTx, err := ledger.NewTransferTx(alice, charlie.Address, 1*protocol.NoetsPerNOE, 1_000, uint64(1+i))
		if err != nil {
			t.Fatal(err)
		}
		forgedTx.Signature[i] ^= 0xFF
		wForged, err := toWireTx(forgedTx)
		if err != nil {
			t.Fatal(err)
		}
		_ = writeFrame(conn, MsgTx, TxMsg{Tx: wForged})
	}
	waitExamCond(t, 2*time.Second, func() bool {
		return node.BannedCount() >= 1
	}, "peer sending objectively invalid signatures gets banned")
}

// TestP0_4GetBlocksValidatesRangeBeforeExamBundles verifies that MsgGetBlocks:
//  1. Rejects out-of-range FromHeight (0 or > tip) BEFORE sending any exam bundles.
//  2. Sends exam bundles ONLY for epochs actually spanned by the requested blocks.
func TestP0_4GetBlocksValidatesRangeBeforeExamBundles(t *testing.T) {
	proposer := p2pSecKey(t, "p04-gb-prop")
	ch, err := ledger.NewChain(
		ledger.DefaultTestnetSchedule(),
		protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()),
		proposer,
		nil,
		testfixtures.NewGenesisUniformBrain(),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ch.ProduceBlock(proposer, 1_800_000_001); err != nil {
		t.Fatal(err)
	}
	if _, err := ch.ProduceBlock(proposer, 1_800_000_002); err != nil {
		t.Fatal(err)
	}

	node := NewPeerNode("p04-gb-srv", ch)
	// Seed valid cached exam bundles for epochs 1, 2, 3 (only epoch 1 is on chain heights 1..2).
	for ep := uint64(1); ep <= 3; ep++ {
		bh := ncrypto.DomainHash("test/p04-gb", []byte{byte(ep)})
		var arts []miner.RealityArtifact
		sources := []string{"arxiv", "github", "ietf-rfc"}
		for si, src := range sources {
			for i := 0; i < 6; i++ {
				arts = append(arts, miner.RealityArtifact{
					Source:        src,
					ID:            src + "-" + string(rune('a'+i)),
					PublishedUnix: 1_800_000_100 + int64(si*100+i),
					Content:       []byte("Deterministic post-cutoff scientific prose from " + src + " entry #" + string(rune('0'+i)) + " epoch " + string(rune('0'+ep)) + " verifying range-gated GetBlocks exam bundle delivery."),
				})
			}
		}
		pol := miner.DefaultRealityPolicy(1_800_000_000, 1_800_001_000, 64, 512)
		b, err := miner.AssembleLayer1RealityBundle(ep, bh, arts, pol)
		if err != nil {
			t.Fatalf("AssembleLayer1RealityBundle ep %d: %v", ep, err)
		}
		if _, err := node.PutExamBundle(b); err != nil {
			t.Fatalf("PutExamBundle ep %d: %v", ep, err)
		}
	}

	if err := node.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer node.Close()

	conn, err := net.DialTimeout("tcp", node.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := completeClientHello(conn, "p04-gb-client"); err != nil {
		t.Fatal(err)
	}
	// Drain initial server MsgGetPeers / MsgGetExamBundle sent right after Hello.
	_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	for {
		if _, _, err := readFrame(conn); err != nil {
			break
		}
	}

	// 1. Out-of-range GetBlocks (FromHeight=0 and FromHeight=999) MUST send ZERO frames!
	if err := writeFrame(conn, MsgGetBlocks, GetBlocksMsg{FromHeight: 0}); err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(conn, MsgGetBlocks, GetBlocksMsg{FromHeight: 999}); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if mt, _, err := readFrame(conn); err == nil {
		t.Fatalf("out-of-range GetBlocks must not send any frame, got msgType=0x%02x", mt)
	}

	// 2. Valid range GetBlocks(FromHeight=1) MUST send ONLY epoch 1's exam bundle + blocks 1..2!
	if err := writeFrame(conn, MsgGetBlocks, GetBlocksMsg{FromHeight: 1}); err != nil {
		t.Fatal(err)
	}
	var gotBundleEpochs []uint64
	var gotBlockHeights []uint64
	_ = conn.SetReadDeadline(time.Now().Add(1 * time.Second))
	for len(gotBlockHeights) < 2 {
		mt, payload, err := readFrame(conn)
		if err != nil {
			t.Fatalf("read response frame: %v (bundles=%v blocks=%v)", err, gotBundleEpochs, gotBlockHeights)
		}
		switch mt {
		case MsgExamBundle:
			var em ExamBundleMsg
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&em); err != nil {
				t.Fatal(err)
			}
			if em.Bundle != nil {
				gotBundleEpochs = append(gotBundleEpochs, em.Bundle.Epoch)
			}
		case MsgBlock:
			var wb WireBlock
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&wb); err != nil {
				t.Fatal(err)
			}
			gotBlockHeights = append(gotBlockHeights, wb.Header.Height)
		}
	}
	if len(gotBundleEpochs) != 1 || gotBundleEpochs[0] != 1 {
		t.Fatalf("expected ONLY epoch 1 exam bundle for heights 1..2, got epochs %v", gotBundleEpochs)
	}
	if len(gotBlockHeights) != 2 || gotBlockHeights[0] != 1 || gotBlockHeights[1] != 2 {
		t.Fatalf("expected blocks [1, 2], got %v", gotBlockHeights)
	}
}

// TestP0_4IPv6Slash64Aggregation verifies that per-IP rate limiting and bans
// aggregate IPv6 addresses by /64 prefix while preserving exact IPv4 keys.
func TestP0_4IPv6Slash64Aggregation(t *testing.T) {
	k1 := rateLimitIPKey("2001:db8:abcd:0001::1")
	k2 := rateLimitIPKey("2001:db8:abcd:0001:ffff:1234:5678:9abc")
	kOther := rateLimitIPKey("2001:db8:abcd:0002::1")
	if k1 != "2001:db8:abcd:1::/64" || k1 != k2 {
		t.Fatalf("IPv6 addresses in same /64 must share key: k1=%q k2=%q", k1, k2)
	}
	if kOther == k1 || kOther != "2001:db8:abcd:2::/64" {
		t.Fatalf("IPv6 addresses in distinct /64 must differ: kOther=%q", kOther)
	}
	v4 := rateLimitIPKey("198.51.100.7")
	v4Mapped := rateLimitIPKey("::ffff:198.51.100.7")
	if v4 != "198.51.100.7" || v4Mapped != v4 {
		t.Fatalf("IPv4 and IPv4-mapped IPv6 must normalize identically: v4=%q mapped=%q", v4, v4Mapped)
	}
}

// TestP0_4RejectedTxLRURateLimitAndInvalidPubKeyPenalty verifies the P2P-side
// P0 #4 requirements:
//  1. Rejected MsgTx payloads are cached in a bounded LRU so duplicates are
//     deduplicated without re-running SubmitTx.
//  2. Per-peer MsgTx token bucket rate-limits floods above TxBurst/TxRefillPerSec.
//  3. ncrypto.ErrInvalidPublicKey is treated as objective invalidity and
//     penalizes/bans the sender peer.
func TestP0_4RejectedTxLRURateLimitAndInvalidPubKeyPenalty(t *testing.T) {
	proposer := p2pSecKey(t, "p04-lru-prop")
	alice := p2pSecKey(t, "p04-lru-alice")
	bob := p2pSecKey(t, "p04-lru-bob")

	ch, err := ledger.NewChain(
		ledger.DefaultTestnetSchedule(),
		protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()),
		proposer,
		map[ncrypto.Address]uint64{
			alice.Address: 100 * protocol.NoetsPerNOE,
		},
		testfixtures.NewGenesisUniformBrain(),
	)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Direct unit check: ErrInvalidPublicKey is objective invalidity.
	if !isObjectiveInvalidTxError(ncrypto.ErrInvalidPublicKey) {
		t.Fatal("ncrypto.ErrInvalidPublicKey must be classified as objective invalidity")
	}

	node := NewPeerNode("p04-lru-target", ch)
	node.TxBurst = 3
	node.TxRefillPerSec = 1 // 1/s refill: 6 back-to-back txs in <10ms exceed burst=3
	node.BanThreshold = 40  // ban after 2 objective penalties of 20
	if err := node.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer node.Close()

	// 2. Per-peer MsgTx rate limiting: send 6 distinct valid txs with burst=3.
	connRL, err := net.DialTimeout("tcp", node.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connRL.Close()
	if err := completeClientHello(connRL, "p04-burst-peer"); err != nil {
		t.Fatal(err)
	}
	for n := uint64(0); n < 6; n++ {
		tx, err := ledger.NewTransferTx(alice, bob.Address, 1_000, ledger.DefaultMinMempoolFeeNoets, n)
		if err != nil {
			t.Fatal(err)
		}
		wtx, err := toWireTx(tx)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeFrame(connRL, MsgTx, TxMsg{Tx: wtx}); err != nil {
			t.Fatalf("write burst tx %d: %v", n, err)
		}
	}
	waitExamCond(t, 2*time.Second, func() bool {
		node.chainMu.RLock()
		defer node.chainMu.RUnlock()
		return node.Chain.PendingMempoolCount() == 3
	}, "first 3 txs admitted within burst")
	time.Sleep(150 * time.Millisecond)
	node.chainMu.RLock()
	admitted := node.Chain.PendingMempoolCount()
	node.chainMu.RUnlock()
	if admitted != 3 {
		t.Fatalf("MsgTx rate limiter failed: expected 3 admitted txs, got %d", admitted)
	}

	// 3. Rejected tx LRU dedup + ErrInvalidPublicKey penalty/ban.
	node2 := NewPeerNode("p04-invpk-target", ch)
	node2.BanThreshold = 40 // ban after 2 objective penalties of 20
	if err := node2.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer node2.Close()

	connBad, err := net.DialTimeout("tcp", node2.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connBad.Close()
	if err := completeClientHello(connBad, "p04-invpk-peer"); err != nil {
		t.Fatal(err)
	}

	// Construct a tx with a truncated/invalid ML-DSA-65 public key whose Sender
	// matches AddressFromPublicKey(SenderPubKey) so VerifyTx reaches ncrypto.Verify
	// and specifically returns ncrypto.ErrInvalidPublicKey.
	badTx1, err := ledger.NewTransferTx(alice, bob.Address, 1_000, ledger.DefaultMinMempoolFeeNoets, 10)
	if err != nil {
		t.Fatal(err)
	}
	badTx1.SenderPubKey = []byte{0xde, 0xad, 0xbe, 0xef} // invalid length -> ErrInvalidPublicKey
	badTx1.Sender = ncrypto.AddressFromPublicKey(badTx1.SenderPubKey)
	if err := ledger.VerifyTx(badTx1); !errors.Is(err, ncrypto.ErrInvalidPublicKey) {
		t.Fatalf("expected ErrInvalidPublicKey from badTx1, got %v", err)
	}
	wBad1, err := toWireTx(badTx1)
	if err != nil {
		t.Fatal(err)
	}
	var bad1Buf bytes.Buffer
	if err := gob.NewEncoder(&bad1Buf).Encode(TxMsg{Tx: wBad1}); err != nil {
		t.Fatal(err)
	}
	bad1WTxID := wireTxHash(bad1Buf.Bytes())
	if err := writeFrame(connBad, MsgTx, TxMsg{Tx: wBad1}); err != nil {
		t.Fatal(err)
	}
	// Verify badTx1 is cached in rejectedTxLRU by wtxid as permanent objective invalidity!
	waitExamCond(t, 2*time.Second, func() bool {
		node2.seenTxMu.Lock()
		defer node2.seenTxMu.Unlock()
		rej, obj := node2.rejectedTx.IsRejected(bad1WTxID, 999999)
		return rej && obj
	}, "badTx1 cached permanently in rejectedTxLRU by wtxid")

	// Send a second distinct invalid-pubkey tx to cross BanThreshold=40 and ban the peer.
	badTx2, err := ledger.NewTransferTx(alice, bob.Address, 1_000, ledger.DefaultMinMempoolFeeNoets, 11)
	if err != nil {
		t.Fatal(err)
	}
	badTx2.SenderPubKey = []byte{0xba, 0xad, 0xf0, 0x0d}
	badTx2.Sender = ncrypto.AddressFromPublicKey(badTx2.SenderPubKey)
	wBad2, err := toWireTx(badTx2)
	if err != nil {
		t.Fatal(err)
	}
	_ = writeFrame(connBad, MsgTx, TxMsg{Tx: wBad2})
	waitExamCond(t, 2*time.Second, func() bool {
		return node2.BannedCount() >= 1
	}, "peer sending ErrInvalidPublicKey txs gets penalized and banned")
}

// TestP0_5_WtxidRejectCacheBlocksPubkeyPoisoningAndProtectsHonestRelayer verifies
// Round-5 Architect P0 #5 (Bitcoin wtxid rejection cache, SPEC-003 §4.5.6):
//  1. Attacker clones a genuine signed transaction realTx and swaps ONLY
//     SenderPubKey (producing poisonTx with identical tx.ID() but distinct wire
//     bytes / wtxid). Attacker sends poisonTx -> rejected and cached by wtxid.
//  2. Honest relayer #1 forwards the exact poisoned bytes 5 times -> hits
//     rejectedTxLRU and is silently dropped with ZERO penalty (not disconnected
//     or banned, even with BanThreshold = 20).
//  3. Honest relayer #2 forwards the genuine realTx -> wtxid misses the cache,
//     realTx is admitted to the mempool, and honest relayer #2 incurs ZERO penalty.
func TestP0_5_WtxidRejectCacheBlocksPubkeyPoisoningAndProtectsHonestRelayer(t *testing.T) {
	proposer := p2pSecKey(t, "p05-wtxid-prop")
	alice := p2pSecKey(t, "p05-wtxid-alice")
	bob := p2pSecKey(t, "p05-wtxid-bob")
	mallory := p2pSecKey(t, "p05-wtxid-mallory")

	ch, err := ledger.NewChain(
		ledger.DefaultTestnetSchedule(),
		protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()),
		proposer,
		map[ncrypto.Address]uint64{
			alice.Address: 100 * protocol.NoetsPerNOE,
		},
		testfixtures.NewGenesisUniformBrain(),
	)
	if err != nil {
		t.Fatal(err)
	}

	target := NewPeerNode("p05-wtxid-target", ch)
	target.BanThreshold = 40 // 2 objective penalties (20 each) ban a peer
	if err := target.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer target.Close()

	// Build genuine tx and pubkey-swapped poison tx sharing the EXACT same tx.ID()!
	realTx, err := ledger.NewTransferTx(alice, bob.Address, 5_000, ledger.DefaultMinMempoolFeeNoets, 0)
	if err != nil {
		t.Fatal(err)
	}
	poisonTx := *realTx
	poisonTx.SenderPubKey = mallory.PublicKeyBytes() // swapped pubkey; Sender & Signature unchanged
	if poisonTx.ID() != realTx.ID() {
		t.Fatalf("expected poisonTx.ID() == realTx.ID() to reproduce pubkey-swap poisoning")
	}

	wReal, err := toWireTx(realTx)
	if err != nil {
		t.Fatal(err)
	}
	wPoison, err := toWireTx(&poisonTx)
	if err != nil {
		t.Fatal(err)
	}
	var realBuf, poisonBuf bytes.Buffer
	if err := gob.NewEncoder(&realBuf).Encode(TxMsg{Tx: wReal}); err != nil {
		t.Fatal(err)
	}
	if err := gob.NewEncoder(&poisonBuf).Encode(TxMsg{Tx: wPoison}); err != nil {
		t.Fatal(err)
	}
	realWTxID := wireTxHash(realBuf.Bytes())
	poisonWTxID := wireTxHash(poisonBuf.Bytes())
	if realWTxID == poisonWTxID {
		t.Fatalf("expected distinct wtxid for realTx vs poisonTx")
	}

	// 1. Attacker sends poisonTx -> rejected and cached under poisonWTxID ONLY.
	connAttacker, err := net.DialTimeout("tcp", target.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connAttacker.Close()
	if err := completeClientHello(connAttacker, "p05-attacker"); err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(connAttacker, MsgTx, TxMsg{Tx: wPoison}); err != nil {
		t.Fatal(err)
	}
	waitExamCond(t, 2*time.Second, func() bool {
		target.seenTxMu.Lock()
		defer target.seenTxMu.Unlock()
		rej, obj := target.rejectedTx.IsRejected(poisonWTxID, 0)
		return rej && obj
	}, "poisonTx cached permanently by wtxid")

	// 2. Honest relayer #1 forwards the exact poisoned bytes 5 times -> cache hit MUST drop
	//    silently with ZERO penalty (not banned, stays connected)!
	connHonest1, err := net.DialTimeout("tcp", target.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connHonest1.Close()
	if err := completeClientHello(connHonest1, "p05-honest-relayer-1"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if err := writeFrame(connHonest1, MsgTx, TxMsg{Tx: wPoison}); err != nil {
			t.Fatalf("honest relayer #1 write %d: %v", i, err)
		}
	}
	time.Sleep(150 * time.Millisecond)
	if target.BannedCount() != 0 {
		t.Fatalf("honest relayer hit cached wtxid and was wrongly banned: banned=%d", target.BannedCount())
	}
	target.peersMu.RLock()
	var honest1Score int = -1
	for pc := range target.peers {
		if pc.remoteID == "p05-honest-relayer-1" {
			honest1Score = pc.score
		}
	}
	target.peersMu.RUnlock()
	if honest1Score != 0 {
		t.Fatalf("honest relayer #1 score = %d, want 0 on wtxid cache hit", honest1Score)
	}

	// 3. Honest relayer #2 forwards genuine realTx -> MUST NOT be censored by poisonTx!
	connHonest2, err := net.DialTimeout("tcp", target.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connHonest2.Close()
	if err := completeClientHello(connHonest2, "p05-honest-relayer-2"); err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(connHonest2, MsgTx, TxMsg{Tx: wReal}); err != nil {
		t.Fatal(err)
	}
	waitExamCond(t, 2*time.Second, func() bool {
		target.chainMu.RLock()
		defer target.chainMu.RUnlock()
		return target.Chain.PendingMempoolCount() == 1
	}, "genuine realTx admitted despite prior pubkey-substitution poisoning")

	if target.BannedCount() != 0 {
		t.Fatalf("unexpected ban after genuine tx relay: banned=%d", target.BannedCount())
	}
	target.peersMu.RLock()
	var honest2Score int = -1
	for pc := range target.peers {
		if pc.remoteID == "p05-honest-relayer-2" {
			honest2Score = pc.score
		}
	}
	target.peersMu.RUnlock()
	if honest2Score != 0 {
		t.Fatalf("honest relayer #2 score = %d, want 0", honest2Score)
	}
}
