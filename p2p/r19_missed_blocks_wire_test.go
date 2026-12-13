package p2p

import (
	"bytes"
	"encoding/gob"
	"io"
	"net"
	"testing"
	"time"

	"github.com/noegesis/noegesis/ledger"
)

func findRevealBlockIndex(t *testing.T, blocks []*ledger.Block) int {
	t.Helper()
	for i, b := range blocks {
		for _, tx := range b.Txs {
			if tx.Reveal != nil {
				return i
			}
		}
	}
	t.Fatal("fixture world contains no block with TxReveal")
	return -1
}

// TestR19_MissedBlocksResendEncodesWireBlockOverTCP verifies that the handshake
// race-window missed-blocks resend path in readLoop (p2p/peer.go) encodes every
// resent block via toWireBlock rather than sending a raw *ledger.Block. Without
// toWireBlock, gob drops tx.Reveal when decoded into WireBlock on the receiver,
// causing validateBlockBodyStateless to reject the honest block with a TxRoot
// mismatch.
func TestR19_MissedBlocksResendEncodesWireBlockOverTCP(t *testing.T) {
	w := r15BuildWorld(t)
	revIdx := findRevealBlockIndex(t, w.blocks)
	revealBlk := w.blocks[revIdx]

	senderChain := w.newChain()
	for i := 0; i < revIdx; i++ {
		if err := senderChain.ApplyBlock(w.blocks[i]); err != nil {
			t.Fatalf("apply pre-reveal block %d: %v", i, err)
		}
	}
	preHeight := senderChain.Height()

	sender := r15Node(t, "r19-missed-sender", senderChain)

	conn, err := net.DialTimeout("tcp", sender.Addr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial sender: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	// Step 1: Read sender's initial MsgHello. At this point sender has recorded
	// pc.helloSentHeight == preHeight and pc.helloSeen == false.
	tag, payload, err := readFrame(conn)
	if err != nil {
		t.Fatalf("read sender MsgHello: %v", err)
	}
	if tag != MsgHello {
		t.Fatalf("expected initial frame MsgHello (0x%02x), got 0x%02x", MsgHello, tag)
	}
	var senderHello HelloMsg
	if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&senderHello); err != nil {
		t.Fatalf("decode sender MsgHello: %v", err)
	}
	if senderHello.Height != preHeight {
		t.Fatalf("sender MsgHello height=%d, want %d", senderHello.Height, preHeight)
	}

	// Step 2: Commit the reveal block on sender during the handshake window
	// (before sender receives our MsgHello).
	sender.chainMu.Lock()
	err = sender.Chain.ApplyBlock(revealBlk)
	sender.chainMu.Unlock()
	if err != nil {
		t.Fatalf("apply reveal block on sender: %v", err)
	}

	// Step 3: Complete handshake with Height == preHeight so sender's
	// missed-blocks resend loop pushes revealBlk over MsgBlock.
	clientHello := HelloMsg{
		PeerID:          "r19-missed-raw-client",
		NetworkID:       senderHello.NetworkID,
		ProtocolVersion: CurrentProtocolVersion,
		MinPeerVersion:  senderHello.MinPeerVersion,
		ClientVersion:   CurrentClientVersion,
		PolicyHash:      senderHello.PolicyHash,
		GenesisHash:     senderHello.GenesisHash,
		Height:          preHeight,
	}
	if err := writeFrame(conn, MsgHello, clientHello); err != nil {
		t.Fatalf("write client MsgHello: %v", err)
	}

	// Step 4: Read frames until the resent MsgBlock arrives and verify it
	// decodes as a valid WireBlock preserving TxReveal and passing the gate.
	for {
		msgTag, msgPayload, err := readFrame(conn)
		if err != nil {
			t.Fatalf("waiting for missed MsgBlock: %v", err)
		}
		if msgTag != MsgBlock {
			continue
		}
		got, err := DecodeBlock(msgPayload)
		if err != nil {
			t.Fatalf("DecodeBlock on missed-blocks MsgBlock failed: %v", err)
		}
		if got.Header.Height != revealBlk.Header.Height {
			t.Fatalf("got height %d, want %d", got.Header.Height, revealBlk.Header.Height)
		}
		if got.Hash() != revealBlk.Hash() {
			t.Fatalf("got block hash %x, want %x", got.Hash(), revealBlk.Hash())
		}
		revealCount := 0
		for _, tx := range got.Txs {
			if tx.Reveal != nil {
				revealCount++
			}
		}
		if revealCount == 0 {
			t.Fatalf("decoded missed MsgBlock lost TxReveal payload (got 0 reveals)")
		}
		if err := validateBlockBodyStateless(got, nil, false); err != nil {
			t.Fatalf("validateBlockBodyStateless rejected honest missed MsgBlock: %v", err)
		}
		return
	}
}

// TestR19_MissedBlocksResendNodeToNodeAppliesRevealWithZeroPenalty exercises
// two real PeerNodes connected through a deterministic handshake-gating TCP
// proxy so the reveal block is committed strictly inside sender's handshake
// race window and delivered solely by the missed-blocks resend loop. Receiver
// must apply the reveal block and charge sender zero misbehavior penalty.
func TestR19_MissedBlocksResendNodeToNodeAppliesRevealWithZeroPenalty(t *testing.T) {
	w := r15BuildWorld(t)
	revIdx := findRevealBlockIndex(t, w.blocks)
	revealBlk := w.blocks[revIdx]

	senderChain := w.newChain()
	receiverChain := w.newChain()
	for i := 0; i < revIdx; i++ {
		if err := senderChain.ApplyBlock(w.blocks[i]); err != nil {
			t.Fatalf("apply pre-reveal block %d on sender: %v", i, err)
		}
		if err := receiverChain.ApplyBlock(w.blocks[i]); err != nil {
			t.Fatalf("apply pre-reveal block %d on receiver: %v", i, err)
		}
	}

	sender := r15Node(t, "r19-node-sender", senderChain)
	receiver := r15Node(t, "r19-node-receiver", receiverChain)

	// Deterministic TCP proxy that lets sender's MsgHello reach receiver first,
	// holds receiver's MsgHello until revealBlk is committed on sender, then
	// transparently relays both directions.
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	defer proxyLn.Close()

	senderHelloSeen := make(chan struct{})
	releaseReceiverHello := make(chan struct{})
	proxyErr := make(chan error, 1)

	go func() {
		down, err := proxyLn.Accept()
		if err != nil {
			proxyErr <- err
			return
		}
		up, err := net.DialTimeout("tcp", sender.Addr(), 3*time.Second)
		if err != nil {
			_ = down.Close()
			proxyErr <- err
			return
		}
		t.Cleanup(func() {
			_ = down.Close()
			_ = up.Close()
		})

		// Direction 1: sender -> receiver. Forward sender's initial MsgHello
		// frame first, signal senderHelloSeen, then copy all subsequent bytes.
		go func() {
			tag, payload, err := readFrame(up)
			if err != nil {
				return
			}
			if err := writeRawFrame(down, tag, payload); err != nil {
				return
			}
			close(senderHelloSeen)
			_, _ = io.Copy(down, up)
		}()

		// Direction 2: receiver -> sender. Buffer receiver's initial MsgHello
		// until revealBlk has been committed on sender, then forward it and
		// all subsequent bytes.
		go func() {
			tag, payload, err := readFrame(down)
			if err != nil {
				return
			}
			<-releaseReceiverHello
			if err := writeRawFrame(up, tag, payload); err != nil {
				return
			}
			_, _ = io.Copy(up, down)
		}()
	}()

	if err := receiver.Connect(proxyLn.Addr().String()); err != nil {
		t.Fatalf("receiver connect via proxy: %v", err)
	}

	select {
	case <-senderHelloSeen:
	case err := <-proxyErr:
		t.Fatalf("proxy failed: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for sender MsgHello through proxy")
	}

	// Commit revealBlk on sender before releasing receiver's MsgHello so
	// sender delivers revealBlk exclusively via the missed-blocks resend loop.
	sender.chainMu.Lock()
	err = sender.Chain.ApplyBlock(revealBlk)
	sender.chainMu.Unlock()
	if err != nil {
		t.Fatalf("apply reveal block on sender: %v", err)
	}
	close(releaseReceiverHello)

	waitExamCond(t, 5*time.Second, func() bool {
		receiver.chainMu.RLock()
		h := receiver.Chain.Height()
		receiver.chainMu.RUnlock()
		return h >= revealBlk.Header.Height
	}, "receiver applies missed reveal block")

	receiver.chainMu.RLock()
	gotTip := receiver.Chain.Tip()
	receiver.chainMu.RUnlock()
	if gotTip.Hash() != revealBlk.Hash() {
		t.Fatalf("receiver tip hash %x != reveal block hash %x", gotTip.Hash(), revealBlk.Hash())
	}

	maxScore, banned := r15Scores(receiver)
	if maxScore != 0 || banned != 0 || receiver.RejectedPeers() != 0 {
		t.Fatalf("honest sender penalized for missed-blocks reveal resend: maxScore=%d banned=%d rejected=%d",
			maxScore, banned, receiver.RejectedPeers())
	}
}

func writeRawFrame(w io.Writer, msgType byte, payload []byte) error {
	payloadLen := uint32(len(payload) + 1)
	hdr := [5]byte{
		byte(payloadLen >> 24),
		byte(payloadLen >> 16),
		byte(payloadLen >> 8),
		byte(payloadLen),
		msgType,
	}
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}
