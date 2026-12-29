package main

import (
	"bytes"
	"encoding/binary"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/node"
	"github.com/noegesis/noegesis/p2p"
)

// The observer has no signing key and never relays a vote. Its record spans
// validator restarts and includes uncommitted rounds, which blocks.log misses.
type t5VoteSlot struct {
	height uint64
	round  uint32
	kind   ledger.VoteType
	signer ncrypto.Address
}

type t5VoteObserver struct {
	genesis   ncrypto.Hash
	committee *ledger.ValidatorSet
	mu        sync.Mutex
	seen      map[t5VoteSlot]ncrypto.Hash
	latest    map[string]uint64
	err       error
}

func newT5VoteObserver(t *testing.T, path string) *t5VoteObserver {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var spec node.GenesisFileSpec
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	if err := node.VerifyGenesisFile(&spec); err != nil {
		t.Fatal(err)
	}
	vs, err := node.ParseBFTCommittee(spec.GenesisCommittee)
	if err != nil {
		t.Fatal(err)
	}
	o := &t5VoteObserver{committee: vs, seen: make(map[t5VoteSlot]ncrypto.Hash), latest: make(map[string]uint64)}
	if n, err := hex.Decode(o.genesis[:], []byte(spec.GenesisHash)); err != nil || n != len(o.genesis) {
		t.Fatalf("invalid genesis hash: %d bytes, %v", n, err)
	}
	return o
}

func (o *t5VoteObserver) record(typ byte, v p2p.BFTVoteMsg) error {
	if (typ != p2p.MsgPrevote || v.VoteType != ledger.VoteTypePrevote) &&
		(typ != p2p.MsgPrecommit || v.VoteType != ledger.VoteTypeCommit) {
		return fmt.Errorf("vote type %d does not match frame %#x", v.VoteType, typ)
	}
	if _, err := ledger.VerifyBFTVote(o.committee, o.genesis, v.Height, v.Round, v.VoteType, v.BlockHash, v.Vote); err != nil {
		return fmt.Errorf("invalid observed vote: %w", err)
	}
	slot := t5VoteSlot{v.Height, v.Round, v.VoteType, v.Vote.ValidatorAddr}
	o.mu.Lock()
	defer o.mu.Unlock()
	if previous, ok := o.seen[slot]; ok && previous != v.BlockHash {
		return fmt.Errorf("conflicting signed votes at %+v: %s and %s", slot, previous.Hex(), v.BlockHash.Hex())
	}
	o.seen[slot] = v.BlockHash
	addr := v.Vote.ValidatorAddr.String()
	o.latest[addr] = max(o.latest[addr], v.Height)
	return nil
}

// Read only the frames needed by the observer. Drain other traffic without
// buffering blocks or proposals. The v10 framing is length || type || gob.
func t5ReadObservation(r io.Reader) (byte, []byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(header[:4])
	if n == 0 || n > p2p.MaxFrameBytes {
		return 0, nil, fmt.Errorf("invalid frame length %d", n)
	}
	switch header[4] {
	case p2p.MsgHello, p2p.MsgNewRoundStep, p2p.MsgPrevote, p2p.MsgPrecommit:
		payload := make([]byte, n-1)
		_, err := io.ReadFull(r, payload)
		return header[4], payload, err
	default:
		_, err := io.CopyN(io.Discard, r, int64(n-1))
		return header[4], nil, err
	}
}

func t5SendObservation(w io.Writer, typ byte, value any) error {
	var frame bytes.Buffer
	frame.Write([]byte{0, 0, 0, 0, typ})
	if err := gob.NewEncoder(&frame).Encode(value); err != nil {
		return err
	}
	binary.BigEndian.PutUint32(frame.Bytes(), uint32(frame.Len()-4))
	_, err := frame.WriteTo(w)
	return err
}

func (o *t5VoteObserver) listen(conn net.Conn) error {
	typ, payload, err := t5ReadObservation(conn)
	if err != nil {
		return err
	}
	var hello p2p.HelloMsg
	if typ != p2p.MsgHello || gob.NewDecoder(bytes.NewReader(payload)).Decode(&hello) != nil || hello.GenesisHash != o.genesis {
		return fmt.Errorf("unexpected observer handshake")
	}
	hello.PeerID = "t5-vote-observer"
	hello.ListenAddr = ""
	if err := t5SendObservation(conn, p2p.MsgHello, hello); err != nil {
		return err
	}
	for {
		typ, payload, err := t5ReadObservation(conn)
		if err != nil {
			return err
		}
		switch typ {
		case p2p.MsgNewRoundStep:
			var step p2p.NewRoundStepMsg
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&step); err != nil {
				return err
			}
			// Keep the sender's height-filtered gossip pointed at the active
			// height. The observer never advertises a committed block or vote.
			if err := t5SendObservation(conn, typ, p2p.NewRoundStepMsg{Height: step.Height}); err != nil {
				return err
			}
		case p2p.MsgPrevote, p2p.MsgPrecommit:
			var vote p2p.BFTVoteMsg
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&vote); err != nil {
				return err
			}
			if err := o.record(typ, vote); err != nil {
				return err
			}
		}
	}
}

type t5VoteWatch struct {
	killing atomic.Bool
	stop    func()
}

func (o *t5VoteObserver) watch(t *testing.T, np *t5NodeProc) *t5VoteWatch {
	t.Helper()
	conn, err := net.DialTimeout("tcp", np.p2pAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	watch := &t5VoteWatch{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		err := o.listen(conn)
		o.mu.Lock()
		defer o.mu.Unlock()
		var networkError *net.OpError
		disconnected := errors.Is(err, io.EOF) || errors.As(err, &networkError)
		if o.err == nil && !errors.Is(err, net.ErrClosed) && !(watch.killing.Load() && disconnected) {
			o.err = fmt.Errorf("%s: %w", np.name, err)
		}
	}()
	watch.stop = sync.OnceFunc(func() {
		_ = conn.Close()
		<-done
	})
	t.Cleanup(watch.stop)
	return watch
}

func (o *t5VoteObserver) waitForVote(c *t5Cluster, np *t5NodeProc, after uint64) {
	c.t.Helper()
	c.waitForCondition(30*time.Second, fmt.Sprintf("signed vote from %s above height %d", np.name, after), func() (bool, string) {
		o.mu.Lock()
		defer o.mu.Unlock()
		if o.err != nil {
			c.t.Fatal(o.err)
		}
		h := o.latest[np.valAddr]
		return h > after, fmt.Sprintf("last observed signature at %d", h)
	})
}

func TestT5_VoteObserverRejectsUncommittedDoubleSign(t *testing.T) {
	kp, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("noegesis/t5/observer-test", []byte("signer")))
	if err != nil {
		t.Fatal(err)
	}
	vs, err := node.ParseBFTCommittee([]node.ValidatorPubEntry{node.FormatValidatorPubEntry(kp, 100)})
	if err != nil {
		t.Fatal(err)
	}
	o := &t5VoteObserver{committee: vs, seen: make(map[t5VoteSlot]ncrypto.Hash), latest: make(map[string]uint64)}
	sign := func(round uint32, hash ncrypto.Hash) p2p.BFTVoteMsg {
		vote, err := ledger.SignPrevote(kp, o.genesis, 9, round, hash)
		if err != nil {
			t.Fatal(err)
		}
		return p2p.BFTVoteMsg{Height: 9, Round: round, VoteType: ledger.VoteTypePrevote, Vote: vote, BlockHash: hash}
	}
	first := sign(3, ncrypto.Hash{})
	for _, vote := range []p2p.BFTVoteMsg{first, first, sign(4, ncrypto.Hash{1})} {
		if err := o.record(p2p.MsgPrevote, vote); err != nil {
			t.Fatal(err)
		}
	}
	forged := first
	forged.BlockHash = ncrypto.Hash{1}
	if err := o.record(p2p.MsgPrevote, forged); err == nil || !strings.Contains(err.Error(), "invalid observed vote") {
		t.Fatalf("forged vote was treated as signed evidence: %v", err)
	}
	// Exercise the complete frame decoder. Neither conflicting signature
	// appears in a committed block, and the observer has no ledger or WAL.
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	result := make(chan error, 1)
	go func() { result <- o.listen(client) }()
	if err := server.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := t5SendObservation(server, p2p.MsgHello, p2p.HelloMsg{GenesisHash: o.genesis}); err != nil {
		t.Fatal(err)
	}
	if typ, _, err := t5ReadObservation(server); err != nil || typ != p2p.MsgHello {
		t.Fatalf("observer handshake: type %d, error %v", typ, err)
	}
	if err := t5SendObservation(server, p2p.MsgPrevote, sign(3, ncrypto.Hash{1})); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err == nil || !strings.Contains(err.Error(), "conflicting signed votes") {
		t.Fatalf("nil and block votes in the same round escaped detection: %v", err)
	}
}
