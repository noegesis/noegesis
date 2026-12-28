package brainfetch

import (
	"bytes"
	"context"
	"encoding/gob"
	"errors"
	"go/parser"
	"go/token"
	"io/fs"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/p2p"
)

func TestNoLiveV11Import(t *testing.T) {
	if p2p.CurrentProtocolVersion != 11 || p2p.DefaultMinPeerVersion != 11 {
		t.Fatal("revisit inactive D4 boundary at cutover")
	}
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if path != root && (strings.HasPrefix(name, ".") || name == "testdata" || name == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range file.Imports {
			pkg, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				return err
			}
			if pkg == "github.com/noegesis/noegesis/internal/brainfetch" {
				t.Errorf("%s imports D4 before activation", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func pair(t *testing.T) (*p2p.SessionV11, *p2p.SessionV11) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	cfg := func() p2p.HandshakeConfigV11 {
		k, err := ncrypto.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		return p2p.HandshakeConfigV11{NetworkID: "testnet", ProtocolVersion: 11, MinPeerVersion: 11, Identity: k, ClientVersion: "d4-fixture", PolicyHash: ncrypto.Hash{1}, GenesisHash: ncrypto.Hash{2}}
	}
	i, r := cfg(), cfg()
	type result struct {
		s   *p2p.SessionV11
		err error
	}
	ch := make(chan result, 1)
	go func() { s, err := p2p.HandshakeResponderV11(b, r); ch <- result{s, err} }()
	c, err := p2p.HandshakeInitiatorV11(a, i)
	if err != nil {
		t.Fatal(err)
	}
	remote := <-ch
	if remote.err != nil {
		t.Fatal(remote.err)
	}
	return c, remote.s
}

func encode(v any) []byte {
	var b bytes.Buffer
	if err := gob.NewEncoder(&b).Encode(v); err != nil {
		panic(err)
	}
	return b.Bytes()
}

func TestTwoAuthenticatedSources(t *testing.T) {
	f := goldenFixture()
	var hits [2]atomic.Int32
	var peers []Peer
	for i := range 2 {
		client, s := pair(t)
		peers = append(peers, SessionPeer(client, false, true))
		done := make(chan struct{})
		t.Cleanup(func() { client.Close(); s.Close(); <-done })
		go func() {
			defer close(done)
			for {
				code, b, err := s.ReadMsg()
				if err != nil {
					return
				}
				d := gob.NewDecoder(bytes.NewReader(b))
				var raw []byte
				switch code {
				case getTable:
					var q TableRequest
					if err := d.Decode(&q); err != nil {
						t.Error(err)
						return
					}
					r, _ := f.Table(context.Background(), q)
					raw = encode(r)
				case getWeight:
					var q WeightRequest
					if err := d.Decode(&q); err != nil {
						t.Error(err)
						return
					}
					hits[i].Add(1)
					r, _ := f.Weight(context.Background(), q)
					raw = encode(r)
				default:
					t.Errorf("unexpected request %x", code)
					return
				}
				if err := s.WriteMsg(code+1, raw); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	store := new(memory)
	table, err := Fetch(t.Context(), f.m, store, peers, Config{})
	if err != nil || len(table) != 3 || len(store.data) != 6 || hits[0].Load() == 0 || hits[1].Load() == 0 {
		t.Fatal(err, len(table), len(store.data), hits[0].Load(), hits[1].Load())
	}
}

func TestAuthenticatedWrongTypeAndTrailingBytes(t *testing.T) {
	f := goldenFixture()
	c, s := pair(t)
	peer := SessionPeer(c, false, false)
	done := make(chan error, 1)
	go func() {
		for _, code := range []byte{weightNode, tableNode} {
			_, raw, err := s.ReadMsg()
			if err != nil {
				done <- err
				return
			}
			var q TableRequest
			if err := gob.NewDecoder(bytes.NewReader(raw)).Decode(&q); err != nil {
				done <- err
				return
			}
			r, _ := f.Table(context.Background(), q)
			if err := s.WriteMsg(code, append(encode(r), 0)); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for range 2 {
		store := new(memory)
		_, err := Fetch(t.Context(), f.m, store, []Peer{peer}, Config{})
		if !errors.Is(err, ErrUnavailable) || len(store.data) != 0 {
			t.Fatal(err)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := c.WriteMsg(getTable, nil); !errors.Is(err, p2p.ErrSessionClosed) {
		t.Fatal(err)
	}
}

func TestAuthenticatedTimeoutInterruptsBlockedIO(t *testing.T) {
	c, _ := pair(t)
	if _, err := Fetch(t.Context(), goldenFixture().m, new(memory), []Peer{SessionPeer(c, false, true)}, Config{Timeout: 100 * time.Millisecond}); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
}

func TestLargestFramesFit(t *testing.T) {
	b := bytes.Repeat([]byte{0xff}, chunkBytes)
	weights := WeightNode{Found: true, Chunks: make([][]byte, 1<<maxLevel), Proof: make([]ncrypto.Hash, 22)}
	for i := range weights.Chunks {
		weights.Chunks[i] = b
	}
	entries := TableNode{Found: true, Entries: make([][53]byte, 1<<maxLevel), Proof: make([]ncrypto.Hash, 16)}
	for i := range entries.Entries {
		copy(entries.Entries[i][:], b)
	}
	c, s := pair(t)
	for i, x := range []any{entries, weights} {
		payload := encode(x)
		n := len(payload) + 1
		t.Logf("%T %d bytes including type", x, n)
		if n > p2p.MaxFrameBytes {
			t.Fatal(n)
		}
		code := []byte{tableNode, weightNode}[i]
		done := make(chan error, 1)
		go func() { done <- s.WriteMsg(code, payload) }()
		typ, raw, err := c.ReadMsg()
		if err != nil || typ != code || !bytes.Equal(raw, payload) {
			t.Fatal(err, typ, len(raw))
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func TestAnnouncementBoundAndPeerPreference(t *testing.T) {
	f := goldenFixture()
	c, s := pair(t)
	sender := NewAnnouncer(s)
	if ok, err := sender.Send(make([]ncrypto.Hash, 65)); ok || !errors.Is(err, ErrInvalidNode) {
		t.Fatal(ok, err)
	}
	p := SessionPeer(c, false, false)
	result := make(chan error, 1)
	go func() {
		_, raw, err := s.ReadMsg()
		if err != nil {
			result <- err
			return
		}
		var q TableRequest
		if err := decode(raw, &q); err != nil {
			result <- err
			return
		}
		if ok, err := sender.Send([]ncrypto.Hash{f.m.WeightRoot}); err != nil || !ok {
			result <- errors.New("first inventory failed")
			return
		}
		if ok, err := sender.Send(nil); err != nil || ok {
			result <- errors.New("sent twice inside 10 s")
			return
		}
		r, _ := f.Table(context.Background(), q)
		result <- s.WriteMsg(tableNode, encode(r))
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	q := TableRequest{f.m.WeightRoot, 1, 0}
	r, err := p.Source.Table(ctx, q)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if _, err := verifyTable(f.m, q, r); err != nil {
		t.Fatal(err)
	}
	hint := p.ForRoot(f.m.WeightRoot, false)
	if !hint.Have || p.ForRoot(ncrypto.Hash{44}, false).Have {
		t.Fatal("wrong root for inventory hint")
	}
	pool, err := newPool([]Peer{{ID: ncrypto.Address{1}, Source: f}, hint, {ID: ncrypto.Address{2}, Source: f, Attester: true}}, Config{})
	if err != nil || !pool.peers[0].Attester || !pool.peers[1].Have {
		t.Fatal("did not prioritize known sources", err)
	}
}
