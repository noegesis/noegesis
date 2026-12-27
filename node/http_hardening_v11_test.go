package node

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
)

func TestHTTPReceiptReplayV11(t *testing.T) {
	key := v11GenTestKey(t, "http-inclusion")
	raw, state := syncGenesisV11(t, key, 0)
	dir := t.TempDir()
	open := func() *SyncNodeV11 {
		n, err := OpenSyncNodeV11(dir, "noegesis-testnet-1", raw)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { n.Close() })
		n.peer.DisableAutoTimers, n.peer.DisablePBTSClock = true, true
		return n
	}
	n := open()
	if _, err := p2p.InitSignStateStore(n.walPath, state.GenesisHash(), 0); err != nil {
		t.Fatal(err)
	}
	if err := n.EnableValidator(key); err != nil {
		t.Fatal(err)
	}
	n.peer.EnsureBFTHeight(1)
	tx, _, _ := liveTransactionsV11(t, state, &ledger.BlockExamPayload{Name: "sync", CanaryTokens: make([]uint32, 32), FullTokens: make([]uint32, 1536)})
	wire, err := p2p.EncodeTx(tx)
	if err != nil {
		t.Fatal(err)
	}
	id, err := tx.WTxID()
	if err != nil {
		t.Fatal(err)
	}
	const base = "http://127.0.0.1"
	valid := "{\"tx_base64\":\"" + base64.StdEncoding.EncodeToString(wire) + "\"}"
	submit := func(body string, want int) {
		t.Helper()
		req := httptest.NewRequest("POST", base+"/api/tx/submit", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		req.Header.Set("Origin", base)
		w := httptest.NewRecorder()
		n.Handler().ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("submit %d want %d: %s", w.Code, want, w.Body)
		}
	}
	for _, bad := range []string{valid[:len(valid)-1] + "," + valid[1:], strings.Replace(valid, "tx_base64", "TX_BASE64", 1), valid + " null", valid[:len(valid)-1] + ",\"seed\":\"ignored\"}"} {
		submit(bad, 400)
	}
	if n.peer.PendingTxCountV11() != 0 {
		t.Fatal("ambiguous submission entered pool")
	}
	submit(valid, 200)
	if err := n.Propose(state.TipHeader().TimestampUnix+1, nil, []*ledger.Tx{tx}); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		req := httptest.NewRequest("GET", base+"/api/tx?id="+id.Hex(), nil)
		w := httptest.NewRecorder()
		n.Handler().ServeHTTP(w, req)
		var rec TxStatusRecord
		if err := json.Unmarshal(w.Body.Bytes(), &rec); err != nil || w.Code != 200 || rec.TxID != id.Hex() || rec.Status != "included" || rec.BlockHeight != 1 || n.peer.PendingTxCountV11() != 0 {
			t.Fatalf("wrong receipt: %d %s", w.Code, w.Body)
		}
	}
	check()
	submit(valid, 400)
	check()
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	n = open()
	check()
	submit(valid, 400)
	check()
}

func TestHTTPTechtestAdmissionV11(t *testing.T) {
	raw := techGenesis(t, v11GenTestKeysParallel(t, "http-tech", 4), 1700000000)
	n, err := OpenSyncNodeV11(t.TempDir(), protocol.TechTestnetID, raw)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	const base = "http://127.0.0.1"
	request := func(body io.Reader) *http.Request {
		r := httptest.NewRequest("POST", base+"/api/tx/submit", body)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", base)
		return r
	}
	for _, tc := range []struct {
		name, value string
		want        int
	}{
		{"Origin", "https://other.example", 403}, {"Content-Type", "text/plain", 415},
	} {
		r := request(nil)
		r.Header.Add(tc.name, tc.value)
		w := httptest.NewRecorder()
		n.Handler().ServeHTTP(w, r)
		if w.Code != tc.want || w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("ambiguous %s: %d", tc.name, w.Code)
		}
	}
	for _, origin := range []string{"https://127.0.0.1", base + "/path", "http://user@127.0.0.1"} {
		r := request(nil)
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		n.Handler().ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatalf("origin %q: %d", origin, w.Code)
		}
	}
	// Hold real handlers inside body reads, without sleeps or socket timing.
	entered := make(chan struct{}, maxHTTPSubmitsV11)
	release := make(chan struct{})
	done := make(chan int, maxHTTPSubmitsV11)
	unblocked := false
	defer func() {
		if !unblocked {
			close(release)
		}
	}()
	for range maxHTTPSubmitsV11 {
		r := request(&blockedSubmitBody{entered, release})
		go func() {
			w := httptest.NewRecorder()
			n.Handler().ServeHTTP(w, r)
			done <- w.Code
		}()
		select {
		case <-entered:
		case code := <-done:
			t.Fatalf("submit returned early: %d", code)
		}
	}
	w := httptest.NewRecorder()
	body := strings.NewReader("{}")
	n.Handler().ServeHTTP(w, request(body))
	if w.Code != 429 || w.Header().Get("Retry-After") == "" || body.Len() != 2 {
		t.Fatalf("excess submission: %d, unread=%d", w.Code, body.Len())
	}
	w = httptest.NewRecorder()
	n.Handler().ServeHTTP(w, httptest.NewRequest("GET", base+"/api/status", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), protocol.TechTestnetID) {
		t.Fatal("status blocked during saturation")
	}
	close(release)
	unblocked = true
	for range maxHTTPSubmitsV11 {
		if code := <-done; code != 400 {
			t.Fatalf("empty request: %d", code)
		}
	}
	w = httptest.NewRecorder()
	n.Handler().ServeHTTP(w, request(nil))
	if w.Code != 400 || len(n.submitSlots) != 0 {
		t.Fatal("submission slots leaked")
	}
}

type blockedSubmitBody struct {
	entered chan<- struct{}
	release <-chan struct{}
}

func (b *blockedSubmitBody) Read([]byte) (int, error) {
	b.entered <- struct{}{}
	<-b.release
	return 0, io.EOF
}

type bodyDeadlineRecorder struct {
	*httptest.ResponseRecorder
	applied bool
}

func (w *bodyDeadlineRecorder) SetReadDeadline(time.Time) error { w.applied = true; return nil }

func TestHTTPBodyDeadlineV11(t *testing.T) {
	handler := httpPolicy{}.guard(http.NewServeMux())
	for _, tc := range []struct {
		timeout time.Duration
		apply   bool
	}{
		{0, true}, {time.Second, false}, {DefaultBodyReadTimeout, false}, {time.Minute, true},
	} {
		r := httptest.NewRequest("POST", "http://127.0.0.1/api/tx/submit", nil)
		r.Header.Set("Content-Type", "application/json")
		r = r.WithContext(context.WithValue(r.Context(), http.ServerContextKey, &http.Server{ReadTimeout: tc.timeout}))
		w := &bodyDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		handler.ServeHTTP(w, r)
		if w.applied != tc.apply || w.Code != 404 {
			t.Fatalf("server timeout %v: override=%v status=%d", tc.timeout, w.applied, w.Code)
		}
	}
}

// State can forbid an entire type. Preserve that rejection before decoding
// the witness, even on the peer path that prepares outside the chain lock.
func TestHTTPTypeRejectionV11(t *testing.T) {
	_, raw, dir := soloRuntimeFixtureV11(t)
	n := openSoloV11(t, raw, dir)
	for _, kind := range []ledger.TxType{ledger.TxValidatorStake, ledger.TxValidatorUnstake} {
		if _, err := n.SubmitSignedTx(&ledger.Tx{Type: kind}); !errors.Is(err, ledger.ErrInvalidTxPayload) {
			t.Fatalf("solo admission for %v: got %v, want type rejection", kind, err)
		}
	}
}
