package examtrial

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"reflect"
	"slices"
	"testing"

	nc "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/protocol"
)

func schedule() window {
	return window{epoch: 19, start: 1, commit: 10, data: 1210, exam: 1450, dataBlock: nc.Hash{91, 17}}
}

func transcript() ([]nc.Address, []commitment, []reveal) {
	w := schedule()
	members := []nc.Address{{1}, {2}, {3}, {4}}
	var commits []commitment
	var reveals []reveal
	for i, a := range members {
		secret := [32]byte{byte(11 + i), byte(17 * i)}
		commits = append(commits, commitment{observation{w.epoch, w.start + uint64(i), a}, commitmentHash(w.epoch, a, secret)})
		reveals = append(reveals, reveal{observation{w.epoch, w.exam - uint64(i), a}, secret})
	}
	return members, commits, reveals
}

func TestBeaconReplayAndWithholding(t *testing.T) {
	w := schedule()
	members, c, r := transcript()
	original, err := w.beacon(members, c, r)
	if err != nil || len(original.withheld) != 0 {
		t.Fatal(original, err)
	}
	slices.Reverse(c)
	slices.Reverse(r)
	again, err := w.beacon(members, c, r)
	if err != nil || !reflect.DeepEqual(again, original) {
		t.Fatal("order changed beacon", err)
	}
	missing, err := w.beacon(members, c, r[:2])
	if err != nil || !slices.Equal(missing.withheld, members[:2]) || missing.seed == original.seed {
		t.Fatal("missing obligations", err)
	}
	xor := [32]byte{14 ^ 13, 51 ^ 34}
	if missing.seed != nc.DomainHash("noegesis/v1/exam-seed", be64(w.epoch), xor[:], w.dataBlock[:]) {
		t.Fatal("withheld bytes included")
	}
	if original.seed.Hex() != "020c21fae0e5cb743e9cc61db7f24afc68c4e85d1b46587fa060e0e868224431" || missing.seed.Hex() != "17831b23ad1bf84faffc2651d82213cbc1de5aaf0d1bab05869212f9ce56efd1" {
		t.Fatal("beacon vector mismatch")
	}
	t.Logf("seed=%s partial_seed=%s withheld=%d", original.seed.Hex(), missing.seed.Hex(), len(missing.withheld))
	for name, change := range map[string]func(*commitment, *reveal){
		"inactive":         func(a *commitment, b *reveal) { a.sender = nc.Address{5} },
		"late commit":      func(a *commitment, b *reveal) { a.height = w.commit + 1 },
		"early commit":     func(a *commitment, b *reveal) { a.height = w.start - 1 },
		"duplicate commit": func(a *commitment, b *reveal) { *a = c[1] },
		"duplicate reveal": func(a *commitment, b *reveal) { *b = r[1] },
		"early reveal":     func(a *commitment, b *reveal) { b.height = w.data },
		"late reveal":      func(a *commitment, b *reveal) { b.height = w.exam + 1 },
		"epoch replay":     func(a *commitment, b *reveal) { b.epoch-- },
		"wrong secret":     func(a *commitment, b *reveal) { b.secret[0]++ },
		"other identity":   func(a *commitment, b *reveal) { a.digest = commitmentHash(w.epoch, members[1], b.secret) },
	} {
		cc, rr := slices.Clone(c), slices.Clone(r)
		change(&cc[0], &rr[0])
		if _, err := w.beacon(members, cc, rr); err == nil {
			t.Error("accepted", name)
		}
	}
}

func document(id, size int, sender byte) contribution {
	w := schedule()
	raw := bytes.Repeat([]byte{'a' + byte(id%26)}, size)
	binary.BigEndian.PutUint64(raw, uint64(id))
	return contribution{observation: observation{w.epoch, w.commit + 1, nc.Address{sender}}, content: raw, hash: documentHash(raw), fee: uint64((size+1023)/1024) * protocol.DefaultExamOracleParams().DataFeePerKiB}
}

func sample(t *testing.T, pool []contribution) selection {
	t.Helper()
	beacon, err := schedule().beacon(transcript())
	if err != nil {
		t.Fatal(err)
	}
	s, err := schedule().selectL1(beacon.seed, nil, pool, protocol.GenesisBootstrapThresholdNoets)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestUntrustedPool(t *testing.T) {
	w := schedule()
	p := protocol.DefaultExamOracleParams()
	d := document(1, 1025, 1)
	d.height = w.data
	d.meta = make([]byte, 256)
	if sample(t, []contribution{d}).fees != 2*p.DataFeePerKiB {
		t.Fatal("wrong rounded fee")
	}
	for name, mutate := range map[string]func(*contribution){
		"stale epoch":   func(x *contribution) { x.epoch-- },
		"commit":        func(x *contribution) { x.height = w.commit },
		"after data":    func(x *contribution) { x.height++ },
		"short fee":     func(x *contribution) { x.fee-- },
		"changed bytes": func(x *contribution) { x.content[0]++ },
		"metadata":      func(x *contribution) { x.meta = append(x.meta, 0) },
		"undersize":     func(x *contribution) { *x = document(3, 1023, 1) },
		"oversize":      func(x *contribution) { *x = document(3, 65537, 1) },
	} {
		x := d
		x.content = bytes.Clone(d.content)
		mutate(&x)
		if _, err := w.selectL1(nc.Hash{1}, nil, []contribution{x}, protocol.GenesisBootstrapThresholdNoets); err == nil {
			t.Error("accepted", name)
		}
	}
	for _, age := range []uint64{0, 1, 8, 9} {
		_, err := w.selectL1(nc.Hash{1}, map[nc.Hash]uint64{d.hash: w.epoch - age}, []contribution{d}, protocol.GenesisBootstrapThresholdNoets)
		if (err != nil) != (age <= 8) {
			t.Error(age, err)
		}
	}
	alias := d
	alias.sender = nc.Address{9}
	alias.meta = nil
	if _, err := w.selectL1(nc.Hash{1}, nil, []contribution{d, alias}, 0); err == nil {
		t.Fatal("duplicate via another sender")
	}
	for _, tc := range []struct{ n, size int }{{64, 1024}, {16, 65536}} {
		var pool []contribution
		for i := 0; i <= tc.n; i++ {
			pool = append(pool, document(i, tc.size, 1))
		}
		sample(t, pool[:tc.n])
		if _, err := w.selectL1(nc.Hash{1}, nil, pool, 0); err == nil {
			t.Fatal("accepted over-limit pool", tc)
		}
	}
	d.fee = math.MaxUint64
	if _, err := w.selectL1(nc.Hash{1}, nil, []contribution{d, document(2, 1024, 3)}, 0); err == nil {
		t.Fatal("fee tally wrapped")
	}
}

func TestBootstrapBinding(t *testing.T) {
	p := protocol.DefaultExamOracleParams()
	d := document(7, 1024, 4)
	d.fee = 0
	if d.funded(p, 0) {
		t.Fatal("accepted without payment")
	}
	d.pow = &ticket{d.epoch, d.sender, d.hash, 0}
	// Bounded test fixture for the default one-KiB bootstrap difficulty.
	for d.pow.nonce < 65536 && !d.funded(p, 0) {
		d.pow.nonce++
	}
	if d.pow.nonce == 65536 || d.funded(p, p.GenesisBootstrapThresholdNoets) {
		t.Fatal("bootstrap threshold")
	}
	for i := range 4 {
		x := d
		switch i {
		case 0:
			x.epoch++
		case 1:
			x.sender[0]++
		case 2:
			x.hash[0]++
		case 3:
			x.fee = p.DataFeePerKiB
		}
		if x.funded(p, 0) {
			t.Fatal("ticket replay or mixed payment", i)
		}
	}
}

// Diagnostic only. Fixed 4096-byte documents, no Layer 2 or protocol root.
func sampleDigest(s selection) string {
	h := sha256.New()
	for _, d := range s.docs {
		h.Write(d.content)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func TestSamplingCapsReplayAndShortfall(t *testing.T) {
	var pool []contribution
	for i := range 200 {
		sender := byte(i%32 + 1)
		if i < 64 {
			sender = 0
		}
		pool = append(pool, document(i, 4096, sender))
	}
	s := sample(t, pool)
	if !s.sufficient || s.size != 512<<10 || s.canary != 4 || s.fees != 800*protocol.DefaultExamOracleParams().DataFeePerKiB {
		t.Fatal("wrong exam dimensions")
	}
	if sampleDigest(s) != "271cfb389a37fad267966a09bd172ee8a1804b59426daeeec7001bd53e5b6ceb" {
		t.Fatal("weighted order mismatch")
	}
	var attacker int
	for _, d := range s.docs {
		if d.sender[0] == 0 {
			attacker++
		}
	}
	if attacker != 12 {
		t.Fatal("wrong cap", attacker)
	}
	slices.Reverse(pool)
	for i := range pool {
		pool[i].meta = []byte("proposer-controlled")
	}
	if !reflect.DeepEqual(sample(t, pool), s) {
		t.Fatal("order or metadata changed selection")
	}
	t.Logf("docs=%d bytes=%d senders=%d canary=%d capped_sender=%d", len(s.docs), s.size, s.senders, s.canary, attacker)
	var split []contribution
	for i := range 50 {
		split = append(split, document(i, 4096, byte(i)))
	}
	sybil := sample(t, split)
	if !sybil.sufficient || sybil.senders != 50 || sybil.size != 200<<10 || sybil.fees != 200*protocol.DefaultExamOracleParams().DataFeePerKiB {
		t.Fatal("lost accounting on split")
	}
	for _, tc := range []struct {
		n, keys    int
		sufficient bool
	}{{31, 16, false}, {32, 15, false}, {32, 16, true}} {
		var input []contribution
		for i := range tc.n {
			input = append(input, document(i, 4096, byte(i%tc.keys)))
		}
		if sample(t, input).sufficient != tc.sufficient {
			t.Fatal(tc)
		}
	}
}

// SPEC-004 §5.3 uses the target as denominator, even at minimum fill.
// Document the distinction for calibration. Do not silently change the cap.
func TestTargetCapOnShortExam(t *testing.T) {
	var pool []contribution
	for i := range 32 {
		var id byte
		if i >= 12 {
			id = byte(i - 11)
		}
		pool = append(pool, document(i, 4096, id))
	}
	s := sample(t, pool)
	var owned uint64
	for _, d := range s.docs {
		if d.sender[0] == 0 {
			owned += uint64(len(d.content))
		}
	}
	if !s.sufficient || s.size != 128<<10 || owned != 48<<10 {
		t.Fatal("unexpected partial exam", s.size, owned)
	}
	t.Logf("min_fill=%d largest_sender=%d share_bps=%d", s.size, owned, owned*10000/s.size)
}
