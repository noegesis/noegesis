package ledger

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/protocol"
)

func v11HeaderSample() BlockHeaderV11 {
	return BlockHeaderV11{
		Height: 7, PrevHash: v11LCFillHash(1), Epoch: 2, TimestampUnix: 1770000600,
		TxRoot: v11LCFillHash(2), TxCount: 3, EvidenceHash: v11LCFillHash(3),
		LastCommitHash: v11LCFillHash(4), StateRoot: v11LCFillHash(5), HistoryRoot: v11LCFillHash(6),
		ValidatorsHash: v11LCFillHash(7), NextValidatorsHash: v11LCFillHash(8),
		BaselineArchHash: v11LCFillHash(9), BaselineWeightRoot: v11LCFillHash(10), Proposer: v11LCFillAddr(11),
	}
}

func TestV11_15a_GenesisGolden(t *testing.T) {
	raw, err := os.ReadFile("../spec/testdata/spec003_v11_genesis_golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Time      int64 `json:"genesis_time_unix"`
		Committee []struct {
			Address string `json:"address"`
			PubKey  string `json:"pubkey_hex"`
			Power   uint64 `json:"voting_power,string"`
		} `json:"genesis_committee"`
		CommitteeHash string `json:"genesis_committee_hash"`
		StateRoot     string `json:"genesis_state_root"`
		Arch          string `json:"baseline_arch_hash"`
		Weights       string `json:"baseline_weight_root"`
		GenesisHash   string `json:"genesis_hash"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	hash := func(s string) ncrypto.Hash {
		t.Helper()
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 32 {
			t.Fatalf("invalid fixture hash %q", s)
		}
		return ncrypto.Hash(b)
	}
	var vals []Validator
	for _, v := range fixture.Committee {
		key, err := hex.DecodeString(v.PubKey)
		if err != nil {
			t.Fatal(err)
		}
		addr := ncrypto.AddressFromPublicKey(key)
		if addr.String() != v.Address {
			t.Fatalf("address %s, want %s", addr, v.Address)
		}
		vals = append(vals, Validator{Address: addr, PubKey: key, VotingPower: v.Power})
	}
	vs, err := NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	v0 := vs.Hash()
	if v0 != hash(fixture.CommitteeHash) || v0 != hash("72adb83863ddd8716596b44a9a43775d002e249566f78f19bc8f37e39461a4fb") {
		t.Fatalf("V_0 = %s", v0)
	}
	empty := ncrypto.ComputeMerkleRoot(nil)
	h := BlockHeaderV11{
		TimestampUnix: fixture.Time, TxRoot: empty, EvidenceHash: empty, LastCommitHash: EmptyLastCommitHashV11(),
		StateRoot: hash(fixture.StateRoot), HistoryRoot: ncrypto.MMREmptyRoot(), ValidatorsHash: v0, NextValidatorsHash: v0,
		BaselineArchHash: hash(fixture.Arch), BaselineWeightRoot: hash(fixture.Weights),
	}
	enc := h.Encode()
	if len(enc) != 380 || sha256.Sum256(enc) != hash("c222bb4a4ec5a42ad1e6acd18395dbb585d8b38c6b891354f258175b3cf8456a") {
		t.Fatalf("genesis length %d, sha256 %x", len(enc), sha256.Sum256(enc))
	}
	if got := h.Hash(); got != hash(fixture.GenesisHash) || got != hash("b61f33b68d1975968ab2736ebf2727f0ebce018face3be4b22ecee7b08d9d3a3") {
		t.Fatalf("genesis hash %s, fixture %s", got, fixture.GenesisHash)
	}
	if err := VerifyBodyCommitmentsV11(h, BlockBodyV11{}, nil); err != nil {
		t.Fatal(err)
	}
	if err := VerifyChainCommitmentsV11(h, ncrypto.NewHistoryMMR(), &CommitteeStateV11{Validators: vs, NextValidators: vs}); err != nil {
		t.Fatal(err)
	}
}

func v11HeaderRoundTrip(t *testing.T, h BlockHeaderV11) {
	t.Helper()
	raw := h.Encode()
	got, err := DecodeBlockHeaderV11(raw)
	if err != nil || got != h || !bytes.Equal(got.Encode(), raw) {
		t.Fatalf("round trip at H=%d len=%d: %+v, %v", h.Height, len(raw), got, err)
	}
}

func TestV11_15a_HeaderGoldenAndLayout(t *testing.T) {
	if BlockHeaderV11BaseLen != 380 {
		t.Fatal(BlockHeaderV11BaseLen)
	}
	for _, tc := range []struct {
		size   int
		exam   byte
		round  uint32
		digest string
	}{
		{380, 0, 0, "22cacca24254196e4e66911b56227af811a653b32394aa211fede9e2d91455cd"},
		{385, 0, 5, "d99ed0b0b5eba305ae35c10f6b9bc738fcdebb83a95299aec347ca3f9781c127"},
		{412, 12, 0, "295f9ef31585c402590a531c8f25394d93bba23b82f113bee64e71bfdca6a9b1"},
		{417, 12, 5, "f2fe7235fa0e889be28f2208a676eb1f31193a295c140977d33ef50a16eefbc3"},
	} {
		h := v11HeaderSample()
		h.ExamRoot, h.Round = v11LCFillHash(tc.exam), tc.round
		raw := h.Encode()
		if len(raw) != tc.size || h.Hash().Hex() != tc.digest {
			t.Fatalf("want %d/%s, got %d/%s", tc.size, tc.digest, len(raw), h.Hash())
		}
		if hex.EncodeToString(raw[:16]) != "00000000000000070101010101010101" ||
			binary.BigEndian.Uint64(raw[:8]) != 7 || binary.BigEndian.Uint64(raw[40:48]) != 2 ||
			binary.BigEndian.Uint64(raw[48:56]) != 1770000600 || binary.BigEndian.Uint32(raw[88:92]) != 3 {
			t.Fatalf("scalar layout: %x", raw[:92])
		}
		for i, start := range []int{8, 56, 92, 124, 156, 188, 220, 252, 284, 316, 348} {
			if !bytes.Equal(raw[start:start+32], bytes.Repeat([]byte{byte(i + 1)}, 32)) {
				t.Fatalf("field at [%d,%d)", start, start+32)
			}
		}
		pos := 380
		if tc.exam != 0 {
			if !bytes.Equal(raw[380:412], bytes.Repeat([]byte{12}, 32)) {
				t.Fatal("ExamRoot layout")
			}
			pos = 412
		}
		if tc.round != 0 && !bytes.Equal(raw[pos:], []byte{0xff, 0, 0, 0, 5}) {
			t.Fatalf("Round at %d: %x", pos, raw[pos:])
		}
		v11HeaderRoundTrip(t, h)
	}
	h := v11HeaderSample()
	h.TimestampUnix = -1
	if h.Hash().Hex() != "27568575b6b0ac79bee249b69f0a1c0f487dabb613fe8be8381152c9ab0c1dc7" {
		t.Fatalf("negative timestamp: %s", h.Hash())
	}
	v11HeaderRoundTrip(t, h)
}

func TestV11_15a_RoundTrip(t *testing.T) {
	rng := rand.New(rand.NewPCG(15, 11))
	fill := func(b []byte) {
		for i := range b {
			b[i] = byte(rng.Uint32())
		}
	}
	for i := 0; i < 1024; i++ {
		h := BlockHeaderV11{Height: rng.Uint64(), Epoch: rng.Uint64(), TimestampUnix: int64(rng.Uint64()), TxCount: rng.Uint32()}
		switch i {
		case 0:
			h.Height = 0
			h.TimestampUnix = math.MinInt64
		case 1:
			h.Height = math.MaxUint64
		}
		for _, b := range [][]byte{h.PrevHash[:], h.TxRoot[:], h.EvidenceHash[:], h.LastCommitHash[:], h.StateRoot[:], h.HistoryRoot[:],
			h.ValidatorsHash[:], h.NextValidatorsHash[:], h.BaselineArchHash[:], h.BaselineWeightRoot[:], h.Proposer[:]} {
			fill(b)
		}
		if i&1 != 0 {
			fill(h.ExamRoot[:])
		}
		if i&2 != 0 {
			h.Round = rng.Uint32() | 1
		}
		v11HeaderRoundTrip(t, h)
	}
}

func TestV11_15a_HashBindsEveryField(t *testing.T) {
	h := v11HeaderSample()
	h.ExamRoot, h.Round = v11LCFillHash(12), 5
	typ := reflect.TypeOf(h)
	if typ.NumField() != 17 {
		t.Fatalf("got %d fields", typ.NumField())
	}
	for i := 0; i < typ.NumField(); i++ {
		changed := h
		f := reflect.ValueOf(&changed).Elem().Field(i)
		switch f.Kind() {
		case reflect.Array:
			f.Index(0).SetUint(f.Index(0).Uint() ^ 1)
		case reflect.Int64:
			f.SetInt(f.Int() + 1)
		case reflect.Uint64, reflect.Uint32:
			f.SetUint(f.Uint() + 1)
		default:
			t.Fatalf("untested field %s", typ.Field(i).Name)
		}
		if changed.Hash() == h.Hash() {
			t.Errorf("uncommitted field %s", typ.Field(i).Name)
		}
	}
	swapped := h
	swapped.LastCommitHash, swapped.HistoryRoot = h.HistoryRoot, h.LastCommitHash
	if swapped.Hash() == h.Hash() {
		t.Fatal("swapped commitments")
	}
}

func TestV11_15a_StrictDecode(t *testing.T) {
	reject := func(raw []byte) {
		t.Helper()
		if _, err := DecodeBlockHeaderV11(raw); !errors.Is(err, ErrInvalidBlock) {
			t.Fatalf("len %d: got %v, want ErrInvalidBlock", len(raw), err)
		}
	}
	for _, n := range []int{0, 316, 321, 348, 353, 379, 381, 384, 386, 411, 413, 416, 418} {
		reject(make([]byte, n))
	}
	h := v11HeaderSample()
	reject(append(h.Encode(), make([]byte, 32)...))
	for _, exam := range []byte{0, 12} {
		h.ExamRoot, h.Round = v11LCFillHash(exam), 5
		raw := h.Encode()
		pos := len(raw) - 5
		for _, marker := range []byte{0, 0xfe} {
			bad := bytes.Clone(raw)
			bad[pos] = marker
			reject(bad)
		}
		bad := bytes.Clone(raw)
		clear(bad[pos+1:])
		reject(bad)
		if exam != 0 {
			bad = bytes.Clone(raw)
			clear(bad[380:412])
			reject(bad)
		}
		reject(append(raw, 1))
	}
}

func TestV11_15a_V10Control(t *testing.T) {
	old := BlockHeader{
		Height: 7, PrevHash: v11LCFillHash(1), Epoch: 2, TimestampUnix: 1770000600,
		TxRoot: v11LCFillHash(2), TxCount: 3, EvidenceHash: v11LCFillHash(3), StateRoot: v11LCFillHash(5),
		ValidatorsHash: v11LCFillHash(7), NextValidatorsHash: v11LCFillHash(8),
		BaselineArchHash: v11LCFillHash(9), BaselineWeightRoot: v11LCFillHash(10), Proposer: v11LCFillAddr(11),
	}
	if len(old.Encode()) != 316 || old.Hash().Hex() != "ffc42b38edea1fbb220b66c13a307ad69161ef99a083adfebeec262beaf7e96c" {
		t.Fatalf("v10: %d/%s", len(old.Encode()), old.Hash())
	}
	h := v11HeaderSample()
	for _, exam := range []byte{0, 12} {
		for _, round := range []uint32{0, 5} {
			old.ExamRoot, old.Round = v11LCFillHash(exam), round
			h.ExamRoot, h.Round = old.ExamRoot, round
			if got, err := DecodeBlockHeader(old.Encode()); err != nil || got != old {
				t.Fatalf("v10 roundtrip: %v", err)
			}
			if _, err := DecodeBlockHeaderV11(old.Encode()); !errors.Is(err, ErrInvalidBlock) {
				t.Fatalf("v11 accepted v10: %v", err)
			}
			if _, err := DecodeBlockHeader(h.Encode()); !errors.Is(err, ErrInvalidBlock) {
				t.Fatalf("v10 accepted v11: %v", err)
			}
		}
	}
}

// Body roots for the positive case are computed independently of ComputeTxRootV11.
func TestV11_15a_BodyCommitments(t *testing.T) {
	keys := v11LCGetSortedKeys(t, 4)
	genesis := v11LCFillHash(21)
	h := v11HeaderSample()
	h.TxCount = 2
	slot := ExamSlotV11{Epoch: h.Epoch, FutureBlockHash: h.PrevHash}
	body := BlockBodyV11{
		Evidence: []*EquivocationEvidence{
			v11SignEquivocation(t, keys[0], genesis, 2, 1, VoteTypeCommit, "a"),
			v11SignEquivocation(t, keys[1], genesis, 3, 2, VoteTypeCommit, "b"),
		},
		LastCommit:  v11LCSignLastCommit(t, keys, genesis, h.Height-1, 2, h.PrevHash),
		ExamPayload: &BlockExamPayload{Name: "exam-a", CanaryTokens: []uint32{1, 2}, FullTokens: []uint32{3, 4, 5}},
	}
	var witness, legacy []ncrypto.Hash
	for i := 0; i < 2; i++ {
		tx, err := NewTransferTx(keys[i], keys[3].Address, 100+uint64(i), 1, 0)
		if err != nil {
			t.Fatal(err)
		}
		id, err := tx.WTxID()
		if err != nil {
			t.Fatal(err)
		}
		witness = append(witness, id)
		legacy = append(legacy, tx.ID())
		body.Txs = append(body.Txs, tx)
	}
	h.TxRoot = ncrypto.ComputeMerkleRoot(witness)
	h.EvidenceHash = ComputeEvidenceRootV11(body.Evidence)
	h.LastCommitHash = ComputeLastCommitHashV11(body.LastCommit)
	var err error
	h.ExamRoot, err = body.ExamPayload.CanonicalExamRootV11(slot.Epoch, slot.FutureBlockHash)
	if err != nil {
		t.Fatal(err)
	}
	if ComputeTxRoot(body.Txs) != ncrypto.ComputeMerkleRoot(legacy) || ComputeTxRoot(body.Txs) == h.TxRoot || ComputeEvidenceRoot(body.Evidence) == h.EvidenceHash {
		t.Fatal("v10/v11 root controls failed")
	}
	if got, err := ComputeTxRootV11(body.Txs); err != nil || got != h.TxRoot {
		t.Fatalf("WTxID root: %s, %v", got, err)
	}
	for _, empty := range [][]*Tx{nil, {}} {
		if got, err := ComputeTxRootV11(empty); err != nil || got != ncrypto.ComputeMerkleRoot(nil) {
			t.Fatalf("empty root: %s, %v", got, err)
		}
	}
	if err := VerifyBodyCommitmentsV11(h, body, &slot); err != nil {
		t.Fatal(err)
	}
	outside := body
	outside.ExamPayload = nil
	if err := VerifyBodyCommitmentsV11(h, outside, nil); err != nil {
		t.Fatalf("retained ExamRoot: %v", err)
	}
	// A matching commitment says nothing about the validity of the votes.
	unchecked := body
	unchecked.LastCommit = &QuorumCertificate{}
	matched := h
	matched.LastCommitHash = ComputeLastCommitHashV11(unchecked.LastCommit)
	if err := VerifyBodyCommitmentsV11(matched, unchecked, &slot); err != nil {
		t.Fatalf("unexpected semantic check: %v", err)
	}

	reject := func(name string, header BlockHeaderV11, b BlockBodyV11, s *ExamSlotV11, underlying error) error {
		t.Helper()
		err := VerifyBodyCommitmentsV11(header, b, s)
		if !errors.Is(err, ErrInvalidBlock) || !errors.Is(err, ErrBodyCommitmentMismatch) || errors.Is(err, ErrChainCommitmentMismatch) || (underlying != nil && !errors.Is(err, underlying)) {
			t.Fatalf("%s: got %v, want body mismatch and %v", name, err, underlying)
		}
		return err
	}
	for _, count := range []uint32{1, 3} {
		bad := h
		bad.TxCount = count
		reject("count", bad, body, &slot, nil)
		b := body
		b.Evidence = nil
		if err := reject("first failure", bad, b, &slot, nil); !strings.Contains(err.Error(), "TxCount") {
			t.Fatalf("order: %v", err)
		}
	}
	b := body
	b.Txs = []*Tx{body.Txs[1], body.Txs[0]}
	reject("tx order", h, b, &slot, nil)
	b.Txs = body.Txs[:1]
	reject("deleted tx", h, b, &slot, nil)
	b.Txs = []*Tx{body.Txs[0].Clone(), body.Txs[1]}
	b.Txs[0].Signature[0] ^= 1
	reject("signature", h, b, &slot, nil)
	broken := makeSpec003RevealTx(nil)
	broken.Reveal.Brain.Name = strings.Repeat("x", 1025)
	for _, tc := range []struct {
		tx    *Tx
		cause error
	}{{nil, ErrNilTx}, {broken, ErrInvalidTxPayload}} {
		b.Txs = []*Tx{body.Txs[0], tc.tx}
		if got, err := ComputeTxRootV11(b.Txs); !errors.Is(err, tc.cause) || !got.IsZero() {
			t.Fatalf("partial root %s: %v", got, err)
		}
		reject("unencodable transaction", h, b, &slot, tc.cause)
	}
	b = body
	b.Evidence = []*EquivocationEvidence{body.Evidence[1], body.Evidence[0]}
	reject("evidence order", h, b, &slot, nil)
	b.Evidence = body.Evidence[:1]
	reject("deleted evidence", h, b, &slot, nil)
	b.Evidence = []*EquivocationEvidence{body.Evidence[0], nil}
	bad := h
	bad.EvidenceHash = ComputeEvidenceRootV11(b.Evidence)
	reject("nil evidence with matching root", bad, b, &slot, nil)
	b = body
	b.LastCommit = body.LastCommit.Clone()
	b.LastCommit.Votes = b.LastCommit.Votes[1:]
	reject("deleted vote", h, b, &slot, nil)
	b.LastCommit = nil
	reject("nil commit", h, b, &slot, nil)
	b.LastCommit = body.LastCommit.Clone()
	b.LastCommit.Votes = nil
	reject("empty votes", h, b, &slot, nil)
	reject("missing exam", h, outside, &slot, nil)
	reject("extra exam", h, body, nil, nil)
	b = body
	exam := *body.ExamPayload
	b.ExamPayload = &exam
	exam.Name = "exam-b"
	reject("exam name", h, b, &slot, nil)
	exam.Name = ""
	reject("invalid exam", h, b, &slot, ErrExamPayloadInvalid)
	other := slot
	other.Epoch++
	reject("epoch", h, body, &other, nil)
	other = slot
	other.FutureBlockHash[0] ^= 1
	reject("future hash", h, body, &other, nil)
}

func TestV11_15a_ChainCommitments(t *testing.T) {
	keys := v11LCGetSortedKeys(t, 4)
	const power = 200 * protocol.NoetsPerNOE
	const stakeHeight = 2
	bond, com := v11SWNewChain(t, keys[:3], []uint64{power, power, power}, 10, 5000)
	bond.Ledger.Mint(keys[3].Address, power)
	stake, err := NewValidatorStakeTx(keys[3], 150*protocol.NoetsPerNOE, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	initial := com.Validators.Hash()
	updated := v11LCBuildValSet(t, keys, []uint64{power, power, power, 150 * protocol.NoetsPerNOE})
	history := ncrypto.NewHistoryMMR()
	var shorter *ncrypto.HistoryMMR
	var prev BlockHeaderV11
	var genesis ncrypto.Hash
	var vPrev *ValidatorSet
	reject := func(name string, h BlockHeaderV11, m *ncrypto.HistoryMMR, c *CommitteeStateV11) error {
		t.Helper()
		err := VerifyChainCommitmentsV11(h, m, c)
		if !errors.Is(err, ErrInvalidBlock) || !errors.Is(err, ErrChainCommitmentMismatch) || errors.Is(err, ErrBodyCommitmentMismatch) {
			t.Fatalf("%s: %v", name, err)
		}
		return err
	}
	for height := uint64(0); height <= 6; height++ {
		h := BlockHeaderV11{Height: height, HistoryRoot: history.Root(), ValidatorsHash: com.Validators.Hash(), NextValidatorsHash: com.NextValidators.Hash(),
			EvidenceHash: ncrypto.ComputeMerkleRoot(nil)}
		if height > 0 {
			h.PrevHash = prev.Hash()
			h.Proposer = keys[0].Address
		}
		var body BlockBodyV11
		if height == stakeHeight {
			body.Txs = []*Tx{stake}
		}
		if height >= 2 {
			signers := keys[:3]
			if height-1 >= stakeHeight+2 {
				signers = keys
			}
			body.LastCommit = v11LCSignLastCommit(t, signers, genesis, height-1, prev.Round, h.PrevHash)
		}
		h.LastCommitHash = ComputeLastCommitHashV11(body.LastCommit)
		h.TxCount = uint32(len(body.Txs))
		h.TxRoot, err = ComputeTxRootV11(body.Txs)
		if err != nil {
			t.Fatal(err)
		}
		want, wantNext := initial, initial
		if height >= stakeHeight+1 {
			wantNext = updated.Hash()
		}
		if height >= stakeHeight+2 {
			want = updated.Hash()
		}
		if h.ValidatorsHash != want || h.NextValidatorsHash != wantNext {
			t.Fatalf("H=%d: V_H=%s, V_next=%s, want %s/%s", height, h.ValidatorsHash, h.NextValidatorsHash, want, wantNext)
		}
		if err := VerifyChainCommitmentsV11(h, history, com); err != nil {
			t.Fatalf("H=%d: %v", height, err)
		}
		if err := VerifyBodyCommitmentsV11(h, body, nil); err != nil {
			t.Fatalf("H=%d: %v", height, err)
		}
		if err := ValidateLastCommitForHeaderV11(h, prev, genesis, vPrev, body.LastCommit); err != nil {
			t.Fatalf("H=%d: %v", height, err)
		}
		badCom := com.Clone()
		badCom.Tip++
		reject("wrong tip", h, history, badCom)
		bad := h
		bad.HistoryRoot[0] ^= 1
		reject("history", bad, history, com)
		bad = h
		bad.NextValidatorsHash[0] ^= 1
		reject("next", bad, history, com)
		bad = h
		bad.ValidatorsHash[0] ^= 1
		reject("current", bad, history, com)
		if height == 0 {
			genesis = h.Hash()
			reject("nil committee", h, history, nil)
			badCom = com.Clone()
			badCom.Validators = nil
			reject("nil current", h, history, badCom)
			badCom = com.Clone()
			badCom.NextValidators = nil
			reject("nil next", h, history, badCom)
			badCom.NextValidators = updated
			if err := VerifyChainCommitmentsV11(h, history, badCom); err != nil {
				t.Fatalf("genesis must use V_0 twice: %v", err)
			}
		}
		if height == stakeHeight+1 {
			bad = h
			bad.ValidatorsHash, bad.NextValidatorsHash = h.NextValidatorsHash, h.ValidatorsHash
			reject("swapped committees", bad, history, com)
			longer := history.Clone()
			if err := longer.Append(h.Hash()); err != nil {
				t.Fatal(err)
			}
			for _, m := range []*ncrypto.HistoryMMR{nil, shorter, longer} {
				bad = h
				if m != nil {
					bad.HistoryRoot = m.Root()
				} // Isolate the count check.
				err := reject("count", bad, m, com)
				if !strings.Contains(err.Error(), "Count") || !strings.Contains(err.Error(), "Height") {
					t.Fatalf("missing count/height: %v", err)
				}
			}
		}
		vPrev = com.Validators.Clone()
		if height > 0 {
			if _, err := ExecuteBlockV11(bond, com, height, h.Proposer, body.LastCommit, nil, body.Txs); err != nil {
				t.Fatalf("execute H=%d: %v", height, err)
			}
		}
		shorter = history.Clone()
		if err := history.Append(h.Hash()); err != nil {
			t.Fatal(err)
		}
		prev = h
	}
}

func TestV11_15a_LastCommitForHeader(t *testing.T) {
	keys := v11LCGetSortedKeys(t, 3)
	vs := v11LCBuildValSet(t, keys, []uint64{100, 100, 100})
	gen := v11LCFillHash(55)
	prev := v11HeaderSample()
	prev.Round = 5
	h := BlockHeaderV11{Height: prev.Height + 1, PrevHash: prev.Hash()}
	lc := v11LCSignLastCommit(t, keys, gen, prev.Height, prev.Round, h.PrevHash)
	if err := ValidateLastCommitForHeaderV11(h, prev, gen, vs, lc); err != nil {
		t.Fatal(err)
	}
	if err := ValidateLastCommitForHeaderV11(BlockHeaderV11{}, prev, gen, nil, nil); err != nil {
		t.Fatal(err)
	}
	v11LCAssertErrSentinels(t, "genesis commit", ValidateLastCommitForHeaderV11(BlockHeaderV11{}, prev, gen, nil, lc), ErrInvalidBlock)
	low := v11LCSignLastCommit(t, keys, gen, prev.Height, prev.Round-1, h.PrevHash)
	v11LCAssertErrSentinels(t, "previous round", ValidateLastCommitForHeaderV11(h, prev, gen, vs, low), ErrInvalidBlock)
	broken := lc.Clone()
	for i := range broken.Votes {
		broken.Votes[i].Signature[0] ^= 1
	}
	if err := ValidateLastCommitForHeaderV11(h, prev, gen, vs, broken); !errors.Is(err, ErrInvalidLastCommit) || errors.Is(err, ErrChainLinkBroken) {
		t.Fatalf("signature control: %v", err)
	}
	wrongHeight := h
	wrongHeight.Height++ // Keep the hash link correct.
	v11LCAssertErrSentinels(t, "height", ValidateLastCommitForHeaderV11(wrongHeight, prev, gen, vs, broken), ErrChainLinkBroken)
	wrongHash := prev
	wrongHash.HistoryRoot[0] ^= 1
	v11LCAssertErrSentinels(t, "hash", ValidateLastCommitForHeaderV11(h, wrongHash, gen, vs, broken), ErrChainLinkBroken)
}

// TestV11_15a_ProductionCodeDoesNotReferenceV11HeaderSymbols scans every
// production file for exported package names. Resolve methods by object identity
// in ledger: Encode and Hash are also common on unrelated types. Other packages
// cannot obtain a header without first referencing a guarded package symbol.
func TestV11_15a_ProductionCodeDoesNotReferenceV11HeaderSymbols(t *testing.T) {
	fset := token.NewFileSet()
	target := filepath.Join("..", "ledger", "header_v11.go")
	src, err := parser.ParseFile(fset, target, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	names := make(map[string]bool)
	methods := make(map[string]bool)
	for _, decl := range src.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Name.IsExported() {
				if d.Recv == nil {
					names[d.Name.Name] = true
				} else {
					methods[d.Name.Name] = true
				}
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					if s.Name.IsExported() {
						names[s.Name.Name] = true
					}
				case *ast.ValueSpec:
					for _, id := range s.Names {
						if id.IsExported() {
							names[id.Name] = true
						}
					}
				}
			}
		}
	}
	if len(names) < 11 || !names["ErrBodyCommitmentMismatch"] || !names["ErrChainCommitmentMismatch"] || !methods["Hash"] || !methods["Encode"] {
		t.Fatalf("incomplete guard: %v %v", names, methods)
	}
	files := []*ast.File{src}
	err = filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if path == filepath.Join("..", "ledger", "execution_v11.go") ||
			path == filepath.Join("..", "node", "techtest_v11.go") || // T2
			path == filepath.Join("..", "p2p", "no_exam_v11.go") || // T2
			path == filepath.Join("..", "ledger", "mempool_v11.go") ||
			path == filepath.Join("..", "node", "sync_v11.go") ||
			path == filepath.Join("..", "node", "provenance_v11.go") ||
			path == filepath.Join("..", "cmd", "noegesis-verify-proof", "provenance_v11.go") ||
			path == filepath.Join("..", "ledger", "recovery_v12.go") || // D7: isolated checkpoint validation.
			path == filepath.Join("..", "p2p", "commit_v11.go") ||
			path == filepath.Join("..", "p2p", "sync_runtime_v11.go") ||
			path == filepath.Join("..", "p2p", "wal_v11.go") ||
			path == filepath.Join("..", "p2p", "validator_v11.go") ||
			path == filepath.Join("..", "p2p", "solo_v11.go") ||
			path == target || path == filepath.Join("..", "p2p", "packing_v11.go") || path == filepath.Join("..", "node", "genesis_block_v11.go") || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && names[id.Name] {
				t.Errorf("%s references %s", fset.Position(id.Pos()), id.Name)
			}
			return true
		})
		if filepath.Dir(path) == filepath.Dir(target) {
			match, err := build.Default.MatchFile(".", d.Name())
			if err != nil {
				return err
			}
			if match {
				files = append(files, f)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	imp, err := getSharedImporter(fset)
	if err != nil {
		t.Fatal(err)
	}
	info := &types.Info{Uses: make(map[*ast.Ident]types.Object)}
	cfg := types.Config{Importer: imp}
	if _, err := cfg.Check("github.com/noegesis/noegesis/ledger", fset, files, info); err != nil {
		t.Fatal(err)
	}
	for id, obj := range info.Uses {
		if methods[id.Name] && fset.Position(obj.Pos()).Filename == target && fset.Position(id.Pos()).Filename != target {
			t.Errorf("%s references BlockHeaderV11.%s", fset.Position(id.Pos()), id.Name)
		}
	}
}
