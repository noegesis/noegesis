package p2p

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

// r18PadTo matches the helper in r18repro/B1/p2p/audit_r18B1_gate_test.go so
// audit_r18B1_proposal_gate_guard_test.go stays verbatim.
func r18PadTo(t *testing.T, b *ledger.Block, want int) {
	t.Helper()
	b.ExamPayload.Name = strings.Repeat("x", 1<<20)
	raw, err := EncodeBlock(b)
	if err != nil {
		t.Fatal(err)
	}
	b.ExamPayload.Name = strings.Repeat("x", want-len(raw)+(1<<20))
	raw, _ = EncodeBlock(b)
	if len(raw) != want {
		t.Fatalf("pad got %d want %d", len(raw), want)
	}
}

// TestR18_EncodeBlockFixedVectorByteLen pins the exact gob-encoded length of a
// fixed block vector after p2p/wire.go init() primes gob type IDs, catching any
// future struct/Go-version type-ID drift that would change measured block sizes.
func TestR18_EncodeBlockFixedVectorByteLen(t *testing.T) {
	tx := &ledger.Tx{Type: ledger.TxTransfer, SenderPubKey: make([]byte, 8)}
	raw, err := EncodeBlock(&ledger.Block{
		Txs:            []*ledger.Tx{tx},
		ProposerPubKey: make([]byte, ncrypto.PublicKeySize),
	})
	if err != nil {
		t.Fatal(err)
	}
	const wantEncodedLen = 3970
	if len(raw) != wantEncodedLen {
		t.Fatalf("EncodeBlock(fixedVector) len = %d, want %d (gob type IDs or WireBlock schema drifted)", len(raw), wantEncodedLen)
	}
}

// TestR18_ReemittedProposalSizeGuard guards the re-emitted WAL proposal size
// check in ProposeBFTBlockOverP2PForRound (p2p/bft_consensus.go). If a legacy
// or pre-existing WAL record for (h,r) contains an oversized proposal body that
// exceeds ProposalBlockLimit while the freshly built candidate passes the
// pre-sign check, ProposeBFTBlockOverP2PForRound must still reject the
// re-emitted proposal with ErrBlockEncodedTooLarge.
func TestR18_ReemittedProposalSizeGuard(t *testing.T) {
	w := r15BuildWorld(t)
	candOversized := w.blocks[5].Clone()
	candOversized.QC = nil
	limit := ProposalBlockLimit(4)
	r18PadTo(t, candOversized, limit+1)
	if _, err := CheckEncodedBlockSize(candOversized); err != nil {
		t.Fatalf("fixture must fit sync limit so WAL accepts it: %v", err)
	}

	proposerKey := w.keys[candOversized.Header.Proposer]
	if proposerKey == nil {
		t.Fatal("missing proposer key")
	}

	c := w.newChain()
	for _, b := range w.blocks[:5] {
		if err := c.ApplyBlock(b); err != nil {
			t.Fatal(err)
		}
	}
	walPath := filepath.Join(t.TempDir(), "priv_validator_state.json")
	p := NewPeerNode("reemit-proposer", c)
	defer p.Close()
	p.DisableAutoTimers = true
	p.DisablePBTSClock = true
	p.SetValidatorKey(proposerKey)
	// Supply a normal small exam payload so the fresh candidate passes the
	// pre-sign CheckProducedBlockSize guard, and only SignAndPersistProposal
	// re-emits the previously persisted oversized block (same Header except
	// TimestampUnix, since ExamPayload.Name is uncommitted in v10).
	smallExam := w.blocks[5].ExamPayload.Clone()
	p.BuildExamPayload = func(uint64, int64, ncrypto.Hash) (*ledger.BlockExamPayload, error) {
		return smallExam.Clone(), nil
	}
	if err := p.InitSignStatePath(walPath, 0); err != nil {
		t.Fatalf("InitSignStatePath: %v", err)
	}
	// Persist the oversized legacy proposal for (h=6, r=0, vr=-1) in the WAL
	// before invoking ProposeBFTBlockOverP2PForRound.
	if _, _, err := p.bft.signState.SignAndPersistProposal(proposerKey, w.gen.GenesisHash(), 0, -1, candOversized); err != nil {
		t.Fatalf("persist oversized proposal: %v", err)
	}

	_, err := p.ProposeBFTBlockOverP2PForRound(0, candOversized.Header.TimestampUnix+1, 2*time.Second)
	if !errors.Is(err, ErrBlockEncodedTooLarge) {
		t.Fatalf("expected ErrBlockEncodedTooLarge when WAL re-emits oversized proposal, got: %v", err)
	}
}
