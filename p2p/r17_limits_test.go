package p2p

import (
	"bytes"
	"errors"
	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"io"
	"path/filepath"
	"strings"
	"testing"
)

func TestR17FullCommitteeFitsBothFrames(t *testing.T) {
	for _, count := range []int{4, 256, 1000} {
		limit := ProposalBlockLimit(count)
		w := r15BuildWorld(t)
		b := w.blocks[5].Clone()
		b.QC = nil
		b.ExamPayload.Name = strings.Repeat("x", 1<<20)
		raw, err := EncodeBlock(b)
		if err != nil {
			t.Fatal(err)
		}
		b.ExamPayload.Name = strings.Repeat("x", limit-len(raw)+(1<<20))
		if n, err := checkBlockLimit(b, limit); err != nil || n != limit {
			t.Fatalf("body %d limit %d: %v", n, limit, err)
		}
		if err := CheckProducedBlockSize(b, count); err != nil {
			t.Fatal(err)
		}
		b.ExamPayload.Name += "x"
		if err := CheckProducedBlockSize(b, count); !errors.Is(err, ErrBlockEncodedTooLarge) {
			t.Fatal("accepted limit+1")
		}
		b.ExamPayload.Name = b.ExamPayload.Name[:len(b.ExamPayload.Name)-1]
		// Maximal encoded address bytes, full-length signatures, one vote per slot.
		votes := make([]ledger.CommitVote, count)
		for i := range votes {
			for j := range votes[i].ValidatorAddr {
				votes[i].ValidatorAddr[j] = 255
			}
			votes[i].ValidatorAddr[0] = byte(128 + i%128)
			votes[i].ValidatorAddr[1] = byte(128 + i/128)
			votes[i].Signature = bytes.Repeat([]byte{255}, ncrypto.SignatureSize)
		}
		wb, err := toWireBlock(b)
		if err != nil {
			t.Fatal(err)
		}
		pm := ProposalMsg{Height: 6, Round: 1, ValidRound: 0, Block: wb, POLPrevotes: votes, Proposer: b.Header.Proposer, ProposerPubKey: b.ProposerPubKey, ProposerSig: b.ProposerSig}
		if err := writeFrame(io.Discard, MsgProposal, pm); err != nil {
			t.Fatal(count, err)
		}
		b.QC = &ledger.QuorumCertificate{Height: 6, Round: 1, BlockHash: b.Hash(), Votes: votes}
		n, err := CheckEncodedBlockSize(b)
		if err != nil {
			t.Fatal(count, err)
		}
		wb, err = toWireBlock(b)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeFrame(io.Discard, MsgBlock, wb); err != nil {
			t.Fatal(count, err)
		}
		t.Logf("validators=%d body=%d committed=%d", count, limit, n)
	}
}

func TestR17LegacyProposalWALIgnoresFramePolicy(t *testing.T) {
	w := r15BuildWorld(t)
	b := w.blocks[5].Clone()
	b.QC = nil
	genesis := w.gen.GenesisHash()
	path := filepath.Join(t.TempDir(), "sign.json")
	store, err := InitSignStateStore(path, genesis, 0)
	if err != nil {
		t.Fatal(err)
	}
	b.ExamPayload.Name = strings.Repeat("x", MaxFrameBytes-16000)
	raw, err := EncodeBlock(b)
	if err != nil || len(raw) <= 15<<20 || len(raw) > MaxFrameBytes || len(raw) <= ProposalBlockLimit(4) {
		t.Fatalf("legacy fixture %d: %v", len(raw), err)
	}
	if _, _, err := store.SignAndPersistProposal(w.keys[b.Header.Proposer], genesis, b.Header.Round, -1, b); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenSignStateStore(path, genesis)
	if err != nil || reopened.State().LastHeight != 6 {
		t.Fatalf("reopen: %v", err)
	}
	// Even records larger than a current sync frame are not corrupt by size.
	b.ExamPayload.Name += strings.Repeat("x", 32000)
	if err := validateWALBlockStateless("locked", b); err != nil {
		t.Fatal(err)
	}
	b.ProposerSig[0] ^= 1
	if err := validateWALBlockStateless("locked", b); !errors.Is(err, ErrSignStateCorrupt) {
		t.Fatal("signature validation skipped")
	}
}
