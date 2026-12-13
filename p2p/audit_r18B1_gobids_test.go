package p2p

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

// EncodeBlock's length depends on which gob types the PROCESS touched first.
// Two honest nodes therefore measure the same proposal differently around
// ProposalBlockLimit.
func TestAuditR18B1_EncodedSizeDependsOnProcessHistory(t *testing.T) {
	mode := os.Getenv("R18B1_GOB")
	if mode != "" {
		msgs := []any{HelloMsg{}, GetPeersMsg{}, PeersMsg{}, GetBlocksMsg{}, ManifestMsg{}, GetChunksMsg{}, ChunksMsg{}, GetExamBundleMsg{}, NewRoundStepMsg{}, BFTVoteMsg{}, EvidenceMsg{}, ExamBundleMsg{}, TxMsg{}, ProposalMsg{}}
		tx := &ledger.Tx{Type: ledger.TxTransfer, SenderPubKey: make([]byte, 8)}
		switch mode {
		case "block-first":
		case "follower": // handshake, sync
			for _, m := range msgs[:4] {
				_ = writeFrame(io.Discard, MsgHello, m)
			}
		case "busy":
			for _, m := range msgs {
				_ = writeFrame(io.Discard, MsgHello, m)
			}
		case "real-fresh-validator": // real handshake, votes, proposals, commits
			w := r17World(t, false)
			w.advance(t, 1, 5)
		case "real-restarted-validator": // DiskStore.LoadBlocks decodes blocks first
			raw, _ := EncodeBlock(&ledger.Block{Txs: []*ledger.Tx{tx}})
			_, _ = DecodeBlock(raw)
			w := r17World(t, false)
			w.advance(t, 1, 5)
		case "tx-first":
			_, _ = EncodeTx(tx)
		case "busy-ledgerblock": // the missedBlocks path sends a raw *ledger.Block
			for _, m := range msgs {
				_ = writeFrame(io.Discard, MsgHello, m)
			}
			_ = writeFrame(io.Discard, MsgBlock, &ledger.Block{Txs: []*ledger.Tx{tx}})
		case "ledgerblock-first":
			_ = writeFrame(io.Discard, MsgBlock, &ledger.Block{Txs: []*ledger.Tx{tx}})
			for _, m := range msgs[:13] {
				_ = writeFrame(io.Discard, MsgHello, m)
			}
		}
		raw, err := EncodeBlock(&ledger.Block{Txs: []*ledger.Tx{tx}, ProposerPubKey: make([]byte, ncrypto.PublicKeySize)})
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("SIZE %d\n", len(raw))
		return
	}
	sizes := map[string]bool{}
	for _, m := range []string{"block-first", "follower", "tx-first", "busy", "busy-ledgerblock", "ledgerblock-first", "real-fresh-validator", "real-restarted-validator"} {
		c := exec.Command(os.Args[0], "-test.run", "^TestAuditR18B1_EncodedSizeDependsOnProcessHistory$", "-test.count=1")
		c.Env = append(os.Environ(), "R18B1_GOB="+m)
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatal(err, string(out))
		}
		for _, l := range strings.Split(string(out), "\n") {
			if strings.HasPrefix(l, "SIZE") {
				t.Logf("%-18s %s", m, l)
				sizes[l] = true
			}
		}
	}
	if len(sizes) > 1 {
		t.Errorf("same block measures differently across honest processes: %v", sizes)
	}
}
