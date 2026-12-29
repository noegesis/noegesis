package node

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	c "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
)

func techGenesis(t *testing.T, keys []*c.KeyPair, ts int64) []byte {
	t.Helper()
	const anchor = v11TestStructuredAnchor
	var entries []GenesisValidatorTx
	for _, key := range keys {
		entry, err := MakeGenesisValidatorTxV11(NetworkTechtest, anchor, ts, 250*protocol.NoetsPerNOE, key)
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, entry)
	}
	build := func() []byte {
		b, err := BuildNetworkGenesisV11(NetworkTechtest, anchor, ts, entries)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	raw := build()
	slices.Reverse(entries)
	if !bytes.Equal(raw, build()) {
		t.Fatal("operator order changed genesis")
	}
	return raw
}

func TestTechtestNetwork(t *testing.T) {
	p, ok := protocol.PolicyForNetwork(protocol.TechTestnetID)
	s := protocol.TechTestnetSunsetPolicyParams()
	if !ok || protocol.ValidatePolicyV3(p, s) != nil || protocol.PolicyHashV3(p, s).Hex() != "662359961253eea214f30c53cacd078efaf96d186cbf81071a2998cd2d294e64" || p.ExamParamSetHash.Hex() != "09db5b6a97136e042a195eaa7b35adf135561e6941eb0e62948a91c60da8e275" {
		t.Fatal("policy golden")
	}
	if _, err := ResolveNetwork(NetworkTechtest); err == nil {
		t.Fatal("legacy registry")
	}
	keys := v11GenTestKeysParallel(t, "tech", 4)
	raw := techGenesis(t, keys, 1700000000)
	spec, err := VerifyNetworkGenesisV11(raw, protocol.TechTestnetID)
	if err != nil || spec.Network != NetworkTestnet || !spec.ZeroPremine {
		t.Fatal("technical genesis", err)
	}
	for _, id := range []string{"noegesis-testnet-1", "noegesis-devnet-1", "noegesis-mainnet-1"} {
		if _, err := VerifyNetworkGenesisV11(raw, id); err == nil {
			t.Fatal("wrong network accepted", id)
		}
	}
	ordinary, _ := syncGenesisV11(t, keys[0], 0)
	if _, err := VerifyNetworkGenesisV11(ordinary, protocol.TechTestnetID); err == nil {
		t.Fatal("ordinary genesis accepted")
	}
	open := func(id string, g []byte) *SyncNodeV11 {
		n, err := OpenSyncNodeV11(t.TempDir(), id, g)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { n.Close() })
		if err := n.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// Both ends send Hello concurrently. The first to reject closes the socket,
	// so the other end can see EOF instead of a second mismatch. Use fresh
	// peers for each direction so no counter can refer to a previous dial.
	for _, reverse := range []bool{false, true} {
		a, b := open(protocol.TechTestnetID, raw), open("noegesis-testnet-1", ordinary)
		if reverse {
			a, b = b, a
		}
		if err := a.Connect(b.Addr()); err != nil {
			t.Fatal(err)
		}
		rejected := func() bool { return a.peer.RejectedPeers()+b.peer.RejectedPeers() > 0 }
		deadline := time.Now().Add(10 * time.Second)
		for !rejected() && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if !rejected() || a.peer.PeerCount() != 0 || b.peer.PeerCount() != 0 {
			t.Fatal("cross-network handshake", reverse, a.peer.RejectedPeers(), b.peer.RejectedPeers())
		}
	}
}

func TestTechtestFeeds(t *testing.T) {
	slot := ledger.ExamSlotV11{TechTestnet: true, Epoch: 1, FutureBlockHash: c.Hash{1}}
	for _, feeds := range []map[string]string{nil, {"unknown": "https://example.org"}, {"github": "file:///bad"}} {
		if _, err := collectTechExam(t.Context(), feeds, slot, 10); !errors.Is(err, ErrRealityFeedsRequired) {
			t.Fatal(err)
		}
	}
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		if r.URL.Path == "/down" {
			w.WriteHeader(503)
			return
		}
		fmt.Fprintf(w, "<feed><entry><id>%s</id><published>2026-01-01T00:00:00Z</published><summary>%s</summary></entry></feed>", r.URL.Path, strings.Repeat(r.URL.Path, 1024))
	}))
	defer server.Close()
	feeds := map[string]string{"wikipedia": server.URL + "/a", "github": server.URL + "/b"}
	if _, err := collectTechExam(t.Context(), feeds, slot, 1767225600); !errors.Is(err, miner.ErrInsufficientSources) {
		t.Fatal("equal cutoff", err)
	}
	exam, err := collectTechExam(t.Context(), feeds, slot, 1767225599)
	if err != nil || len(exam.FullTokens) != 1536 || len(exam.CanaryTokens) != 192 {
		t.Fatal(err)
	}
	feeds["github"] = server.URL + "/down"
	if _, err := collectTechExam(t.Context(), feeds, slot, 10); !errors.Is(err, miner.ErrInsufficientSources) || attempts.Load() != 6 {
		t.Fatal(err, attempts.Load())
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := collectTechExam(ctx, feeds, slot, 10); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled fetch became a report", err)
	}
}

func TestTechtestSettlementRestart(t *testing.T) {
	keys := v11GenTestKeysParallel(t, "settle-tech", 4)
	raw := techGenesis(t, keys, 1700000000)
	_, a, err := LoadNetworkGenesisV11(raw, protocol.TechTestnetID)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	store := &certifiedHistoryV11{dir: filepath.Join(dir, "blocks-v11")}
	if _, err := store.restore(a); err != nil {
		t.Fatal(err)
	}
	exam := &ledger.BlockExamPayload{Name: "fixture", CanaryTokens: make([]uint32, 192), FullTokens: make([]uint32, 1536)}
	commit, reveal, _ := liveTransactionsV11(t, a, exam)
	key := v11GenTestKey(t, "bootstrap-miner")
	var qc *ledger.QuorumCertificate
	var before *ledger.ExecutionStateV11
	var pool *ledger.MempoolV11
	var pending *ledger.Tx
	var locked c.Hash
	const fee = 100
	bond := a.Epoch.Policy().MinBondNoets
	for h := uint64(1); h <= 1080; h++ {
		prev := a.TipHeader()
		leader, err := a.State.Committee.Validators.ProposerForRound(h, 0, prev.Hash())
		if err != nil {
			t.Fatal(err)
		}
		k := keys[slices.IndexFunc(keys, func(k *c.KeyPair) bool { return k.Address == leader.Address })]
		body := ledger.BlockBodyV11{LastCommit: qc}
		ts := prev.TimestampUnix + 10
		switch h {
		case 1:
			body.Txs = []*ledger.Tx{commit}
		case 217:
			body.ExamPayload = exam
		case 218:
			body.Txs = []*ledger.Tx{reveal}
		case 361:
			before = a
			sc, err := c.SignCommitment(key, a.Epoch.Policy().Tier.TierID, 2, bond, c.Hash{7})
			if err != nil {
				t.Fatal(err)
			}
			tx, err := ledger.NewCommitTx(key, sc, fee, 2)
			if err != nil {
				t.Fatal(err)
			}
			body.Txs = []*ledger.Tx{tx}
		case 577:
			// The reveal window has just opened. The pool cannot know yet
			// whether a normal exam or a certificate will be committed.
			r := reveal.Reveal
			signed, err := protocol.SignRevealV11(key, r.Tier, 2, r.Brain, r.Nonce,
				r.ClaimedCanaryLoss, r.ClaimedFullLoss, r.ClaimedTraceRoot, r.ClaimedSteps)
			if err != nil {
				t.Fatal(err)
			}
			pending, err = ledger.NewRevealTx(key, signed, ledger.DefaultMinMempoolFeeNoets, 3)
			if err != nil {
				t.Fatal(err)
			}
			pool = ledger.NewMempoolV11(a)
			if _, added, err := pool.Submit(pending); err != nil || !added || pool.PendingCount() != 1 {
				t.Fatal("pending before decision", err)
			}
			msg, ok := a.NoExamStatementV11()
			if !ok || binary.BigEndian.Uint64(msg[80:]) != 1700005040 {
				t.Fatal("cutoff")
			}
			cert := binary.BigEndian.AppendUint32(msg[:], 3)
			for _, v := range keys[:3] {
				report, err := msg.SignReport(v)
				if err != nil {
					t.Fatal(err)
				}
				cert = append(cert, report[len(msg):]...)
			}
			for _, bad := range []ledger.BlockBodyV11{{LastCommit: qc}, {LastCommit: qc, ExamPayload: exam, NoExamCertificate: cert}, {LastCommit: qc, ExamPayload: &ledger.BlockExamPayload{Name: "short", CanaryTokens: []uint32{1, 2}, FullTokens: []uint32{1, 2}}}} {
				if _, err := a.BuildProposalHeaderV11(k.Address, 0, ts, bad); err == nil {
					t.Fatal("invalid branch")
				}
			}
			body.NoExamCertificate = cert
			locked, err = ledger.NoExamRootV11(cert)
			if err != nil {
				t.Fatal(err)
			}
		case 937:
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprintf(w, "<feed><entry><id>%s</id><published>2024-01-01T00:00:00Z</published><summary>%s</summary></entry></feed>", r.URL.Path, strings.Repeat(r.URL.Path, 1024))
			}))
			body.ExamPayload, err = collectTechExam(t.Context(), map[string]string{"wikipedia": server.URL + "/a", "github": server.URL + "/b"}, *a.NextExamSlot(), a.CommitTimestamp())
			server.Close()
			if err != nil {
				t.Fatal(err)
			}
		}
		if h == 577 || h == 650 {
			for _, kind := range []ledger.TxType{ledger.TxReveal, ledger.TxChallenge} {
				if h == 650 {
					if _, _, err := ledger.NewMempoolV11(a).Submit(&ledger.Tx{Type: kind}); !errors.Is(err, ledger.ErrInvalidTxPayload) {
						t.Fatal("admitted after certificate", kind, err)
					}
				}
				trial := body
				trial.Txs = []*ledger.Tx{{Type: kind}}
				if _, err := a.BuildProposalHeaderV11(k.Address, 0, ts, trial); !errors.Is(err, ledger.ErrInvalidTxPayload) || a.TipHeader() != prev {
					t.Fatal("forbidden transaction", err)
				}
			}
		}
		header, err := a.BuildProposalHeaderV11(k.Address, 0, ts, body)
		if err != nil {
			t.Fatal(h, err)
		}
		if h >= 577 && h <= 720 && (header.ExamRoot != locked || locked.IsZero()) {
			t.Fatal("decision root lost")
		}
		if h == 721 && !header.ExamRoot.IsZero() {
			t.Fatal("root not cleared")
		}
		sig, err := k.SignDeterministic(ledger.ContextBlock, header.Encode())
		if err != nil {
			t.Fatal(err)
		}
		var votes []ledger.CommitVote
		for _, v := range keys[:3] {
			vote, err := ledger.SignBFTVote(v, a.GenesisHash(), h, 0, ledger.VoteTypeCommit, header.Hash())
			if err != nil {
				t.Fatal(err)
			}
			votes = append(votes, vote)
		}
		qc, err = ledger.NewLastCommitV11(h, 0, header.Hash(), votes)
		if err != nil {
			t.Fatal(err)
		}
		frame, err := p2p.EncodeCertifiedV11(header, body, k.PublicKeyBytes(), sig, qc)
		if err != nil {
			t.Fatal(err)
		}
		a, err = p2p.ReplayCertifiedV11(a, frame)
		if err != nil {
			t.Fatal(h, err)
		}
		if err := store.SaveCertifiedV11(h, frame); err != nil {
			t.Fatal(err)
		}
		if h == 577 {
			pool.Advance(a)
			if _, _, err := pool.Submit(pending); !errors.Is(err, ledger.ErrInvalidTxPayload) || pool.PendingCount() != 0 {
				t.Fatal("pending after decision", err)
			}
		}
		l := a.State.Bonding.Ledger
		if h >= 361 && h < 720 && l.LockedBondOf(key.Address) != bond {
			t.Fatal("premature refund", h)
		}
		if h == 720 {
			old := before.State.Bonding.Ledger
			if old.TotalMinted() == 0 || l.TotalMinted() != old.TotalMinted() || l.TotalBurned() != old.TotalBurned()+fee*ledger.FeeBurnBps/10000 || l.BalanceOf(key.Address)+fee != old.BalanceOf(key.Address) || l.LockedBondOf(key.Address) != 0 || a.FinalizedWinner() != nil || a.State.BaselineWeightRoot != before.State.BaselineWeightRoot || a.State.BaselineArchHash != before.State.BaselineArchHash {
				t.Fatal("settlement", l.TotalMinted(), l.TotalBurned(), l.BalanceOf(key.Address), old.BalanceOf(key.Address))
			}
		}
		if h == 577 || h == 1080 {
			n, err := OpenSyncNodeV11(dir, protocol.TechTestnetID, raw)
			if err != nil {
				t.Fatal(h, err)
			}
			got, err := n.peer.AccountStatusV11(key.Address)
			if err != nil || got.Tip != a.TipHeader() || got.Liquid != l.BalanceOf(key.Address) || got.Locked != l.LockedBondOf(key.Address) {
				t.Fatal("replay", h, err)
			}
			if err := n.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
}
