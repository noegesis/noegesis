//go:build !race

// The two full-mesh 16 MiB integration fixtures have real transport deadlines.
// Unix CI runs them separately in make test-race before the instrumented suite.
// Windows CI also isolates them from other test packages. The producer guard, frame bounds,
// WAL replay and local packing tests also run under the race detector.
package p2p

import (
	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
	"strings"
	"testing"
	"time"
)

// A proposal near its body limit must still sync with the actual QC.
func TestAuditR17B1_CommittedNearLimitBlockIsRefusedBySyncForever(t *testing.T) {
	w := r17World(t, false)
	w.advance(t, 1, 5)
	evil := w.proposer(t, 6)
	evil.BuildExamPayload = func(ep uint64, ts int64, bh ncrypto.Hash) (*ledger.BlockExamPayload, error) {
		p, _ := makeDeterministicExamPayload(ep, ts, bh)
		p.Name = strings.Repeat("a", 1<<20)
		var kp *ncrypto.KeyPair
		for i, n := range w.nodes {
			if n == evil {
				kp = w.keys[i]
			}
		}
		evil.chainMu.RLock()
		c, _, err := evil.Chain.BuildCandidateBlockForRoundWithExamReport(kp, 0, 1770000006, p)
		evil.chainMu.RUnlock()
		if err != nil {
			return nil, err
		}
		raw, err := EncodeBlock(c)
		if err != nil {
			return nil, err
		}
		p.Name = strings.Repeat("a", ProposalBlockLimit(4)-(len(raw)-1<<20)-64)
		return p, nil
	}
	w.advance(t, 6, 6)
	var honest *PeerNode
	for _, n := range w.nodes {
		n.chainMu.RLock()
		b, _ := n.Chain.BlockAt(6)
		n.chainMu.RUnlock()
		raw, err := EncodeBlock(b)
		if err != nil {
			t.Fatal(err)
		}
		nq := b.Clone()
		nq.QC = nil
		rawNoQC, _ := EncodeBlock(nq)
		t.Logf("%s committed h=6 body=%d body+QC=%d gate=%d frame=%d votes=%d", n.ID, len(rawNoQC), len(raw), MaxEncodedBlockBytes, MaxFrameBytes, len(b.QC.Votes))
		if len(rawNoQC) < ProposalBlockLimit(4)-256 || len(rawNoQC) > ProposalBlockLimit(4) || len(raw)+1 > MaxFrameBytes {
			t.Fatalf("unexpected body/QC sizes %d/%d", len(rawNoQC), len(raw))
		}
		if n != evil {
			honest = n
		}
	}
	for _, n := range w.nodes {
		m, b := r15Scores(n)
		t.Logf("%s after h=6: peers=%d rejected=%d maxPeerScore=%d bannedIPs=%d", n.ID, n.PeerCount(), n.RejectedBlocks(), m, b)
		if m > 0 || b > 0 {
			t.Errorf("%s penalized honest validators for gossiping the committed block", n.ID)
		}
	}
	if _, err := w.proposer(t, 7).ProposeBFTBlockOverP2P(1770000007, 15*time.Second); err != nil {
		t.Errorf("h=7 after near-limit commit: %v", err)
	}

	s := NewPeerNode("r17-late", w.mk())
	s.DisableAutoTimers = true
	if err := s.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, n := range w.nodes {
		_ = s.Connect(n.Addr())
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) && s.Height() < 6 {
		for _, pc := range s.connectedPeers(nil) {
			_ = pc.send(MsgGetBlocks, GetBlocksMsg{FromHeight: s.Height() + 1})
		}
		time.Sleep(300 * time.Millisecond)
	}
	max, banned := r15Scores(s)
	t.Logf("late node h=%d rejected=%d maxPeerScore=%d bannedIPs=%d rejectedPeers=%d (honest e.g. %s)", s.Height(), s.RejectedBlocks(), max, banned, s.RejectedPeers(), honest.ID)
	if s.Height() < 6 {
		t.Errorf("SYNC BRICK: +2/3-committed height 6 refused by honest syncing node; stuck at %d", s.Height())
	}
	if max > 0 || banned > 0 {
		t.Errorf("honest servers of a committed block penalized: score=%d banned=%d", max, banned)
	}
}

// StateRegs is outside the v10 estimate. Confirm progress and drainage.
func TestAuditR17B1_ProducerLivelockFromUncountedRevealBytes(t *testing.T) {
	// ~16.8 MB block: above the old wire frame too (pre-existing halt on main).
	t.Run("above-frame", func(t *testing.T) { r17Livelock(t, 4*1024*1024-4096) })
	// ~16.0 MB block: fits MaxFrameBytes, so main commits it; only the 15 MiB check stalls.
	t.Run("between-15MiB-and-frame", func(t *testing.T) { r17Livelock(t, 3_990_000) })
}

func r17Livelock(t *testing.T, stateBytes int) {
	w := r17World(t, true)
	tier := w.pol.Tier.TierID
	const fee = ledger.DefaultMinMempoolFeeNoets
	submitAll := func(tx *ledger.Tx, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range w.nodes {
			n.chainMu.Lock()
			err := n.Chain.SubmitTx(tx)
			n.chainMu.Unlock()
			if err != nil {
				t.Fatalf("submit %v: %v", tx.Type, err)
			}
		}
	}
	brain := testfixtures.NewBigramBrain()
	brain.Program.StateRegs = make([]uint16, stateBytes/2)
	nonce := ncrypto.DomainHash("r17", []byte("n"))
	for _, u := range w.users {
		com := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{MinerAddr: u.Address, Tier: tier, Epoch: 1, ArchHash: brain.ArchHash(), WeightRoot: brain.WeightRoot(), Nonce: nonce})
		sc, err := ncrypto.SignCommitment(u, tier, 1, w.pol.MinBondNoets, com)
		if err != nil {
			t.Fatal(err)
		}
		submitAll(ledger.NewCommitTx(u, sc, fee, 0))
	}
	w.advance(t, 1, 6)
	var est uint64
	for _, u := range w.users {
		rev, err := protocol.SignReveal(u, tier, 1, brain, nonce, 0, 0, ncrypto.Hash{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := ledger.NewRevealTx(u, rev, fee, 1)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := EncodeTx(tx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeTx(raw); err != nil {
			t.Fatalf("not wire-admissible: %v", err)
		}
		est += ledger.EstimateTxBytesV10(tx)
		t.Logf("reveal est=%d real=%d", ledger.EstimateTxBytesV10(tx), len(raw))
		submitAll(tx, nil)
	}
	if est >= ledger.MaxBlockTxBytes {
		t.Fatalf("fixture already exceeds the v10 budget: %d", est)
	}
	// Require first-round progress on every validator before starting height 8.
	w.advance(t, 7, 7)
	w.advance(t, 8, 8)
	for _, n := range w.nodes {
		n.chainMu.RLock()
		a, _ := n.Chain.BlockAt(7)
		b, _ := n.Chain.BlockAt(8)
		pending := n.Chain.PendingMempoolCount()
		n.chainMu.RUnlock()
		t.Logf("%s h7=%d h8=%d pending=%d", n.ID, len(a.Txs), len(b.Txs), pending)
		if pending != 0 || len(a.Txs) == 0 || len(a.Txs)+len(b.Txs) != 4 || (stateBytes > 4_000_000 && len(b.Txs) == 0) {
			t.Fatalf("h7=%d h8=%d pending=%d", len(a.Txs), len(b.Txs), pending)
		}
	}
}
