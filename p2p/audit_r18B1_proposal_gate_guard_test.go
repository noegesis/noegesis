package p2p

import (
	"testing"

	"github.com/noegesis/noegesis/ledger"
)

// Receive-side guard that #79 lacks: a Byzantine proposer does not run
// CheckProducedBlockSize, so processProposalMsg itself must refuse a body that
// fits the sync frame but not the proposal budget. Removing or widening the
// limit in processProposalMsg must turn this red.
func TestAuditR18B1_ReceivedProposalGate(t *testing.T) {
	w := r15BuildWorld(t)
	for _, over := range []int{0, 1} {
		v := NewPeerNode("v", w.newChain())
		v.DisableAutoTimers, v.DisablePBTSClock = true, true
		for _, b := range w.blocks[:5] {
			if err := v.Chain.ApplyBlock(b); err != nil {
				t.Fatal(err)
			}
		}
		v.EnsureBFTHeight(6)
		b := w.blocks[5].Clone()
		b.QC = nil
		r18PadTo(t, b, ProposalBlockLimit(v.Chain.ValidatorCount())+over)
		if n, err := CheckEncodedBlockSize(b); err != nil {
			t.Fatalf("fixture must pass the sync gate: %d %v", n, err)
		}
		pk := w.keys[b.Header.Proposer]
		sp, err := ledger.SignProposal(pk, w.gen.GenesisHash(), 6, 0, -1, b.Hash())
		if err != nil {
			t.Fatal(err)
		}
		wb, _ := toWireBlock(b)
		pts := v.processProposalMsg(nil, &ProposalMsg{Height: 6, Round: 0, ValidRound: -1, Block: wb, Proposer: pk.Address, ProposerPubKey: pk.PublicKeyBytes(), ProposerSig: sp})
		v.bftMu.Lock()
		stored := v.bft.proposalsByHR[hrKey{Height: 6, Round: 0}] != nil
		v.bftMu.Unlock()
		if want := over == 0; stored != want || (pts == 50) == want {
			t.Errorf("limit%+d: stored=%v penalty=%d", over, stored, pts)
		}
		_ = v.Close()
	}
}
