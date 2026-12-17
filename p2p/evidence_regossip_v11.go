package p2p

import (
	"github.com/noegesis/noegesis/ledger"
)

// EvidenceRegossipIntervalBlocks is the local-policy block-height cadence for
// periodic Wire v11 evidence re-gossip over MsgEvidence (SPEC-003 §3.6,
// docs/WIRE-V11-PLAN.md item 05b). This constant is strictly local node policy
// and does not affect block validity, wire encoding, or state roots.
const EvidenceRegossipIntervalBlocks uint64 = 10

// SelectEvidenceForRegossipV11 is a pure height-triggered selector returning
// deep copies of all pending v11 evidence entries (in canonical Height, Offender
// order) when committedHeight is a positive multiple of
// EvidenceRegossipIntervalBlocks, and nil at all other heights (including 0).
//
// Test-only until Wire v11 cutover (docs/WIRE-V11-PLAN.md item 05b / item 22).
func SelectEvidenceForRegossipV11(committedHeight uint64, pool *ledger.EvidencePoolV11) []*ledger.EquivocationEvidence {
	if committedHeight == 0 || committedHeight%EvidenceRegossipIntervalBlocks != 0 || pool == nil {
		return nil
	}
	return pool.PendingEvidence()
}

func (p *PeerNode) isClosedForRegossipV11() bool {
	if p == nil {
		return true
	}
	select {
	case <-p.closed:
		return true
	default:
		return false
	}
}

// RegossipEvidenceAtHeightV11 broadcasts every pending evidence selected by
// SelectEvidenceForRegossipV11 over MsgEvidence, returning the number of
// evidence items broadcast. Respects graceful shutdown (#119): once SignalClose
// or Close has closed p.closed, it performs zero broadcasts and returns 0.
//
// Height-triggered with no background timer; test-only until Wire v11 cutover
// (docs/WIRE-V11-PLAN.md item 05b / item 22).
func (p *PeerNode) RegossipEvidenceAtHeightV11(committedHeight uint64, pool *ledger.EvidencePoolV11) int {
	if p.isClosedForRegossipV11() {
		return 0
	}
	evs := SelectEvidenceForRegossipV11(committedHeight, pool)
	if len(evs) == 0 {
		return 0
	}
	sent := 0
	for _, ev := range evs {
		if p.isClosedForRegossipV11() {
			break
		}
		p.BroadcastEvidence(ev, nil)
		sent++
	}
	return sent
}
