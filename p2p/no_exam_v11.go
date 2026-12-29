package p2p

import (
	"bytes"
	"encoding/binary"
	"errors"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
)

const MsgNoExamReport byte = 0x19

const errExamPendingV11 = ncrypto.SentinelError("p2p: awaiting a full exam or a no-exam certificate")

// All fields are scoped to one verified predecessor and protected by chainMu.
// Only verified reports are retained. They are never persisted or sent in pages.
type examMaterialV11 struct {
	exam    *ledger.BlockExamPayload
	reports map[ncrypto.Address][]byte
	power   uint64
}

func (rt *syncRuntimeV11) admitReport(raw []byte) bool {
	if len(raw) != ledger.NoExamReportSize {
		return false
	}
	msg, ok := rt.state.NoExamStatementV11()
	if !ok || !bytes.Equal(raw[:len(msg)], msg[:]) {
		return false
	}
	entry := raw[len(msg):]
	addr := ncrypto.Address(entry[:32])
	m := &rt.material
	if m.reports[addr] != nil || len(m.reports) >= protocol.MaxActiveValidators {
		return false
	}
	weight, err := msg.VerifyEntry(rt.state.State.Committee.Validators, entry)
	if err != nil {
		return false
	}
	if m.reports == nil {
		m.reports = make(map[ncrypto.Address][]byte)
	}
	m.reports[addr] = bytes.Clone(raw)
	m.power += weight
	return true
}

// decision is only for fresh proposals. POL re-proposals reuse the stored block.
func (rt *syncRuntimeV11) decision() (*ledger.BlockExamPayload, []byte) {
	m := &rt.material
	if m.exam != nil {
		return m.exam.Clone(), nil
	}
	msg, ok := rt.state.NoExamStatementV11()
	if !ok || m.power < rt.state.State.Committee.Validators.QuorumPower() {
		return nil, nil
	}
	cert := binary.BigEndian.AppendUint32(msg[:], uint32(len(m.reports)))
	for _, addr := range ncrypto.SortedAddressKeys(m.reports) {
		cert = append(cert, m.reports[addr][len(msg):]...)
	}
	return nil, cert
}

// CollectExamV11 runs on every active technical-testnet validator, including
// non-proposers. The network fetch runs without either consensus lock.
func (p *PeerNode) CollectExamV11(fetch func(ledger.ExamSlotV11, int64) (*ledger.BlockExamPayload, error)) error {
	rt := p.syncRuntimeV11()
	if rt == nil || !rt.voting || fetch == nil {
		return ErrSignStateRequired
	}
	p.bftMu.Lock()
	key := p.bft.validatorKey
	p.bftMu.Unlock()
	p.chainMu.RLock()
	state := rt.state
	msg, ok := state.NoExamStatementV11()
	needed := ok && key != nil && state.State.Committee.Validators.HasValidator(key.Address) && rt.material.exam == nil
	p.chainMu.RUnlock()
	if !needed || p.FatalError() != nil {
		return nil
	}
	exam, err := fetch(*state.NextExamSlot(), state.CommitTimestamp())
	p.chainMu.Lock()
	defer p.chainMu.Unlock()
	if rt.state != state || rt.material.exam != nil || p.FatalError() != nil {
		return nil
	}
	if err == nil {
		if exam == nil || len(exam.CanaryTokens) != 192 || len(exam.FullTokens) != 1536 || exam.ValidateV11() != nil {
			return ledger.ErrExamPayloadInvalid
		}
		if err := state.Epoch.CheckExamVocabularyV11(exam.CanaryExam(), exam.FullExam()); err != nil {
			return err
		}
		rt.material.exam = exam.Clone()
		return nil
	}
	if exam != nil || (!errors.Is(err, miner.ErrInsufficientSources) && !errors.Is(err, miner.ErrInsufficientReality)) {
		return err
	}
	if rt.material.reports[key.Address] != nil {
		return nil
	}
	report, err := msg.SignReport(key)
	if err != nil {
		return err
	}
	if !rt.admitReport(report) {
		return ledger.ErrNoExamCertificate
	}
	return nil
}

// Each authenticated connection owns a fresh cursor and two independent
// buckets. There is no unbounded backlog: unsent members are the set difference.
type reportCursorV11 struct {
	height   uint64
	round    uint32
	sent     map[ncrypto.Address]bool
	outbound repairBucket
}

func (p *PeerNode) offerReports(pc *peerConn, c *reportCursorV11, now time.Time) {
	p.chainMu.RLock()
	defer p.chainMu.RUnlock()
	rt := p.syncRuntimeV11()
	height := rt.state.Height() + 1
	if c.height != height {
		c.height = height
		c.sent = nil
	}
	reports := rt.material.reports
	if len(reports) == 0 {
		return
	}
	round := p.CurrentRoundForHeight(height)
	if c.sent == nil || round != c.round {
		c.sent = make(map[ncrypto.Address]bool)
		c.round = round
	}
	if len(c.sent) == len(reports) {
		return
	}
	for _, addr := range ncrypto.SortedAddressKeys(reports) {
		if c.sent[addr] {
			continue
		}
		if !c.outbound.allow(now) {
			return
		}
		raw := binary.BigEndian.AppendUint32(nil, 1+ledger.NoExamReportSize)
		raw = append(raw, MsgNoExamReport)
		raw = append(raw, reports[addr]...)
		if err := pc.sendEncoded(MsgNoExamReport, raw, nil); err != nil {
			return
		}
		c.sent[addr] = true
	}
}

func (p *PeerNode) gossipReports(pc *peerConn, stop <-chan struct{}) {
	defer p.wg.Done()
	tick := time.NewTicker(repairInterval)
	defer tick.Stop()
	var c reportCursorV11
	for {
		select {
		case <-stop:
			return
		case <-p.closed:
			return
		case now := <-tick.C:
			p.offerReports(pc, &c, now)
		}
	}
}
