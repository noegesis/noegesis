package p2p

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
)

func TestTechtestReportGossip(t *testing.T) {
	vs, keys := committee16(t, 4)
	var vals []ledger.BootstrapGenesisValidatorV11
	for _, v := range vs.Validators {
		vals = append(vals, ledger.BootstrapGenesisValidatorV11{Address: v.Address, PubKey: v.PubKey, VotingPower: 200 * protocol.NoetsPerNOE})
	}
	sched := ledger.EpochSchedule(protocol.TechTestnetPhaseDurations())
	policy := protocol.TechTestnetEdgePolicy()
	bond, err := ledger.NewBondingStateV11("testnet", sched, policy, protocol.TechTestnetSunsetPolicyParams(), vals, nil)
	if err != nil {
		t.Fatal(err)
	}
	com, err := ledger.NewCommitteeStateV11(bond)
	if err != nil {
		t.Fatal(err)
	}
	brain := miner.NewByteUniformBrain()
	epoch, err := protocol.NewEpochEngineV11(1, policy, bond.Ledger, brain)
	if err != nil {
		t.Fatal(err)
	}
	input := ledger.StateRootInputV11{GenesisDocHash: ncrypto.Hash{22}, Bonding: bond, Committee: com,
		BaselineArchHash: brain.ArchHash(), BaselineWeightRoot: brain.WeightRoot()}
	gen := ledger.BlockHeaderV11{StateRoot: ledger.ComputeStateRootV11(input), HistoryRoot: ncrypto.MMREmptyRoot(),
		ValidatorsHash: com.Validators.Hash(), NextValidatorsHash: com.NextValidators.Hash(),
		BaselineArchHash: input.BaselineArchHash, BaselineWeightRoot: input.BaselineWeightRoot,
		LastCommitHash: ledger.EmptyLastCommitHashV11(), TxRoot: ncrypto.ComputeMerkleRoot(nil), EvidenceHash: ncrypto.ComputeMerkleRoot(nil),
		TimestampUnix: 1700000000}
	state, err := ledger.NewNetworkExecutionStateV11(protocol.TechTestnetID, gen, input, epoch)
	if err != nil {
		t.Fatal(err)
	}
	var qc *ledger.QuorumCertificate
	var frame []byte
	certify := func(h ledger.BlockHeaderV11, body ledger.BlockBodyV11) []byte {
		t.Helper()
		key := keys[h.Proposer]
		sig, err := key.SignDeterministic(ledger.ContextBlock, h.Encode())
		if err != nil {
			t.Fatal(err)
		}
		votes := votes16(t, state.State.Committee.Validators, keys, state.GenesisHash(), h.Hash(), h.Height, 0, ledger.VoteTypeCommit)
		qc, err = ledger.NewLastCommitV11(h.Height, 0, h.Hash(), votes)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := EncodeCertifiedV11(h, body, key.PublicKeyBytes(), sig, qc)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for i := uint64(1); i <= 216; i++ {
		tip := state.TipHeader()
		leader, err := state.State.Committee.Validators.ProposerForRound(i, 0, tip.Hash())
		if err != nil {
			t.Fatal(err)
		}
		body := ledger.BlockBodyV11{LastCommit: qc}
		h, err := state.BuildProposalHeaderV11(leader.Address, 0, tip.TimestampUnix+10, body)
		if err != nil {
			t.Fatal(i, err)
		}
		frame = certify(h, body)
		state, err = ReplayCertifiedV11(state, frame)
		if err != nil {
			t.Fatal(i, err)
		}
	}
	vs = state.State.Committee.Validators
	msg, ok := state.NoExamStatementV11()
	if !ok {
		t.Fatal("no decision")
	}
	tip := state.TipHeader()
	proposer, _ := vs.ProposerForRound(217, 0, tip.Hash())
	open := func(key *ncrypto.KeyPair) *PeerNode {
		t.Helper()
		dir := t.TempDir()
		store := &validatorStoreV11{dir: dir, pool: ledger.NewEvidencePoolV11()}
		if err := store.SaveCertifiedV11(216, frame); err != nil {
			t.Fatal(err)
		}
		p, err := NewSyncPeerV11(protocol.TechTestnetID, PeerConfigV11{Identity: p2pSecKey(t, "tech-"+key.Address.String())}, state, store, store, nil)
		if err != nil {
			t.Fatal(err)
		}
		p.DisableAutoTimers, p.DisablePBTSClock = true, true
		path := filepath.Join(dir, "priv_validator_state.json")
		if _, err := InitSignStateStore(path, state.GenesisHash(), 216); err != nil {
			t.Fatal(err)
		}
		if err := p.EnableValidatorV11(path, key); err != nil {
			t.Fatal(err)
		}
		start19(t, p)
		return p
	}
	leader := open(keys[proposer.Address])
	var others []*PeerNode
	for _, v := range vs.Validators {
		if v.Address != proposer.Address {
			others = append(others, open(keys[v.Address]))
		}
	}
	missing := func(slot ledger.ExamSlotV11, cutoff int64) (*ledger.BlockExamPayload, error) {
		if cutoff != gen.TimestampUnix+1440 || slot.FutureBlockHash != tip.Hash() {
			t.Fatal("wrong slot")
		}
		return nil, miner.ErrInsufficientSources
	}
	rt := leader.syncRuntimeV11()
	if err := leader.CollectExamV11(func(ledger.ExamSlotV11, int64) (*ledger.BlockExamPayload, error) {
		return nil, ledger.ErrExamPayloadInvalid
	}); !errors.Is(err, ledger.ErrExamPayloadInvalid) || len(rt.material.reports) != 0 {
		t.Fatal("reported internal failure")
	}
	raw, err := msg.SignReport(keys[proposer.Address])
	if err != nil {
		t.Fatal(err)
	}
	for _, off := range []int{0, 32, 40, 48, 80, 88, len(raw) - 1} {
		bad := bytes.Clone(raw)
		bad[off] ^= 1
		if rt.admitReport(bad) {
			t.Fatal("accepted invalid report", off)
		}
	}
	if err := leader.CollectExamV11(missing); err != nil || rt.admitReport(raw) || len(rt.material.reports) != 1 {
		t.Fatal("local report", err)
	}
	if _, cert := rt.decision(); len(cert) > 0 {
		t.Fatal("proposer alone")
	}
	count := func(p *PeerNode) int {
		p.chainMu.RLock()
		defer p.chainMu.RUnlock()
		return len(p.syncRuntimeV11().material.reports)
	}
	dial := func(p *PeerNode) {
		t.Helper()
		if err := p.Connect(leader.Addr()); err != nil {
			t.Fatal(err)
		}
	}
	dial(others[0])
	wait19(t, "first offer", func() bool { return count(others[0]) == 1 })
	if err := others[0].connectedPeers(nil)[0].conn.Close(); err != nil {
		t.Fatal(err)
	}
	wait19(t, "interruption", func() bool { return others[0].PeerCount() == 0 && leader.PeerCount() == 0 })
	others[0].chainMu.Lock()
	others[0].syncRuntimeV11().material = examMaterialV11{}
	others[0].chainMu.Unlock()
	dial(others[0])
	wait19(t, "reconnect offer", func() bool { return count(others[0]) == 1 })
	if err := others[0].CollectExamV11(missing); err != nil {
		t.Fatal(err)
	}
	wait19(t, "two reports", func() bool { return count(leader) == 2 })
	leader.chainMu.RLock()
	_, two := rt.decision()
	leader.chainMu.RUnlock()
	if two != nil {
		t.Fatal("minority certificate")
	}
	if err := leader.TryProposeV11(func() int64 { return tip.TimestampUnix + 10 }, nil); err != nil || leader.Height() != 216 {
		t.Fatal("automatic proposer must wait for a decision", err)
	}
	if err := others[1].CollectExamV11(missing); err != nil {
		t.Fatal(err)
	}
	dial(others[1])
	dial(others[2])
	wait19(t, "verified reports relayed", func() bool { return count(leader) == 3 && count(others[2]) == 3 })
	leader.chainMu.RLock()
	_, cert := rt.decision()
	leader.chainMu.RUnlock()
	if err := msg.VerifyCertificate(vs, cert); err != nil {
		t.Fatal(err)
	}
	body := ledger.BlockBodyV11{LastCommit: qc, NoExamCertificate: cert}
	h, err := state.BuildProposalHeaderV11(proposer.Address, 0, tip.TimestampUnix+10, body)
	if err != nil {
		t.Fatal(err)
	}
	key := keys[proposer.Address]
	sig, err := key.SignDeterministic(ledger.ContextBlock, h.Encode())
	if err != nil {
		t.Fatal(err)
	}
	b, err := makeWireBlockV11(h, body, key.PublicKeyBytes(), sig)
	if err != nil {
		t.Fatal(err)
	}
	view := executionViewV11(state)
	if _, err := view.verifyBody(h, b); err != nil {
		t.Fatal(err)
	}
	altered := *b
	altered.NoExamCertificate = bytes.Clone(cert)
	altered.NoExamCertificate[len(cert)-1] ^= 1
	if _, err := view.verifyBody(h, &altered); err == nil {
		t.Fatal("altered relay body")
	}
	// A delayed exam controls a fresh proposal but cannot change a WAL-locked value.
	exam := &ledger.BlockExamPayload{Name: "late", CanaryTokens: make([]uint32, 192), FullTokens: make([]uint32, 1536)}
	if err := others[2].CollectExamV11(func(ledger.ExamSlotV11, int64) (*ledger.BlockExamPayload, error) { return exam, nil }); err != nil {
		t.Fatal(err)
	}
	others[2].chainMu.RLock()
	got, wrong := others[2].syncRuntimeV11().decision()
	others[2].chainMu.RUnlock()
	if got == nil || wrong != nil {
		t.Fatal("late exam ignored")
	}
	encoded, err := (&walProposal{v11: b}).encode()
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := decodeWALProposal(true, "valid_block_hex", hex.EncodeToString(encoded), 217, h.Hash())
	if err != nil {
		t.Fatal(err)
	}
	pol := votes16(t, vs, keys, state.GenesisHash(), h.Hash(), 217, 0, ledger.VoteTypePrevote)
	next, _ := vs.ProposerForRound(217, 1, tip.Hash())
	pm, err := recovered.v11.signProposal(4, keys[next.Address], state.GenesisHash(), 1, 0, pol)
	if err != nil || view.verifyProposal(&pm, h) != nil || !bytes.Equal(pm.Block.NoExamCertificate, cert) {
		t.Fatal("POL changed locked value", err)
	}
	testTechPage(t, b)
	if err := leader.TryProposeV11(func() int64 { return tip.TimestampUnix + 10 }, nil); err != nil {
		t.Fatal(err)
	}
	for _, p := range append(others, leader) {
		wait19(t, "normal BFT commit", func() bool { return p.Height() == 217 })
		if count(p) != 0 || p.FatalError() != nil {
			t.Fatal("uncleared reports or fatal stop")
		}
	}
	// A QC that actually commits a bad signature is a semantic (Case B) failure.
	bad := body
	bad.NoExamCertificate = altered.NoExamCertificate
	h.ExamRoot, err = ledger.NoExamRootV11(bad.NoExamCertificate)
	if err != nil {
		t.Fatal(err)
	}
	badFrame := certify(h, bad)
	victim := open(key)
	victim.transport.blocks.receive(&peerConn{}, MsgBlock, badFrame[5:])
	if victim.FatalError() == nil || victim.Height() != 216 {
		t.Fatal("QC-certified bad signature did not stop")
	}
}

func testTechPage(t *testing.T, original *wireBlockV11) {
	t.Helper()
	b := *original
	b.NoExamCertificate = make([]byte, 855388)
	binary.BigEndian.PutUint32(b.NoExamCertificate[88:], 256)
	size, err := b.checkProposal(256)
	if err != nil || size <= 855388 {
		t.Fatal("maximum certificate uncharged", size, err)
	}
	// The certificate is included inside the same proposal limit as all other fields.
	b.ProposerSig = append(bytes.Clone(b.ProposerSig), make([]byte, ProposalBlockLimit(256)-size+1)...)
	if _, err := b.checkProposal(256); !errors.Is(err, ErrBlockEncodedTooLarge) {
		t.Fatal("oversize proposal", err)
	}
	b.ProposerSig = original.ProposerSig
	raw, err := encodeWireFrame(MsgBlock, &b)
	if err != nil {
		t.Fatal(err)
	}
	for _, over := range []int{0, 1} {
		a, z := net.Pipe()
		i, r := v11Configs(t)
		tx, rx := v11Connected(t, a, z, i, r)
		w := newAsyncPeerWriter(a, 0, 0, 0, 0, 0, 0)
		w.session = &peerSession{tx}
		w.pull.tip = func() uint64 { return 217 }
		w.pull.blockEpoch = func(uint64) (uint64, bool) { return 1, true }
		w.pull.fetchBlock = func(uint64) ([]byte, bool) { return raw, true }
		w.pull.fetchExamBundle = func(uint64, bool) ([]byte, bool) { return nil, false }
		page := newSyncPage(216)
		page.last = 216
		page.bytes = MaxSyncPageBytes - (len(raw) - 4) + over
		done := make(chan error, 1)
		go func() { done <- w.writePageStep(page) }()
		_ = z.SetReadDeadline(time.Now().Add(10 * time.Second))
		typ, _, err := rx.ReadMsg()
		a.Close()
		z.Close()
		if err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if over == 0 && (typ != MsgBlock || page.bytes != MaxSyncPageBytes) || over == 1 && typ != MsgBlocksEnd {
			t.Fatal("wrong page boundary", over, typ, page.bytes)
		}
	}
}
