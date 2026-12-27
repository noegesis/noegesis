package p2p

import (
	"bytes"
	"encoding/gob"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

type chain17 struct {
	view   blockViewV11
	state  ledger.StateRootInputV11
	keys   map[ncrypto.Address]*ncrypto.KeyPair
	header ledger.BlockHeaderV11
	body   ledger.BlockBodyV11
}

func newChain17(t *testing.T) *chain17 {
	t.Helper()
	vs, keys := committee16(t, 4)
	var vals []ledger.BootstrapGenesisValidatorV11
	for _, v := range vs.Validators {
		vals = append(vals, ledger.BootstrapGenesisValidatorV11{Address: v.Address, PubKey: v.PubKey, VotingPower: 200 * protocol.NoetsPerNOE})
	}
	sender := p2pSecKey(t, "transfer-17")
	sched := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	bond, err := ledger.NewBondingStateV11("devnet", sched, policy, protocol.TestnetSunsetPolicyParams(), vals, map[ncrypto.Address]uint64{sender.Address: 500 * protocol.NoetsPerNOE})
	if err != nil {
		t.Fatal(err)
	}
	com, err := ledger.NewCommitteeStateV11(bond)
	if err != nil {
		t.Fatal(err)
	}
	state := ledger.StateRootInputV11{GenesisDocHash: ncrypto.Hash{17}, Bonding: bond, Committee: com, Nonces: new(ncrypto.Trie32[uint64])}
	gen := ledger.BlockHeaderV11{StateRoot: ledger.ComputeStateRootV11(state), HistoryRoot: ncrypto.MMREmptyRoot(), ValidatorsHash: com.Validators.Hash(), NextValidatorsHash: com.Validators.Hash(), LastCommitHash: ledger.EmptyLastCommitHashV11(), TxRoot: ncrypto.ComputeMerkleRoot(nil), EvidenceHash: ncrypto.ComputeMerkleRoot(nil)}
	history := ncrypto.NewHistoryMMR()
	if err := history.Append(gen.Hash()); err != nil {
		t.Fatal(err)
	}
	first, err := com.Validators.ProposerForRound(1, 0, gen.Hash())
	if err != nil {
		t.Fatal(err)
	}
	prev := ledger.BlockHeaderV11{Height: 1, PrevHash: gen.Hash(), HistoryRoot: history.Root(), Proposer: first.Address, ValidatorsHash: com.Validators.Hash(), NextValidatorsHash: com.NextValidators.Hash(), LastCommitHash: ledger.EmptyLastCommitHashV11(), TxRoot: ncrypto.ComputeMerkleRoot(nil), EvidenceHash: ncrypto.ComputeMerkleRoot(nil)}
	if _, err := ledger.ExecuteBlockV11(bond, com, 1, first.Address, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	prev.StateRoot = ledger.ComputeStateRootV11(state)
	if err := history.Append(prev.Hash()); err != nil {
		t.Fatal(err)
	}
	c := &chain17{view: blockViewV11{tip: prev, genesis: gen.Hash(), committee: com, history: history}, state: state, keys: keys}
	prop, err := com.Validators.ProposerForRound(2, 0, prev.Hash())
	if err != nil {
		t.Fatal(err)
	}
	c.header = ledger.BlockHeaderV11{Height: 2, PrevHash: prev.Hash(), HistoryRoot: history.Root(), Proposer: prop.Address, ValidatorsHash: com.Validators.Hash(), NextValidatorsHash: com.NextValidators.Hash()}
	tx, err := ledger.NewTransferTx(sender, prop.Address, protocol.NoetsPerNOE, 1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	c.body.Txs = []*ledger.Tx{tx}
	previous, ok := com.ValidatorSetAtHeight(1)
	if !ok {
		t.Fatal("missing previous committee")
	}
	c.body.LastCommit = c.certificate(t, previous, prev.Hash(), 1)
	next, _, err := c.prepare(c.header, c.body)
	if err != nil {
		t.Fatal(err)
	}
	c.header.StateRoot = ledger.ComputeStateRootV11(next)
	return c
}

func (c *chain17) certificate(t *testing.T, vs *ledger.ValidatorSet, hash ncrypto.Hash, height uint64) *ledger.QuorumCertificate {
	t.Helper()
	votes := votes16(t, vs, c.keys, c.view.genesis, hash, height, 0, ledger.VoteTypeCommit)
	qc, err := ledger.NewLastCommitV11(height, 0, hash, votes)
	if err != nil {
		t.Fatal(err)
	}
	return qc
}

func (c *chain17) block(t *testing.T) *wireBlockV11 {
	t.Helper()
	b, hash := signedBlock16(t, c.header, c.body, c.keys[c.header.Proposer])
	b.QC = c.certificate(t, c.view.committee.Validators, hash, c.header.Height)
	return b
}

// Exercise the real transition on a private copy. The fixture owns the
// transfer nonce and MMR, and publishes both only after the save succeeds.
func (c *chain17) prepare(h ledger.BlockHeaderV11, body ledger.BlockBodyV11) (ledger.StateRootInputV11, func(), error) {
	next := c.state
	next.Bonding, next.Committee = c.state.Bonding.Clone(), c.state.Committee.Clone()
	for _, tx := range body.Txs {
		if err := ledger.VerifyTxV11(tx); err != nil {
			return next, nil, err
		}
		nonce, _ := next.Nonces.Get(tx.Sender)
		if nonce != tx.Nonce {
			return next, nil, fmt.Errorf("nonce mismatch")
		}
		next.Nonces = next.Nonces.Set(tx.Sender, nonce+1)
	}
	if _, err := ledger.ExecuteBlockV11(next.Bonding, next.Committee, h.Height, h.Proposer, body.LastCommit, body.Evidence, body.Txs); err != nil {
		return next, nil, err
	}
	history := c.view.history.Clone()
	if err := history.Append(h.Hash()); err != nil {
		return next, nil, err
	}
	return next, func() {
		c.state = next
		c.view.tip, c.view.committee, c.view.history = h, next.Committee, history
	}, nil
}

func payload17(t *testing.T, typ byte, msg any) []byte {
	t.Helper()
	frame, err := encodeWireFrame(typ, msg)
	if err != nil {
		t.Fatal(err)
	}
	return frame[5:]
}

func (c *chain17) proposal(t *testing.T, b *wireBlockV11) *proposalMsgV11 {
	t.Helper()
	copy := *b
	copy.QC = nil
	pm, err := copy.signProposal(4, c.keys[c.header.Proposer], c.view.genesis, 0, -1, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &pm
}

type recorder17 struct {
	r15b1Sink
	data bytes.Buffer
}

func (r *recorder17) Write(b []byte) (int, error) { return r.data.Write(b) }

type receiver17 struct {
	*blockReceiverV11
	sender, other *peerConn
	request       *recorder17
	events        []string
	disk          string
	failCommit    error
}

func newReceiver17(t *testing.T, c *chain17) *receiver17 {
	t.Helper()
	chain, _ := newSingleValidatorBFTChain(t, "transport-17")
	p := NewPeerNode("receiver-17", chain)
	enable19(t, p)
	t.Cleanup(func() { p.Close() })
	sim := &r15b1Sim{p: p}
	r := &receiver17{blockReceiverV11: &blockReceiverV11{node: p}, disk: filepath.Join(t.TempDir(), "block")}
	r.sender = sim.add(func(port int) string { return fmt.Sprintf("10.1.0.1:%d", port) })
	r.other = sim.add(func(port int) string { return fmt.Sprintf("10.2.0.1:%d", port) })
	r.request = &recorder17{r15b1Sink: r15b1Sink{ra: r.other.conn.RemoteAddr()}}
	r.other.conn = r.request
	r.view = func() blockViewV11 { return c.view }
	r.prepare = func(h ledger.BlockHeaderV11, b ledger.BlockBodyV11) (ledger.StateRootInputV11, func(), error) {
		r.events = append(r.events, "prepare")
		state, publish, err := c.prepare(h, b)
		return state, func() { r.events = append(r.events, "publish"); publish() }, err
	}
	r.persist = func(b *wireBlockV11) error {
		r.events = append(r.events, "save")
		return os.WriteFile(r.disk, payload17(t, MsgBlock, b), 0600)
	}
	r.committed = func(b *wireBlockV11) error {
		r.events = append(r.events, "committed")
		return r.failCommit
	}
	r.applied = func(b *wireBlockV11) {
		if !p.chainMu.TryLock() {
			t.Error("applied under chain lock")
			return
		}
		defer p.chainMu.Unlock()
		r.events = append(r.events, "applied")
	}
	r.proposed = func(pm *proposalMsgV11) { r.events = append(r.events, "proposed") }
	p.OnFatalConsensusError = func(err error) {
		if !p.chainMu.TryLock() {
			t.Error("fatal callback under chain lock")
			return
		}
		defer p.chainMu.Unlock()
		if !p.IsBFTHalted() || !errors.Is(p.FatalError(), ErrFatalConsensusStop) || !errors.Is(err, ErrFatalConsensusCommit) {
			t.Error("callback before fatal latch")
		}
		r.events = append(r.events, "fatal")
	}
	p.transport.blocks = r.blockReceiverV11
	return r
}

func (r *receiver17) pin(b *wireBlockV11) {
	p := r.node
	p.bft.pendingQuorumHeight, p.bft.pendingQuorumHash = b.QC.Height, b.QC.BlockHash
	p.bft.pendingQuorumQC = b.QC.Clone()
	p.bft.pendingFetchHash, p.bft.pendingFetchInFlight = b.QC.BlockHash, true
	p.bft.pendingFetchTargetConnID = r.sender.connID
}

func (r *receiver17) check(t *testing.T, height uint64, saved bool, events ...string) {
	t.Helper()
	if got := r.view().tip.Height; got != height || !slices.Equal(r.events, events) {
		t.Fatalf("height=%d events=%v, want %d %v", got, r.events, height, events)
	}
	_, err := os.Stat(r.disk)
	if (saved && err != nil) || (!saved && !errors.Is(err, os.ErrNotExist)) {
		t.Fatalf("disk saved=%v: %v", saved, err)
	}
	if r.view().history.Count() != height+1 || r.view().committee.Tip != height {
		t.Fatal("partial state publication")
	}
}

func (r *receiver17) checkReject(t *testing.T, expected *ledger.QuorumCertificate) {
	t.Helper()
	p := r.node
	r.check(t, 1, false)
	if p.FatalError() != nil || p.IsBFTHalted() || p.rejected != 1 || r.sender.score == 0 || r.other.score != 0 {
		t.Fatalf("fatal=%v rejected=%d sender=%d other=%d", p.FatalError(), p.rejected, r.sender.score, r.other.score)
	}
	frame := r.request.data.Bytes()
	if len(frame) < 5 || frame[4] != MsgGetBlocks {
		t.Fatal("no refetch from the other peer")
	}
	var req GetBlocksMsg
	if err := gob.NewDecoder(bytes.NewReader(frame[5:])).Decode(&req); err != nil || req.FromHeight != 2 {
		t.Fatalf("request=%+v err=%v", req, err)
	}
	if expected == nil {
		if p.bft.pendingQuorumQC != nil {
			t.Fatal("unverified QC pinned")
		}
	} else if p.bft.pendingFetchTargetConnID != r.other.connID || p.pendingQuorumQCFor(2, expected.BlockHash) == nil {
		t.Fatal("certified hash lost or wrong fetch target")
	}
}

func TestV11_17_PeerFault(t *testing.T) {
	base := newChain17(t)
	base.body.Evidence = fullPayload16(t, base.view.genesis).Evidence[:1]
	base.body.ExamPayload = &ledger.BlockExamPayload{Name: "test-17", CanaryTokens: []uint32{1, 2}, FullTokens: []uint32{3, 4}}
	base.header.Epoch = 1
	base.view.examSlot = &ledger.ExamSlotV11{Epoch: 1, FutureBlockHash: base.header.PrevHash}
	root, err := base.body.ExamPayload.CanonicalExamRootV11(1, base.header.PrevHash)
	if err != nil {
		t.Fatal(err)
	}
	base.header.ExamRoot = root
	good := base.block(t)
	cases := []struct {
		name   string
		change func(*wireBlockV11)
		badQC  bool
	}{
		{"missingQC", func(b *wireBlockV11) { b.QC = nil }, true},
		{"QCUnknown", func(b *wireBlockV11) { b.QC.Votes[0].ValidatorAddr[0] ^= 1 }, true},
		{"QCHeight", func(b *wireBlockV11) { b.QC.Height++ }, true},
		{"QCRound", func(b *wireBlockV11) { b.QC.Round++ }, true},
		{"QCHash", func(b *wireBlockV11) { b.QC.BlockHash[0] ^= 1 }, true},
		{"QCSignature", func(b *wireBlockV11) { b.QC.Votes[0].Signature[0] ^= 1 }, true},
		{"QCDuplicate", func(b *wireBlockV11) { b.QC.Votes[1] = b.QC.Votes[0] }, true},
		{"QCThreshold", func(b *wireBlockV11) { b.QC.Votes = b.QC.Votes[:2] }, true},
		{"proposerKey", func(b *wireBlockV11) { b.ProposerPubKey[0] ^= 1 }, false},
		{"proposerSignature", func(b *wireBlockV11) { b.ProposerSig[0] ^= 1 }, false},
		{"count", func(b *wireBlockV11) { b.Txs = nil }, false},
		{"txNonce", func(b *wireBlockV11) { b.Txs[0].Nonce++ }, false},
		{"txSignature", func(b *wireBlockV11) { b.Txs[0].Signature[0] ^= 1 }, false},
		{"txPublicKey", func(b *wireBlockV11) { b.Txs[0].SenderPubKey[0] ^= 1 }, false},
		{"txUnusedField", func(b *wireBlockV11) { b.Txs[0].ChallengeEpoch = 1 }, false},
		{"evidenceMissing", func(b *wireBlockV11) { b.Evidence = nil }, false},
		{"evidenceVote", func(b *wireBlockV11) { b.Evidence[0].VoteB.Signature[0] ^= 1 }, false},
		{"evidenceAddress", func(b *wireBlockV11) { b.Evidence[0].VoteB.ValidatorAddr[0] ^= 1 }, false},
		{"lastCommitMissing", func(b *wireBlockV11) { b.LastCommit = nil }, false},
		{"lastCommitHeight", func(b *wireBlockV11) { b.LastCommit.Height++ }, false},
		{"lastCommitTruncated", func(b *wireBlockV11) { b.LastCommit.Votes = b.LastCommit.Votes[:2] }, false},
		{"lastCommitSignature", func(b *wireBlockV11) { b.LastCommit.Votes[0].Signature[0] ^= 1 }, false},
		{"lastCommitOrder", func(b *wireBlockV11) { slices.Reverse(b.LastCommit.Votes) }, false},
		{"examMissing", func(b *wireBlockV11) { b.ExamPayload = nil }, false},
		{"examName", func(b *wireBlockV11) { b.ExamPayload.Name += "x" }, false},
		{"examCanary", func(b *wireBlockV11) { b.ExamPayload.CanaryTokens[0]++ }, false},
		{"examFull", func(b *wireBlockV11) { b.ExamPayload.FullTokens[0]++ }, false},
	}
	for _, tc := range cases {
		for _, path := range []string{"sync", "proposal", "fetch"} {
			if tc.badQC && path == "proposal" {
				continue
			}
			t.Run(path+"/"+tc.name, func(t *testing.T) {
				c := *base
				r := newReceiver17(t, &c)
				var bad wireBlockV11
				if err := gob.NewDecoder(bytes.NewReader(payload17(t, MsgBlock, good))).Decode(&bad); err != nil {
					t.Fatal(err)
				}
				var pm *proposalMsgV11
				if path == "proposal" {
					pm = c.proposal(t, &bad)
				}
				tc.change(&bad)
				typ, msg := byte(MsgBlock), any(&bad)
				if path != "sync" {
					r.pin(good)
				}
				if pm != nil {
					bad.QC = nil
					pm.Block = &bad
					typ, msg = MsgProposal, pm
				}
				if r.receive(r.sender, typ, payload17(t, typ, msg)) {
					t.Fatal("unexpected disconnect")
				}
				expected := good.QC
				if path == "sync" && tc.badQC {
					expected = nil
				}
				r.checkReject(t, expected)
			})
		}
	}
}

func TestV11_17_MalformedFetch(t *testing.T) {
	for _, typ := range []byte{MsgBlock, MsgProposal} {
		c := newChain17(t)
		r := newReceiver17(t, c)
		b := c.block(t)
		r.pin(b)
		r.receive(r.sender, typ, []byte{0xff})
		r.checkReject(t, b.QC)
	}
	c := newChain17(t)
	r := newReceiver17(t, c)
	b := c.block(t)
	r.pin(b)
	b.Header = b.Header[:379]
	r.receive(r.sender, MsgBlock, payload17(t, MsgBlock, b))
	r.checkReject(t, b.QC)
}

func TestV11_17_ProposalGate(t *testing.T) {
	for _, name := range []string{"fresh", "badEnvelope", "badPOL", "uncommittedInvalid", "wrongSlot", "wrongHash"} {
		t.Run(name, func(t *testing.T) {
			c := newChain17(t)
			r := newReceiver17(t, c)
			b := c.block(t)
			pm := c.proposal(t, b)
			switch name {
			case "fresh":
				r.receive(r.sender, MsgProposal, payload17(t, MsgProposal, pm))
				r.check(t, 1, false, "prepare", "proposed")
				if r.sender.score != 0 || r.node.FatalError() != nil {
					t.Fatal("honest proposal penalized")
				}
				return
			case "badEnvelope":
				pm.ProposerSig[0] ^= 1
			case "badPOL":
				pm.POLPrevotes = b.QC.Votes
			case "uncommittedInvalid":
				c.body.LastCommit.Votes[0].Signature[0] ^= 1
				pm = c.proposal(t, c.block(t))
			case "wrongSlot":
				pm.Block.ExamPayload = &ledger.BlockExamPayload{Name: "unexpected", CanaryTokens: []uint32{1, 2}, FullTokens: []uint32{3, 4}}
			case "wrongHash":
				r.pin(b)
				c.header.TimestampUnix++
				r.receive(r.sender, MsgBlock, payload17(t, MsgBlock, c.block(t)))
				r.checkReject(t, b.QC)
				return
			}
			r.receive(r.sender, MsgProposal, payload17(t, MsgProposal, pm))
			r.checkReject(t, nil)
		})
	}
}

func TestV11_17_Fatal(t *testing.T) {
	diskError := os.ErrNotExist
	postError := errors.New("post-commit durability failure")
	for _, tc := range []struct {
		name   string
		change func(*chain17)
		want   error
		events []string
	}{
		{"nilLastCommit", func(c *chain17) { c.body.LastCommit = nil }, ledger.ErrInvalidLastCommit, nil},
		{"height", func(c *chain17) { c.body.LastCommit.Height++ }, ledger.ErrInvalidLastCommit, nil},
		{"order", func(c *chain17) { slices.Reverse(c.body.LastCommit.Votes) }, ledger.ErrInvalidLastCommit, nil},
		{"duplicate", func(c *chain17) { c.body.LastCommit.Votes[1] = c.body.LastCommit.Votes[0] }, ledger.ErrInvalidLastCommit, nil},
		{"quorum", func(c *chain17) { c.body.LastCommit.Votes = c.body.LastCommit.Votes[:2] }, ledger.ErrInvalidLastCommit, nil},
		{"signature", func(c *chain17) { c.body.LastCommit.Votes[0].Signature[0] ^= 1 }, ledger.ErrInvalidLastCommit, nil},
		{"forgedTransfer", func(c *chain17) { c.body.Txs[0].Signature[0] ^= 1 }, ncrypto.ErrInvalidSignature, []string{"prepare"}},
		{"brokenLink", func(c *chain17) { c.header.PrevHash[0] ^= 1 }, ledger.ErrChainLinkBroken, nil},
		{"history", func(c *chain17) { c.header.HistoryRoot[0] ^= 1 }, ledger.ErrChainCommitmentMismatch, nil},
		{"validators", func(c *chain17) { c.header.ValidatorsHash[0] ^= 1 }, ledger.ErrChainCommitmentMismatch, nil},
		{"nextValidators", func(c *chain17) { c.header.NextValidatorsHash[0] ^= 1 }, ledger.ErrChainCommitmentMismatch, nil},
		{"state", func(c *chain17) { c.header.StateRoot[0] ^= 1 }, ledger.ErrStateRootMismatch, []string{"prepare"}},
		{"save", nil, diskError, []string{"prepare", "save"}},
		{"callback", nil, postError, []string{"prepare", "save", "publish", "committed"}},
	} {
		for _, path := range []string{"sync", "proposal", "fetch"} {
			t.Run(path+"/"+tc.name, func(t *testing.T) {
				c := newChain17(t)
				if tc.change != nil {
					tc.change(c)
				}
				r := newReceiver17(t, c)
				if tc.want == diskError {
					r.disk = filepath.Join(t.TempDir(), "missing-parent", "block")
				}
				if tc.want == postError {
					r.failCommit = tc.want
				}
				p := r.node
				wal := filepath.Join(t.TempDir(), "sign.json")
				store, err := InitSignStateStore(wal, c.view.genesis, 0)
				if err != nil {
					t.Fatal(err)
				}
				store.AttachFatalLatch(p.FatalLatch())
				p.bft.signState = store
				before, err := os.ReadFile(wal)
				if err != nil {
					t.Fatal(err)
				}
				// Re-sign the altered body and collect a fresh quorum. Only
				// the authenticated commitment differs from the relay case.
				b := c.block(t)
				typ, msg := byte(MsgBlock), any(b)
				if path != "sync" {
					r.pin(b)
				}
				if path == "proposal" {
					typ, msg = MsgProposal, c.proposal(t, b)
				}
				payload := payload17(t, typ, msg)
				if !r.receive(r.sender, typ, payload) || !errors.Is(p.FatalError(), tc.want) {
					t.Fatalf("fatal=%v want %v", p.FatalError(), tc.want)
				}
				select {
				case <-p.closed:
				default:
					t.Fatal("shutdown missing")
				}
				if _, err := store.SignAndPersistVote(c.keys[c.header.Proposer], c.view.genesis, 3, 0, ledger.VoteTypeCommit, b.QC.BlockHash); !errors.Is(err, ErrFatalConsensusStop) {
					t.Fatalf("signing after fatal: %v", err)
				}
				after, err := os.ReadFile(wal)
				if err != nil || !bytes.Equal(before, after) {
					t.Fatalf("WAL modified: %v", err)
				}
				p.triggerFatalConsensusStop(tc.want)
				if !r.receive(r.other, typ, payload) || p.rejected != 0 || r.sender.score != 0 || r.other.score != 0 || r.request.data.Len() != 0 {
					t.Fatal("fatal path scored or retried a peer")
				}
				height := uint64(1)
				if tc.want == postError {
					height = 2
				}
				r.check(t, height, height == 2, append(slices.Clone(tc.events), "fatal")...)
			})
		}
	}
}

func TestV11_17_CommitOnce(t *testing.T) {
	for _, path := range []string{"sync", "proposal", "fetch", "concurrent"} {
		t.Run(path, func(t *testing.T) {
			c := newChain17(t)
			r := newReceiver17(t, c)
			b := c.block(t)
			typ, msg := byte(MsgBlock), any(b)
			if path != "sync" {
				r.pin(b)
			}
			if path == "proposal" {
				typ, msg = MsgProposal, c.proposal(t, b)
			}
			payload := payload17(t, typ, msg)
			if path == "concurrent" {
				// A competing receiver may legitimately hold the lock when
				// applied runs. TryLock cannot distinguish that from a callback
				// invoked under the lock. Require a successful re-entry instead.
				r.applied = func(*wireBlockV11) {
					r.node.chainMu.Lock()
					defer r.node.chainMu.Unlock()
					r.events = append(r.events, "applied")
				}
				var wg sync.WaitGroup
				for _, pc := range []*peerConn{r.sender, r.other} {
					wg.Go(func() { r.receive(pc, typ, payload) })
				}
				done := make(chan struct{})
				go func() {
					wg.Wait()
					close(done)
				}()
				select {
				case <-done:
				case <-time.After(10 * time.Second):
					t.Fatal("concurrent commit or callback blocked")
				}
			} else {
				r.receive(r.sender, typ, payload)
			}
			r.receive(r.other, typ, payload)
			r.check(t, 2, true, "prepare", "save", "publish", "committed", "applied")
			if r.node.FatalError() != nil || r.node.rejected != 0 || r.node.pendingQuorumQCFor(2, b.QC.BlockHash) != nil || r.sender.score != 0 || r.other.score != 0 {
				t.Fatal("bad final state")
			}
			if c.view.tip.Hash() != b.QC.BlockHash || ledger.ComputeStateRootV11(c.state) != c.view.tip.StateRoot {
				t.Fatal("wrong published state")
			}
			saved, err := os.ReadFile(r.disk)
			if err != nil {
				t.Fatal(err)
			}
			var restored wireBlockV11
			if err := gob.NewDecoder(bytes.NewReader(saved)).Decode(&restored); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(restored.Header, b.Header) || restored.QC.BlockHash != b.QC.BlockHash {
				t.Fatal("wrong block saved")
			}
			if nonce, _ := c.state.Nonces.Get(c.body.Txs[0].Sender); nonce != 1 {
				t.Fatalf("nonce=%d", nonce)
			}
		})
	}
}

func TestV11_17_EncryptedRecovery(t *testing.T) {
	for _, path := range []string{"sync", "proposal"} {
		t.Run(path, func(t *testing.T) {
			c := newChain17(t)
			r := newReceiver17(t, c)
			p := r.node
			delete(p.peers, r.sender)
			delete(p.peers, r.other)
			b := c.block(t)
			done := make(chan struct{})
			r.applied = func(*wireBlockV11) { close(done) }
			// This test drives the round broadcast and recovery itself. A gossip
			// tick can expire the synthetic in-flight fetch installed by pin
			// before the invalid proposal arrives, requesting the same height.
			p.VoteGossipInterval = time.Hour
			start19(t, p)
			dial := func(label string) *SessionV11 {
				conn, err := net.DialTimeout("tcp", p.Addr(), 5*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { conn.Close() })
				session, err := HandshakeInitiatorV11(conn, config19(p, p2pKey(t, label)))
				if err != nil {
					t.Fatal(err)
				}
				if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Fatal(err)
				}
				// Drain the initial peer, round and exam requests before
				// checking which connection gets the block request.
				for {
					typ, _, err := session.ReadMsg()
					if err != nil {
						t.Fatal(err)
					}
					if typ == MsgGetExamBundle {
						return session
					}
				}
			}
			badRelay, goodRelay := dial("remote"), dial("other-17")
			wait19(t, "two authenticated peers", func() bool { return p.PeerCount() == 2 })
			if path == "proposal" {
				for _, pc := range p.connectedPeers(nil) {
					if pc.remoteID == p2pKey(t, "remote").Address.String() {
						r.sender = pc
					}
				}
				p.bftMu.Lock()
				r.pin(b)
				p.bftMu.Unlock()
			}
			var tampered wireBlockV11
			if err := gob.NewDecoder(bytes.NewReader(payload17(t, MsgBlock, b))).Decode(&tampered); err != nil {
				t.Fatal(err)
			}
			tampered.LastCommit.Votes[0].Signature[0] ^= 1
			typ, msg := byte(MsgBlock), any(&tampered)
			if path == "proposal" {
				pm := c.proposal(t, b)
				tampered.QC = nil
				pm.Block = &tampered
				typ, msg = MsgProposal, pm
			}
			// A round advertisement can precede the refetch on the same
			// connection. Force that ordering and require both messages.
			p.BroadcastNewRoundStep(p.currentNewRoundStep())
			if err := badRelay.WriteMsg(typ, payload17(t, typ, msg)); err != nil {
				t.Fatal(err)
			}
			var raw []byte
			sawRound := false
			for {
				got, frame, err := goodRelay.ReadMsg()
				if err != nil {
					t.Fatalf("refetch: sawRound=%v err=%v", sawRound, err)
				}
				if got == MsgNewRoundStep {
					var step roundStepV11
					if err := gob.NewDecoder(bytes.NewReader(frame)).Decode(&step); err != nil || step.Height == 0 {
						t.Fatalf("round step=%+v err=%v", step, err)
					}
					sawRound = true
					continue
				}
				if got != MsgGetBlocks || !sawRound {
					t.Fatalf("refetch: type=%d sawRound=%v", got, sawRound)
				}
				raw = frame
				break
			}
			var req GetBlocksMsg
			if err := gob.NewDecoder(bytes.NewReader(raw)).Decode(&req); err != nil || req.FromHeight != 2 {
				t.Fatalf("request=%+v err=%v", req, err)
			}
			if err := goodRelay.WriteMsg(MsgBlock, payload17(t, MsgBlock, b)); err != nil {
				t.Fatal(err)
			}
			wait19(t, "apply after refetch", func() bool {
				select {
				case <-done:
					return true
				default:
					return false
				}
			})
			r.check(t, 2, true, "prepare", "save", "publish", "committed")
			if p.FatalError() != nil || p.rejected != 1 || p.PeerCount() != 2 {
				t.Fatal("recovery failed")
			}
		})
	}
}
