package p2p

import (
	"bytes"
	"encoding/gob"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
)

type r15World struct {
	keys     map[ncrypto.Address]*ncrypto.KeyPair
	newChain func() *ledger.Chain
	blocks   []*ledger.Block // blocks[i] = height i+1, QC-sealed (BFT) or plain (devnet)
	gen      *ledger.Chain
}

// r15Seal builds the next block of w.gen from its mempool and, in BFT mode, a real QC.
func (w *r15World) r15Seal(t *testing.T, ts int64, exam *ledger.BlockExamPayload) *ledger.Block {
	t.Helper()
	h := w.gen.Height() + 1
	vs := w.gen.Validators()
	prop, err := vs.ProposerForRound(h, 0, w.gen.TipHash())
	if err != nil {
		t.Fatal(err)
	}
	blk, err := w.gen.BuildCandidateBlockForRoundWithExam(w.keys[prop.Address], 0, ts, exam)
	if err != nil {
		t.Fatalf("h=%d build: %v", h, err)
	}
	blk = blk.Clone()
	var votes []ledger.CommitVote
	for _, v := range vs.Validators {
		cv, err := ledger.SignBFTVote(w.keys[v.Address], w.gen.GenesisHash(), h, 0, ledger.VoteTypeCommit, blk.Hash())
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, cv)
	}
	blk.QC = &ledger.QuorumCertificate{Height: h, Round: 0, BlockHash: blk.Hash(), Votes: votes}
	if err := w.gen.ApplyBlock(blk); err != nil {
		t.Fatalf("h=%d apply: %v", h, err)
	}
	w.blocks = append(w.blocks, blk)
	return blk
}

// r15BuildWorld seals 22 BFT blocks: full epoch 1 (transfer, stake => validator
// set change, commit, bootstrap-style txs, evidence slash, exam, reveal,
// challenge, ratchet), and stagnant epoch 2 across the epoch boundary.
func r15BuildWorld(t *testing.T) *r15World {
	t.Helper()
	sched := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	policy.SignificanceBatchBytes = 4
	policy.SignificanceMinBatches = 2
	w := &r15World{keys: map[ncrypto.Address]*ncrypto.KeyPair{}}
	bals := map[ncrypto.Address]uint64{}
	var vals []ledger.Validator
	for i := 0; i < 4; i++ {
		kp := p2pSecKey(t, fmt.Sprintf("r15b2-v%d", i))
		w.keys[kp.Address] = kp
		vals = append(vals, ledger.Validator{Address: kp.Address, PubKey: kp.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE})
		bals[kp.Address] = 5_000 * protocol.NoetsPerNOE
	}
	mk := func(l string) *ncrypto.KeyPair {
		kp := p2pSecKey(t, "r15b2-"+l)
		w.keys[kp.Address] = kp
		bals[kp.Address] = 5_000 * protocol.NoetsPerNOE
		return kp
	}
	alice, bob, staker, staker2 := mk("alice"), mk("bob"), mk("staker"), mk("staker2")
	vs, err := ledger.NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	gkp := w.keys[vals[0].Address]
	w.newChain = func() *ledger.Chain {
		c, err := ledger.NewChainWithCommittee(sched, policy, gkp, bals, testfixtures.NewGenesisUniformBrain(), vs)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.EnableDynamicStakedBFT(); err != nil {
			t.Fatal(err)
		}
		return c
	}
	w.gen = w.newChain()
	nonces := map[ncrypto.Address]uint64{}
	const fee = ledger.DefaultMinMempoolFeeNoets
	next := func(kp *ncrypto.KeyPair) uint64 { n := nonces[kp.Address]; nonces[kp.Address]++; return n }
	submit := func(tx *ledger.Tx, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if err := w.gen.SubmitTx(tx); err != nil {
			t.Fatal(err)
		}
	}
	m1 := testfixtures.NewBigramBrain()
	nA := ncrypto.DomainHash("r15b2-n", []byte("alice"))
	com := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{MinerAddr: alice.Address, Tier: policy.Tier.TierID, Epoch: 1, ArchHash: m1.ArchHash(), WeightRoot: m1.WeightRoot(), Nonce: nA})
	sc, err := ncrypto.SignCommitment(alice, policy.Tier.TierID, 1, policy.MinBondNoets, com)
	if err != nil {
		t.Fatal(err)
	}
	submit(ledger.NewTransferTx(alice, bob.Address, 15*protocol.NoetsPerNOE, fee, next(alice)))
	submit(ledger.NewCommitTx(alice, sc, fee, next(alice)))
	submit(ledger.NewValidatorStakeTx(staker, 600*protocol.NoetsPerNOE, fee, next(staker)))
	submit(ledger.NewValidatorStakeTx(staker2, 700*protocol.NoetsPerNOE, fee, next(staker2)))
	ts := int64(1796960000)
	var examBH ncrypto.Hash
	for h := uint64(1); h <= 22; h++ {
		var exam *ledger.BlockExamPayload
		if h == 6 {
			exam, _ = makeDeterministicExamPayload(1, 0, w.gen.TipHash())
			examBH = w.gen.TipHash()
		}
		switch h {
		case 2:
			bn := ncrypto.DomainHash("r15b2-n", []byte("bob"))
			gb := testfixtures.NewGenesisUniformBrain()
			bc := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{MinerAddr: bob.Address, Tier: policy.Tier.TierID, Epoch: 1, ArchHash: gb.ArchHash(), WeightRoot: gb.WeightRoot(), Nonce: bn})
			bsc, err := ncrypto.SignCommitment(bob, policy.Tier.TierID, 1, 0, bc)
			if err != nil {
				t.Fatal(err)
			}
			tk := protocol.MineGenesisTicket(bob.Address, 1, policy.Tier.TierID, bc, policy.BootstrapDifficultyBits+8)
			submit(ledger.NewBootstrapCommitTx(bob, bsc, &tk, fee, next(bob)))
		case 13:
			gh := w.gen.GenesisHash()
			hA, hB := ncrypto.DomainHash("r15b2-ev", []byte("A")), ncrypto.DomainHash("r15b2-ev", []byte("B"))
			vA, _ := ledger.SignPrevote(staker, gh, 12, 0, hA)
			vB, _ := ledger.SignPrevote(staker, gh, 12, 0, hB)
			if err := w.gen.SubmitEvidence(&ledger.EquivocationEvidence{GenesisHash: gh, Height: 12, VoteType: ledger.VoteTypePrevote, BlockHashA: hA, BlockHashB: hB, OffenderPubKey: staker.PublicKeyBytes(), VoteA: vA, VoteB: vB}); err != nil {
				t.Fatal(err)
			}
		case 3:
			submit(ledger.NewTransferTx(bob, alice.Address, 3, fee, next(bob)))
			submit(ledger.NewTransferTx(alice, bob.Address, 5, fee, next(alice)))
		case 5:
			submit(ledger.NewValidatorUnstakeTx(staker2, 700*protocol.NoetsPerNOE, fee, next(staker2)))
		case 7:
			ep, _ := makeDeterministicExamPayload(1, 0, examBH)
			can, _ := evalvm.Evaluate(m1, ep.CanaryExam(), policy.Tier)
			full, _ := evalvm.Evaluate(m1, ep.FullExam(), policy.Tier)
			rev, err := protocol.SignReveal(alice, policy.Tier.TierID, 1, m1, nA, can.LossInt64, full.LossInt64, full.TraceRoot, full.StepCheckpoints)
			if err != nil {
				t.Fatal(err)
			}
			submit(ledger.NewRevealTx(alice, rev, fee, next(alice)))
		case 9:
			submit(ledger.NewChallengeTx(bob, 1, policy.Tier.TierID, fee, next(bob)))
		case 12:
			submit(ledger.NewTransferTx(alice, bob.Address, 7, fee, next(alice)))
		}
		w.r15Seal(t, ts+int64(h)*3, exam)
	}
	return w
}

type r15Mut struct {
	path string
	wb   *WireBlock
}

// r15Mutations walks every exported leaf of a WireBlock (body + header + QC) and
// yields one re-decoded WireBlock per single-field mutation.
func r15Mutations(t *testing.T, blk *ledger.Block) []r15Mut {
	t.Helper()
	var out []r15Mut
	fresh := func() *WireBlock {
		wb, err := toWireBlock(blk.Clone())
		if err != nil {
			t.Fatal(err)
		}
		return wb
	}
	nav := func(root reflect.Value, steps []int) reflect.Value {
		v := root
		for _, s := range steps {
			for v.Kind() == reflect.Pointer {
				v = v.Elem()
			}
			if v.Kind() == reflect.Struct {
				v = v.Field(s)
			} else {
				v = v.Index(s)
			}
		}
		return v
	}
	emit := func(path string, steps []int, f func(v reflect.Value)) {
		wb := fresh()
		f(nav(reflect.ValueOf(wb), steps))
		out = append(out, r15Mut{path, wb})
	}
	brain, _ := miner.EncodeBrain(testfixtures.NewSpamGarbageBrain())
	var walk func(path string, steps []int, v reflect.Value)
	walk = func(path string, steps []int, v reflect.Value) {
		steps = append([]int(nil), steps...)
		switch v.Kind() {
		case reflect.Pointer:
			if v.IsNil() {
				emit(path+"=new", steps, func(x reflect.Value) {
					x.Set(reflect.New(x.Type().Elem()))
					if rv, ok := x.Interface().(*WireReveal); ok {
						rv.BrainNOE = brain
					}
				})
				return
			}
			emit(path+"=nil", steps, func(x reflect.Value) { x.SetZero() })
			walk(path, steps, v.Elem())
		case reflect.Struct:
			for i := 0; i < v.NumField(); i++ {
				if v.Type().Field(i).IsExported() {
					walk(path+"."+v.Type().Field(i).Name, append(steps, i), v.Field(i))
				}
			}
		case reflect.Slice:
			n := v.Len()
			if n > 0 {
				emit(path+"=nil", steps, func(x reflect.Value) { x.SetZero() })
				emit(path+"=droplast", steps, func(x reflect.Value) { x.Set(x.Slice(0, n-1)) })
				emit(path+"=duplast", steps, func(x reflect.Value) { x.Set(reflect.Append(x, x.Index(n-1))) })
			} else {
				emit(path+"=appendzero", steps, func(x reflect.Value) { x.Set(reflect.Append(x, reflect.Zero(x.Type().Elem()))) })
			}
			if v.Type().Elem().Kind() == reflect.Uint8 || v.Type().Elem().Kind() == reflect.Uint32 || v.Type().Elem().Kind() == reflect.Array {
				if n > 0 {
					walk(path+"[0]", append(steps, 0), v.Index(0))
				}
				return
			}
			for i := 0; i < n; i++ {
				walk(fmt.Sprintf("%s[%d]", path, i), append(steps, i), v.Index(i))
			}
		case reflect.Array:
			walk(path+"[0]", append(steps, 0), v.Index(0))
		case reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			emit(path+"^1", steps, func(x reflect.Value) { x.SetUint(x.Uint() ^ 1) })
		case reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Int:
			emit(path+"^1", steps, func(x reflect.Value) { x.SetInt(x.Int() ^ 1) })
		case reflect.String:
			emit(path+"=x", steps, func(x reflect.Value) { x.SetString("relay-chosen") })
			emit(path+"=empty", steps, func(x reflect.Value) { x.SetString("") })
			emit(path+"=badutf8", steps, func(x reflect.Value) { x.SetString("\xff\xfe") })
		case reflect.Bool:
			emit(path+"!", steps, func(x reflect.Value) { x.SetBool(!x.Bool()) })
		default:
			t.Fatalf("unhandled kind %s at %s", v.Kind(), path)
		}
	}
	walk("blk", nil, reflect.ValueOf(fresh()).Elem())
	return out
}

// r15Stages12 mirrors the sync path's stages 1 and 2 against chain c.
func r15Stages12(c *ledger.Chain, blk *ledger.Block) error {
	if blk.Header.Height != c.Height()+1 || blk.Header.PrevHash != c.TipHash() {
		return fmt.Errorf("link")
	}
	if err := ledger.VerifyQuorumCertificate(c.Validators(), c.GenesisHash(), blk.Header, blk.QC); err != nil {
		return err
	}
	s := c.Schedule()
	return validateBlockBodyStateless(blk, &s, false)
}

// Exhaustive single-field relay mutation of genuine QC blocks over two epochs:
// anything that survives stages 1+2 but makes PrepareBlock fail on the SAME
// block is a one-message remote halt. Survivors that pass PrepareBlock are then
// followed by the remaining honest blocks to enumerate delayed halts (v10 gap).
func TestAuditR15B2_RelayMutationImmediateAndDelayedRemoteHalt(t *testing.T) {
	w := r15BuildWorld(t)
	victim := w.newChain()
	total, surv := 0, 0
	delayed := map[string]string{}
	harmless := map[string]int{}
	for i, blk := range w.blocks {
		if err := r15Stages12(victim, blk); err != nil {
			t.Fatalf("honest h=%d fails stages 1/2: %v", blk.Header.Height, err)
		}
		for _, m := range r15Mutations(t, blk) {
			total++
			mb, err := fromWireBlock(m.wb)
			if err != nil || r15Stages12(victim, mb) != nil {
				continue // peer fault
			}
			surv++
			key := fmt.Sprintf("h%d %s", blk.Header.Height, m.path)
			dry, err := victim.PrepareBlock(mb)
			if err != nil {
				t.Errorf("IMMEDIATE REMOTE HALT: %s passes QC+link+gate, PrepareBlock: %v", key, err)
				continue
			}
			raw, err := EncodeBlock(mb)
			if err != nil {
				t.Errorf("IMMEDIATE REMOTE HALT (persist encode): %s: %v", key, err)
				continue
			}
			if _, err := DecodeBlock(raw); err != nil {
				t.Errorf("RESTART BRICK: %s persisted but undecodable: %v", key, err)
			}
			halted := false
			for _, nb := range w.blocks[i+1:] {
				if err := dry.ApplyBlock(nb); err != nil {
					delayed[key] = fmt.Sprintf("halts at h=%d: %v", nb.Header.Height, err)
					halted = true
					break
				}
			}
			if !halted {
				harmless[key]++
			}
		}
		if err := victim.ApplyBlock(blk); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("mutations=%d survivors(stage1+2)=%d delayedHalt=%d neverHalt=%d", total, surv, len(delayed), len(harmless))
	var ks []string
	for k := range delayed {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	for _, k := range ks {
		t.Logf("DELAYED HALT (known v10 class?): %s -> %s", k, delayed[k])
	}
	ks = ks[:0]
	for k := range harmless {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	for _, k := range ks {
		t.Logf("uncommitted, no halt: %s", k)
	}
}

func r15Node(t *testing.T, id string, ch *ledger.Chain) *PeerNode {
	t.Helper()
	pn := NewPeerNode(id, ch)
	pn.DisableAutoTimers = true
	pn.DisablePBTSClock = true
	if err := pn.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pn.Close() })
	return pn
}

// r15ConnTo returns s's own connection to dst (PEX auto-dial adds sender<->sender links).
func r15ConnTo(t *testing.T, s, dst *PeerNode) *peerConn {
	t.Helper()
	var out *peerConn
	waitExamCond(t, 5*time.Second, func() bool {
		for _, pc := range s.connectedPeers(nil) {
			if pc.dialedAddr == dst.Addr() {
				out = pc
				return true
			}
		}
		return false
	}, s.ID+" connected to "+dst.ID)
	return out
}

func r15Scores(p *PeerNode) (max int, banned int) {
	p.peersMu.RLock()
	defer p.peersMu.RUnlock()
	for pc := range p.peers {
		if pc.score > max {
			max = pc.score
		}
	}
	return max, len(p.bannedIPs)
}

// Same valid blocks delivered concurrently by many connections through all
// heights, including a validator-set change and the epoch boundary, mixed with
// stale and future replays and a concurrent commitWithQC of the same block.
func TestAuditR15B2_ConcurrentDuplicateDeliveryNeverHaltsOrPenalizes(t *testing.T) {
	w := r15BuildWorld(t)
	victim := r15Node(t, "r15-dup-victim", w.newChain())
	const n = 8
	var senders []*PeerNode
	for i := 0; i < n; i++ {
		s := r15Node(t, fmt.Sprintf("r15-dup-s%d", i), w.newChain())
		if err := s.Connect(victim.Addr()); err != nil {
			t.Fatal(err)
		}
		senders = append(senders, s)
	}
	waitExamCond(t, 5*time.Second, func() bool { return victim.PeerCount() >= n }, "connected")
	var conns []*peerConn
	for _, s := range senders {
		conns = append(conns, r15ConnTo(t, s, victim))
	}
	for i, blk := range w.blocks {
		wb, err := toWireBlock(blk)
		if err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		for k, pc := range conns {
			wg.Add(1)
			go func(k int, pc *peerConn) {
				defer wg.Done()
				<-start
				if k%3 == 1 && i > 0 {
					old, _ := toWireBlock(w.blocks[i-1])
					_ = pc.send(MsgBlock, old)
				}
				_ = pc.send(MsgBlock, wb)
				if k%3 == 2 && i+2 < len(w.blocks) {
					fut, _ := toWireBlock(w.blocks[i+2])
					_ = pc.send(MsgBlock, fut)
				}
			}(k, pc)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, _ = victim.commitWithQC(blk.Clone(), blk.QC.Clone())
		}()
		close(start)
		wg.Wait()
		waitExamCond(t, 10*time.Second, func() bool { return victim.Height() >= blk.Header.Height || victim.FatalError() != nil }, "height")
		if ferr := victim.FatalError(); ferr != nil {
			t.Fatalf("h=%d REMOTE HALT by duplicate delivery: %v", blk.Header.Height, ferr)
		}
	}
	time.Sleep(200 * time.Millisecond)
	max, banned := r15Scores(victim)
	t.Logf("victim h=%d maxScore=%d banned=%d rejected=%d peers=%d", victim.Height(), max, banned, victim.RejectedBlocks(), victim.PeerCount())
	if victim.FatalError() != nil || max != 0 || banned != 0 || victim.PeerCount() < n {
		t.Fatalf("honest duplicates penalized or halted: fatal=%v score=%d banned=%d", victim.FatalError(), max, banned)
	}
	for _, s := range senders {
		if s.FatalError() != nil {
			t.Fatalf("sender %s halted: %v", s.ID, s.FatalError())
		}
	}
}

// Byzantine replays over the real socket: every mutation that fails stage 1/2
// must only cost the sender, never the node, while racing the honest copy.
func TestAuditR15B2_ByzantineTamperedRaceOverTCPNoHalt(t *testing.T) {
	w := r15BuildWorld(t)
	victim := NewPeerNode("r15-byz-victim", w.newChain())
	victim.DisableAutoTimers = true
	victim.DisablePBTSClock = true
	victim.BanThreshold = 1 << 30
	if err := victim.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = victim.Close() })
	honest := r15Node(t, "r15-byz-honest", w.newChain())
	byz := r15Node(t, "r15-byz-evil", w.newChain())
	for _, s := range []*PeerNode{honest, byz} {
		if err := s.Connect(victim.Addr()); err != nil {
			t.Fatal(err)
		}
	}
	waitExamCond(t, 5*time.Second, func() bool { return victim.PeerCount() >= 2 }, "connected")
	hc, bc := r15ConnTo(t, honest, victim), r15ConnTo(t, byz, victim)
	ref := w.newChain()
	sent := 0
	for _, blk := range w.blocks[:12] {
		var bad []*WireBlock
		for k, m := range r15Mutations(t, blk) {
			mb, err := fromWireBlock(m.wb)
			if k%7 == 0 && (err != nil || r15Stages12(ref, mb) != nil) {
				bad = append(bad, m.wb)
			}
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for _, b := range bad {
				_ = bc.send(MsgBlock, b)
			}
		}()
		sent += len(bad)
		wb, _ := toWireBlock(blk)
		go func() {
			defer wg.Done()
			// Release the honest copy only once tampered copies are being judged.
			r0 := victim.RejectedBlocks()
			for dl := time.Now().Add(3 * time.Second); victim.RejectedBlocks() < r0+3 && time.Now().Before(dl); {
				time.Sleep(time.Millisecond)
			}
			_ = hc.send(MsgBlock, wb)
		}()
		wg.Wait()
		waitExamCond(t, 10*time.Second, func() bool { return victim.Height() >= blk.Header.Height || victim.FatalError() != nil }, "height")
		if err := victim.FatalError(); err != nil {
			t.Fatalf("REMOTE HALT h=%d: %v", blk.Header.Height, err)
		}
		if err := ref.ApplyBlock(blk); err != nil {
			t.Fatal(err)
		}
	}
	scores := map[string]int{}
	victim.peersMu.RLock()
	for pc := range victim.peers {
		scores[pc.remoteID] = pc.score
	}
	victim.peersMu.RUnlock()
	t.Logf("tampered sent=%d scores=%v rejected=%d", sent, scores, victim.RejectedBlocks())
	if victim.RejectedBlocks() < 24 || scores["r15-byz-evil"] == 0 {
		t.Fatalf("vacuous: tampered blocks never judged (rejected=%d)", victim.RejectedBlocks())
	}
	if scores["r15-byz-honest"] != 0 {
		t.Fatalf("honest charged: %v", scores)
	}
}

// Devnet / no-validator-set mode: no QC exists, so execution failure must be a
// peer fault (any key can self-sign a block) and must never halt.
func TestAuditR15B2_DevnetNoValidatorSetModes(t *testing.T) {
	sched := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	prop, evil := p2pSecKey(t, "r15-dev-prop"), p2pSecKey(t, "r15-dev-evil")
	newChain := func() *ledger.Chain {
		c, err := ledger.NewChain(sched, policy, prop, map[ncrypto.Address]uint64{prop.Address: 1000 * protocol.NoetsPerNOE}, testfixtures.NewGenesisUniformBrain())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	src := newChain()
	var blocks []*ledger.Block
	for h := int64(1); h <= 12; h++ {
		b, err := src.ProduceBlock(prop, 2000+3*h)
		if err != nil {
			t.Fatal(err)
		}
		blocks = append(blocks, b)
	}
	victim := NewPeerNode("r15-dev-victim", newChain())
	victim.BanThreshold = 1 << 30
	if err := victim.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = victim.Close() })
	const n = 6
	var conns []*peerConn
	for i := 0; i < n; i++ {
		s := r15Node(t, fmt.Sprintf("r15-dev-s%d", i), newChain())
		if err := s.Connect(victim.Addr()); err != nil {
			t.Fatal(err)
		}
		conns = append(conns, r15ConnTo(t, s, victim))
	}
	waitExamCond(t, 5*time.Second, func() bool { return victim.PeerCount() >= n }, "connected")
	send := func(pc *peerConn, b *ledger.Block) {
		wb, err := toWireBlock(b)
		if err != nil {
			t.Error(err)
			return
		}
		_ = pc.send(MsgBlock, wb)
	}
	for i, b := range blocks {
		// evil: self-signed foreign-proposer block, and genuine-proposer-sig-less root forgery.
		f := b.Clone()
		f.Header.Proposer = evil.Address
		auditR13B2Resign(t, evil, f)
		g := b.Clone()
		g.Header.StateRoot[0] ^= 1
		send(conns[0], f)
		send(conns[0], g)
		if i == 0 {
			// A forgery arriving after the honest copy committed is a stale height and
			// is skipped uncharged. Let the first round's forgery be judged before any
			// honest copy is sent; later rounds keep racing.
			waitExamCond(t, 10*time.Second, func() bool {
				victim.peersMu.RLock()
				defer victim.peersMu.RUnlock()
				for pc := range victim.peers {
					if pc.remoteID == "r15-dev-s0" {
						return pc.score > 0
					}
				}
				return false
			}, "forger charged")
		}
		var wg sync.WaitGroup
		for _, pc := range conns[1:] {
			wg.Add(1)
			go func(pc *peerConn) { defer wg.Done(); send(pc, b) }(pc)
		}
		wg.Wait()
		waitExamCond(t, 10*time.Second, func() bool { return victim.Height() >= b.Header.Height || victim.FatalError() != nil }, "height")
	}
	time.Sleep(200 * time.Millisecond)
	if err := victim.FatalError(); err != nil {
		t.Fatalf("devnet remote halt: %v", err)
	}
	victim.peersMu.RLock()
	defer victim.peersMu.RUnlock()
	scores := map[string]int{}
	for pc := range victim.peers {
		scores[pc.remoteID] = pc.score
	}
	t.Logf("devnet scores=%v", scores)
	for id, s := range scores {
		if id != "r15-dev-s0" && s != 0 {
			t.Errorf("honest %s charged %d", id, s)
		}
	}
	if scores["r15-dev-s0"] == 0 {
		t.Errorf("forger not charged")
	}
}

// End-to-end over TCP: a relay pads the uncommitted, unbounded ExamPayload.Name
// of a genuine H_exam+1 QC block. The frame is legal, stages 1-3 pass, and the
// victim persists a record larger than the LoadBlocks cap (p2p.MaxFrameBytes).
func TestAuditR15B2_ExamNamePaddingOversizesPersistedRecord(t *testing.T) {
	w := r15BuildWorld(t)
	victim := r15Node(t, "r15-pad-victim", w.newChain())
	recSize := map[uint64]int{}
	victim.OnPersistBlockLocked = func(b *ledger.Block) error {
		raw, err := EncodeBlock(b)
		recSize[b.Header.Height] = len(raw)
		return err
	}
	relay := r15Node(t, "r15-pad-relay", w.newChain())
	if err := relay.Connect(victim.Addr()); err != nil {
		t.Fatal(err)
	}
	pc := r15ConnTo(t, relay, victim)
	for _, blk := range w.blocks[:5] {
		wb, _ := toWireBlock(blk)
		_ = pc.send(MsgBlock, wb)
		waitHeight(t, victim, blk.Header.Height)
	}
	type trimmed struct { // field subset => smaller gob descriptors than WireBlock
		Header         ledger.BlockHeader
		ExamPayload    *ledger.BlockExamPayload
		ProposerPubKey []byte
		ProposerSig    []byte
		QC             *ledger.QuorumCertificate
	}
	b6 := w.blocks[5].Clone()
	mk := func(n int) trimmed {
		ep := b6.ExamPayload.Clone()
		ep.Name = strings.Repeat("a", n)
		return trimmed{b6.Header, ep, b6.ProposerPubKey, b6.ProposerSig, b6.QC}
	}
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(mk(1 << 20)); err != nil {
		t.Fatal(err)
	}
	over := buf.Len() - 1<<20
	if err := pc.send(MsgBlock, mk(MaxFrameBytes-1-over-8)); err != nil {
		t.Fatalf("relay frame refused locally: %v", err)
	}
	// With Round-15 P0 #2 whole-block re-encoding gate active, victim MUST reject
	// the padded copy as a recoverable peer fault (never persisting > MaxEncodedBlockBytes
	// and never halting). After verifying rejection, send the honest copy and verify
	// clean commit at height 6.
	waitExamCond(t, 60*time.Second, func() bool { return victim.RejectedBlocks() >= 1 }, "padded block rejected")
	if ferr := victim.FatalError(); ferr != nil {
		t.Fatalf("padded block caused fatal stop instead of peer fault: %v", ferr)
	}
	victim.chainMu.RLock()
	gotPadded := recSize[6]
	victim.chainMu.RUnlock()
	if gotPadded > MaxFrameBytes || gotPadded != 0 {
		t.Errorf("RESTART BRICK: victim persisted %d-byte padded record > LoadBlocks cap %d", gotPadded, MaxFrameBytes)
	}
	wb6, err := toWireBlock(w.blocks[5])
	if err != nil {
		t.Fatal(err)
	}
	if err := pc.send(MsgBlock, wb6); err != nil {
		t.Fatal(err)
	}
	waitHeight(t, victim, 6)
	victim.chainMu.RLock()
	got := recSize[6]
	victim.chainMu.RUnlock()
	t.Logf("victim h=%d fatal=%v persisted record=%d bytes, gate cap=%d, load cap=%d", victim.Height(), victim.FatalError(), got, MaxEncodedBlockBytes, MaxFrameBytes)
	if got == 0 || got > MaxEncodedBlockBytes {
		t.Errorf("honest block persisted size=%d outside (0, %d]", got, MaxEncodedBlockBytes)
	}
}
