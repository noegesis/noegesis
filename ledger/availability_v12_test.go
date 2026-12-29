package ledger

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/protocol"
)

type d6Fixture struct {
	start, open *AvailabilityStateV12
	set         *ValidatorSet
	keys        []*ncrypto.KeyPair
	reveals     []*ManifestRevealTxV12
	ids         []ncrypto.Hash
	brains      map[ncrypto.Hash]*evalvm.Brain
}

func d6Next(t *testing.T, s *AvailabilityStateV12, b DistributionBlockV12, ready *PreparedEvaluationV12) *AvailabilityStateV12 {
	t.Helper()
	before := s.StateRoot()
	next, err := s.ApplyBlock(b, nil, ready)
	if err != nil || next == nil || s.StateRoot() != before {
		t.Fatalf("block %d: %v or mutated parent", b.Height, err)
	}
	return next
}

func d6Reject(t *testing.T, s *AvailabilityStateV12, b DistributionBlockV12, p *PreparedEvaluationV12, want error) {
	t.Helper()
	before := s.StateRoot()
	next, err := s.ApplyBlock(b, nil, p)
	if next != nil || err == nil || want != nil && !errors.Is(err, want) || s.StateRoot() != before {
		t.Fatalf("block %d: got %v want %v or mutated parent", b.Height, err, want)
	}
}

func d6Block(h uint64, txs ...*AttestationTxV12) DistributionBlockV12 {
	return DistributionBlockV12{Height: h, Timestamp: int64(h), Attestations: txs, Proposer: ncrypto.Address{77}}
}

func d6FixtureFor(t *testing.T, invalid bool) *d6Fixture { return d6Build(t, invalid, false) }
func d6Build(t *testing.T, invalid, free bool) *d6Fixture {
	t.Helper()
	keys := v11LCGetSortedKeys(t, 6)
	f := &d6Fixture{keys: keys, brains: make(map[ncrypto.Hash]*evalvm.Brain)}
	bond, com := v11SWNewChain(t, keys[:3], []uint64{200 * protocol.NoetsPerNOE, 200 * protocol.NoetsPerNOE, 200 * protocol.NoetsPerNOE}, 10, 5000)
	var vals []Validator
	for i, k := range keys {
		bond.Ledger.Mint(k.Address, 2*bond.Policy.MinBondNoets+1000)
		if i < 3 {
			vals = append(vals, Validator{Address: k.Address, PubKey: k.PublicKeyBytes(), VotingPower: []uint64{4, 1, 1}[i]})
		}
	}
	var err error
	f.set, err = NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	base := testfixtures.NewGenesisUniformBrain()
	epoch, err := protocol.NewEpochEngineV11(7, bond.Policy, bond.Ledger, base)
	if err != nil {
		t.Fatal(err)
	}
	exam := &BlockExamPayload{Name: "d6", CanaryTokens: []uint32{0, 1, 2, 3, 0}, FullTokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3, 0}}
	for i, miner := range keys[3:5] {
		brain := testfixtures.NewBigramBrain()
		if i == 1 {
			brain = base.Clone()
		}
		can, err := evalvm.EvaluateV11(brain, exam.CanaryExam(), bond.Policy.Tier)
		if err != nil {
			t.Fatal(err)
		}
		full, err := evalvm.EvaluateV11(brain, exam.FullExam(), bond.Policy.Tier)
		if err != nil {
			t.Fatal(err)
		}
		if invalid && i == 0 {
			brain.Program.RegisterDims[0] = 3
		}
		m := &BrainManifestV1{TierID: bond.Policy.Tier.TierID, Name: brain.Name, Program: brain.Program.Encode(), WeightRoot: brain.WeightRoot(), NumTensors: uint32(len(brain.Weights.Tensors))}
		for _, tensor := range brain.Weights.Tensors {
			m.TotalPayloadBytes += 4 * uint64(len(tensor.Values))
			m.TotalChunks += uint64(tensor.NumChunks())
		}
		claims := protocol.RevealSubmission{Epoch: 7, Tier: m.TierID, Nonce: [32]byte{byte(i + 1)}, ClaimedCanaryLoss: can.LossInt64, ClaimedFullLoss: full.LossInt64, ClaimedTraceRoot: full.TraceRoot}
		hash := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{MinerAddr: miner.Address, Epoch: 7, Tier: m.TierID, ArchHash: brain.ArchHash(), WeightRoot: m.WeightRoot, Nonce: claims.Nonce})
		amount := bond.Policy.MinBondNoets
		if free && i == 1 {
			amount = 0
		}
		signed, err := ncrypto.SignCommitment(miner, m.TierID, 7, amount, hash)
		if err != nil {
			t.Fatal(err)
		}
		if amount == 0 {
			bits, _, err := epoch.RequiredFreeEntryDifficulty()
			if err != nil {
				t.Fatal(err)
			}
			ticket := protocol.MineGenesisTicket(miner.Address, 7, m.TierID, hash, bits)
			if err := epoch.SubmitBootstrapCommitment(signed, ticket); err != nil {
				t.Fatal(err)
			}
		} else if err := epoch.SubmitCommitment(signed); err != nil {
			t.Fatal(err)
		}
		tx, err := SignManifestRevealV12(miner, m, claims, 11, 0)
		if err != nil {
			t.Fatal(err)
		}
		f.reveals = append(f.reveals, tx)
		key := CandidateKeyV12(7, miner.Address, ncrypto.DomainHash(domainManifestV1, tx.Manifest))
		f.ids = append(f.ids, key)
		f.brains[key] = brain
	}
	if err := epoch.FinalizeFutureRealityV11(ncrypto.Hash{42}, exam.CanaryExam(), exam.FullExam()); err != nil {
		t.Fatal(err)
	}
	common := StateRootInputV11{Bonding: bond, Committee: com, BaselineArchHash: base.ArchHash(), BaselineWeightRoot: base.WeightRoot()}
	pol := ManifestPolicyV12{TierID: bond.Policy.Tier.TierID, MaxCandidatesPerEpoch: 16, MaxWeightBytes: 65536, MaxRegisterBytes: 65536, MaxProgramOps: 100, MaxEpochWeightBytes: 1 << 20, AvailabilityFeeNoetsPerMiB: 17}
	w := AvailabilityWindowV12{Exam: 5, Reveal: 7, Avail: 10, Canary: 12, Final: 14, MinReveal: 2, MinAvailability: 3, MinCanary: 2, MinChallenge: 2}
	f.start, err = NewAvailabilityV12(common, epoch, pol, w, 5)
	if err != nil {
		t.Fatal(err)
	}
	s := d6Next(t, f.start, d6Block(6), nil)
	b := d6Block(7)
	b.Reveals = f.reveals
	f.open, err = s.ApplyBlock(b, &CommitteeStateV11{Tip: 6, Validators: f.set, NextValidators: com.Validators}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *d6Fixture) sign(t *testing.T, k int, ids ...ncrypto.Hash) *AttestationTxV12 {
	t.Helper()
	keys := slices.Clone(ids)
	slices.SortFunc(keys, func(a, b ncrypto.Hash) int { return bytes.Compare(a[:], b[:]) })
	tx, err := f.open.SignAttestation(f.keys[k], keys, f.brains, 11)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

func TestD6GoldenAndSignature(t *testing.T) {
	g := d5Golden(t)
	var ids []ncrypto.Hash
	for _, name := range []string{"CandidateA", "CandidateB"} {
		b, err := hex.DecodeString(g[name])
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, ncrypto.Hash(b))
	}
	a := &AvailabilityAttest{Epoch: 7, Candidates: ids}
	raw, err := a.encode(2)
	if err != nil || hex.EncodeToString(raw) != g["Attest"] {
		t.Fatal("G6", err)
	}
	f := d6FixtureFor(t, false)
	tx := f.sign(t, 0, f.ids...)
	tx.Attest = a
	pre, err := tx.signBytes(2)
	if err != nil || hex.EncodeToString(pre[len(pre)-32:]) != g["AttestHash"] {
		t.Fatal("G6 payload", err)
	}
	tx = f.sign(t, 0, f.ids...)
	raw, err = tx.CanonicalBytes(2)
	n, err2 := tx.EstimateBytes(2)
	base, _ := CanonicalTxBytes(&tx.Envelope)
	opt, _ := tx.Attest.encode(2)
	if err != nil || err2 != nil || n != uint64(len(raw)) || !bytes.Equal(raw, append(base, opt...)) {
		t.Fatal("canonical bytes")
	}
	hash, err := tx.WTxIDV12(2)
	if err != nil || hash != ncrypto.DomainHash(DomainWTxIDV1, raw) || tx.Verify(2) != nil || VerifyTxV11(&tx.Envelope) == nil {
		t.Fatal("attestation leaked into v11 or failed verification")
	}
	if tx.Verify(1) == nil {
		t.Fatal("candidate cap")
	}
	for _, bad := range []func(*AttestationTxV12){
		func(x *AttestationTxV12) { x.Attest = nil },
		func(x *AttestationTxV12) { x.Attest.Candidates = nil },
		func(x *AttestationTxV12) { slices.Reverse(x.Attest.Candidates) },
		func(x *AttestationTxV12) { x.Attest.Candidates[0] = x.Attest.Candidates[1] },
		func(x *AttestationTxV12) { x.Attest.Candidates[1][31] ^= 1 },
		func(x *AttestationTxV12) { x.Attest.Epoch++ },
		func(x *AttestationTxV12) { x.Envelope.Type = TxTransfer },
		func(x *AttestationTxV12) { x.Envelope.Signature[0] ^= 1 },
		func(x *AttestationTxV12) { x.Envelope.SenderPubKey[0] ^= 1 },
		func(x *AttestationTxV12) { x.Envelope.Sender[0] ^= 1 },
		func(x *AttestationTxV12) { x.Envelope.Nonce++ },
		func(x *AttestationTxV12) { x.Envelope.Fee++ },
		func(x *AttestationTxV12) { x.Envelope.Amount = 1 },
		func(x *AttestationTxV12) { x.Envelope.To[0] = 2 },
		func(x *AttestationTxV12) { x.Envelope.Commitment = &ncrypto.SignedCommitment{} },
		func(x *AttestationTxV12) { x.Envelope.GenesisTicket = &protocol.GenesisTicket{} },
		func(x *AttestationTxV12) { x.Envelope.Reveal = &protocol.RevealSubmission{} },
		func(x *AttestationTxV12) { x.Envelope.ChallengeTier = 1 },
		func(x *AttestationTxV12) { x.Envelope.ChallengeEpoch = 1 },
	} {
		x := f.sign(t, 0, f.ids...)
		bad(x)
		if x.Verify(16) == nil {
			t.Fatal("invalid envelope accepted")
		}
	}
}

func TestD6QuorumAndReplay(t *testing.T) {
	f := d6FixtureFor(t, false)
	a, b := f.ids[0], f.ids[1]
	both := f.sign(t, 0, a, b)
	extra := f.sign(t, 1, a)
	f.set.Validators[0].VotingPower = 6
	f.set.Validators[1].PubKey[0] ^= 1
	f.reveals[0].Manifest[0] ^= 1
	f.reveals[0].Envelope.Reveal.ClaimedFullLoss++
	s := d6Next(t, f.open, d6Block(8, both, extra), nil)
	other := d6Next(t, f.open, d6Block(8, extra, both), nil)
	if s.StateRoot() != other.StateRoot() || s.Eligible(a) {
		t.Fatal("order dependence or premature decision")
	}
	addrs := s.Attesters(a)
	if len(addrs) != 2 || bytes.Compare(addrs[0][:], addrs[1][:]) >= 0 {
		t.Fatal("attester order")
	}
	addrs[0][0] ^= 1
	if s.StateRoot() != other.StateRoot() {
		t.Fatal("aliased receipt")
	}
	x := d6Next(t, s, d6Block(9), nil)
	d6Reject(t, x, d6Block(10, extra), nil, ErrTxWindowClosed)
	x = d6Next(t, x, d6Block(10), nil)
	y := d6Next(t, d6Next(t, other, d6Block(9), nil), d6Block(10), nil)
	if !x.Eligible(a) || x.Eligible(b) || x.StateRoot() != y.StateRoot() {
		t.Fatal("5/6 and 4/6 must differ")
	}
	if _, err := x.PrepareEvaluation(nil); !errors.Is(err, ErrWeightsPending) {
		t.Fatal(err)
	}
	delete(f.brains, b)
	job, err := x.PrepareEvaluation(f.brains)
	if err != nil {
		t.Fatal(err)
	}
	if x.StateRoot() != y.StateRoot() {
		t.Fatal("local progress changed eligibility root")
	}
	x = d6Next(t, x, d6Block(11), nil)
	y = d6Next(t, y, d6Block(11), nil)
	d6Reject(t, y, d6Block(12), job, ErrEvaluationPending)
	d6Reject(t, y, d6Block(12), nil, ErrEvaluationPending)
	slow, err := y.PrepareEvaluation(f.brains)
	if err != nil {
		t.Fatal(err)
	}
	x = d6Next(t, x, d6Block(12), job)
	y = d6Next(t, y, d6Block(12), slow)
	if x.StateRoot() != y.StateRoot() {
		t.Fatal("slow replay diverged")
	}
	if status, _ := x.epoch.CandidateStatus(f.keys[4].Address); status != protocol.StatusNonRevealSlash {
		t.Fatal(status)
	}
	if status, _ := x.epoch.CandidateStatus(f.keys[3].Address); status != protocol.StatusPassedCanary {
		t.Fatal(status)
	}
	final, err := x.PrepareEvaluation(nil)
	if err != nil {
		t.Fatal(err)
	}
	x = d6Next(t, x, d6Block(13), nil)
	d6Reject(t, x, d6Block(14), job, ErrEvaluationPending)
	x = d6Next(t, x, d6Block(14), final)
	otherFinal, err := y.PrepareEvaluation(nil)
	if err != nil {
		t.Fatal(err)
	}
	y = d6Next(t, d6Next(t, y, d6Block(13), nil), d6Block(14), otherFinal)
	if x.StateRoot() != y.StateRoot() {
		t.Fatal("settlement path diverged")
	}
	if x.Settlement() == nil || len(x.records) != 0 || x.snapshot != nil || !bytes.Equal(x.extension(), []byte{0}) || x.budget != (ManifestBudgetV12{}) {
		t.Fatal("final cleanup")
	}
	if err := x.common.Bonding.Ledger.CheckConservationFull(); err != nil {
		t.Fatal(err)
	}
	if x.common.Bonding.Ledger.LockedBondOf(f.keys[4].Address) != 0 {
		t.Fatal("ineligible bond escrowed")
	}
	baseBurn := f.start.common.Bonding.Ledger.TotalBurned()
	want := baseBurn + 2*(5+17) + 2*5 + f.start.epoch.Policy().MinBondNoets*f.start.epoch.Policy().NonRevealPenaltyBps/protocol.BasisPoints
	if got := x.common.Bonding.Ledger.TotalBurned(); got != want {
		t.Fatalf("burned %d want %d", got, want)
	}
}

func TestD6CanonicalExtension(t *testing.T) {
	f := d6FixtureFor(t, false)
	s := d6Next(t, f.open, d6Block(8, f.sign(t, 0, f.ids...), f.sign(t, 1, f.ids[0])), nil)
	s = d6Next(t, d6Next(t, s, d6Block(9), nil), d6Block(10), nil)
	var b bytes.Buffer
	put := func(x any) {
		if err := binary.Write(&b, binary.BigEndian, x); err != nil {
			t.Fatal(err)
		}
	}
	put(byte(1))
	put(uint64(7))
	put(byte(1))
	put(f.set.Hash())
	put(byte(1))
	put(uint32(2))
	put(uint64(96))
	for i, tx := range f.reveals {
		put(f.ids[i])
		put(ncrypto.DomainHash(domainManifestV1, tx.Manifest))
		put([]uint64{80, 16}[i])
		put(uint32(2 - i))
		for _, k := range f.keys[:2-i] {
			put(k.Address)
		}
		put(byte(1 - i))
	}
	if !bytes.Equal(s.extension(), b.Bytes()) {
		t.Fatalf("unexpected state bytes %x", s.extension())
	}
	common := ComputeStateRootV11(s.common)
	if s.StateRoot() != ncrypto.DomainHash("noegesis/v1/state-availability", common[:], b.Bytes()) {
		t.Fatal("unbound state")
	}
}
