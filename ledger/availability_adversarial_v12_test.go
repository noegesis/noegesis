package ledger

import (
	"bytes"
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/protocol"
)

// Malicious validators can sign without this node's local safeguards.
func d6Untrusted(t *testing.T, k *ncrypto.KeyPair, epoch, nonce, fee uint64, keys ...ncrypto.Hash) *AttestationTxV12 {
	t.Helper()
	tx := &AttestationTxV12{Envelope: Tx{Sender: k.Address, SenderPubKey: k.PublicKeyBytes(), Type: TxAvailabilityAttest, Nonce: nonce, Fee: fee}, Attest: &AvailabilityAttest{Epoch: epoch, Candidates: keys}}
	pre, err := tx.signBytes(16)
	if err != nil {
		t.Fatal(err)
	}
	tx.Envelope.Signature, err = k.SignDeterministic(ContextTx, pre)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

func TestD6AtomicRejection(t *testing.T) {
	f := d6FixtureFor(t, false)
	a, b := f.ids[0], f.ids[1]
	valid := f.sign(t, 0, a)
	before := f.open.StateRoot()
	outsider := f.keys[5]
	for _, tc := range []struct {
		bad  *AttestationTxV12
		want error
	}{
		{d6Untrusted(t, outsider, 7, 0, 0, a), ErrInvalidAttestation},
		{d6Untrusted(t, f.keys[0], 6, 0, 0, a), ErrInvalidAttestation},
		{d6Untrusted(t, f.keys[0], 7, 1, 0, a), ErrInvalidNonce},
		{d6Untrusted(t, f.keys[0], 7, 0, ^uint64(0), a), ErrInsufficientFunds},
		{d6Untrusted(t, f.keys[0], 7, 0, 0, a, ncrypto.Hash(bytes.Repeat([]byte{255}, 32))), ErrInvalidAttestation},
		{nil, ErrNilTx},
	} {
		d6Reject(t, f.open, d6Block(8, tc.bad), nil, tc.want)
	}
	forged := f.sign(t, 1, b)
	forged.Envelope.Signature[0] ^= 1
	d6Reject(t, f.open, d6Block(8, valid, forged), nil, ncrypto.ErrInvalidSignature)
	d6Reject(t, f.open, d6Block(8, valid, d6Untrusted(t, f.keys[0], 7, 1, 0, a)), nil, ErrInvalidAttestation)
	if f.open.StateRoot() != before || len(f.open.Attesters(a)) != 0 {
		t.Fatal("partial transaction")
	}
	s := d6Next(t, f.open, d6Block(8, valid), nil)
	d6Reject(t, s, d6Block(9, d6Untrusted(t, f.keys[0], 7, 1, 11, a)), nil, ErrInvalidAttestation)
	s = d6Next(t, s, d6Block(9, d6Untrusted(t, f.keys[0], 7, 1, 11, b)), nil)
	if n, _ := s.common.Nonces.Get(f.keys[0].Address); n != 2 {
		t.Fatal(n)
	}
	if got := s.common.Bonding.Ledger.BalanceOf(ncrypto.Address{77}); got != 24 {
		t.Fatal("fee tips", got)
	}
	if _, err := s.SignAttestation(f.keys[1], f.ids[:1], f.brains, 0); err == nil {
		t.Fatal("signed after window")
	}
	d6Reject(t, f.start, d6Block(6, valid), nil, ErrTxWindowClosed)
	early := d6Next(t, f.start, d6Block(6), nil)
	d6Reject(t, early, d6Block(7, valid), nil, ErrTxWindowClosed)
	d6Reject(t, early, d6Block(7), nil, ErrInvalidBlock)
	d6Reject(t, f.open, d6Block(9), nil, ErrChainLinkBroken)
	late := d6Block(8)
	late.Reveals = f.reveals
	d6Reject(t, f.open, late, nil, ErrTxWindowClosed)
	batch := d6Block(6)
	batch.Reveals = []*ManifestRevealTxV12{f.reveals[0], f.reveals[0]}
	d6Reject(t, f.start, batch, nil, protocol.ErrDuplicateReveal)
	batch.Reveals = []*ManifestRevealTxV12{nil}
	d6Reject(t, f.start, batch, nil, ErrNilTx)
	batch.Reveals = f.reveals
	bounded := *f.start
	bounded.policy.MaxCandidatesPerEpoch = 1
	d6Reject(t, &bounded, batch, nil, ErrAvailabilityBudget)
	bounded = *f.start
	bounded.policy.MaxEpochWeightBytes = 95
	d6Reject(t, &bounded, batch, nil, ErrAvailabilityBudget)
}

func TestD6BoundaryClocksAndSnapshot(t *testing.T) {
	f := d6FixtureFor(t, false)
	s := d6Next(t, f.start, d6Block(6), nil)
	h := d6Block(7)
	com := &CommitteeStateV11{Tip: 6, Validators: f.set}
	for _, bad := range []*CommitteeStateV11{{Tip: 5, Validators: f.set}, {Tip: 6, NextValidators: f.set}, {Tip: 6, Validators: f.set.Clone()}} {
		if bad.Validators != nil && bad.Tip == 6 {
			bad.Validators.TotalPower++
		}
		if _, err := s.ApplyBlock(h, bad, nil); err == nil {
			t.Fatal("invalid committee")
		}
	}
	stale := *s
	stale.window.MinReveal = 3
	if _, err := stale.ApplyBlock(h, com, nil); !errors.Is(err, ErrPhaseDurationTooShort) {
		t.Fatal(err)
	}
	s = d6Next(t, f.open, d6Block(8), nil)
	s = d6Next(t, s, d6Block(9), nil)
	stale = *s
	stale.window.MinAvailability++
	d6Reject(t, &stale, d6Block(10), nil, ErrPhaseDurationTooShort)
	s = d6Next(t, s, d6Block(10), nil)
	for _, id := range f.ids {
		if s.Eligible(id) {
			t.Fatal("no attestations")
		}
	}
	can, err := s.PrepareEvaluation(nil)
	if err != nil {
		t.Fatal(err)
	}
	s = d6Next(t, s, d6Block(11), nil)
	stale = *s
	stale.window.MinCanary++
	d6Reject(t, &stale, d6Block(12), can, ErrPhaseDurationTooShort)
	s = d6Next(t, s, d6Block(12), can)
	final, err := s.PrepareEvaluation(nil)
	if err != nil {
		t.Fatal(err)
	}
	s = d6Next(t, s, d6Block(13), nil)
	stale = *s
	stale.window.MinChallenge++
	d6Reject(t, &stale, d6Block(14), final, ErrPhaseDurationTooShort)
	s = d6Next(t, s, d6Block(14), final)
	if s.Settlement().WinnerAddr != nil || s.Settlement().MintedNoets != 0 {
		t.Fatal("ineligible winner")
	}
}

func TestD6VerifiedLocalDataOnly(t *testing.T) {
	f := d6FixtureFor(t, false)
	a := f.ids[0]
	if _, err := f.open.SignAttestation(f.keys[0], []ncrypto.Hash{a}, nil, 0); !errors.Is(err, ErrWeightsPending) {
		t.Fatal(err)
	}
	for _, tamper := range []func(*evalvm.Brain){
		func(b *evalvm.Brain) { b.Name += "other" },
		func(b *evalvm.Brain) { b.Program.VocabSize++ },
		func(b *evalvm.Brain) { b.Weights.Tensors[0].Values[0]++ },
		func(b *evalvm.Brain) { b.Weights.Tensors[0].Values = nil },
		func(b *evalvm.Brain) { b.Weights.Tensors = b.Weights.Tensors[:1] },
	} {
		brain := f.brains[a].Clone()
		tamper(brain)
		if _, err := f.open.SignAttestation(f.keys[0], []ncrypto.Hash{a}, map[ncrypto.Hash]*evalvm.Brain{a: brain}, 0); !errors.Is(err, ErrWeightsPending) {
			t.Fatal(err)
		}
	}
	bad := d6FixtureFor(t, true)
	id := bad.ids[0]
	if _, err := bad.open.SignAttestation(bad.keys[0], []ncrypto.Hash{id}, bad.brains, 0); err == nil {
		t.Fatal("invalid shape attested")
	}
	// Dishonest holders can reach quorum. The on-chain vote is valid. Only
	// the candidate incurs the normal deterministic canary penalty.
	s := d6Next(t, bad.open, d6Block(8, d6Untrusted(t, bad.keys[0], 7, 0, 0, id), d6Untrusted(t, bad.keys[1], 7, 0, 0, id)), nil)
	s = d6Next(t, d6Next(t, s, d6Block(9), nil), d6Block(10), nil)
	if !s.Eligible(id) {
		t.Fatal("quorum ignored")
	}
	job, err := s.PrepareEvaluation(bad.brains)
	if err != nil {
		t.Fatal(err)
	}
	s = d6Next(t, d6Next(t, s, d6Block(11), nil), d6Block(12), job)
	if got, _ := s.epoch.CandidateStatus(bad.keys[3].Address); got != protocol.StatusCanarySlash {
		t.Fatal(got)
	}
}

func TestD6StageSevenAlwaysRechecksWinner(t *testing.T) {
	f := d6FixtureFor(t, false)
	claims := *f.reveals[0].Envelope.Reveal
	claims.ClaimedFullLoss = 1
	claims.ClaimedTraceRoot[0] ^= 1
	tx, err := SignManifestRevealV12(f.keys[3], f.open.records[0].manifest, claims, 11, 0)
	if err != nil {
		t.Fatal(err)
	}
	b := d6Block(6)
	b.Reveals = []*ManifestRevealTxV12{tx}
	s := d6Next(t, f.start, b, nil)
	s, err = s.ApplyBlock(d6Block(7), &CommitteeStateV11{Tip: 6, Validators: f.set}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s = d6Next(t, s, d6Block(8, f.sign(t, 0, f.ids[0]), f.sign(t, 1, f.ids[0])), nil)
	s = d6Next(t, d6Next(t, s, d6Block(9), nil), d6Block(10), nil)
	job, err := s.PrepareEvaluation(f.brains)
	if err != nil {
		t.Fatal(err)
	}
	s = d6Next(t, d6Next(t, s, d6Block(11), nil), d6Block(12), job)
	if s.epoch.ProvisionalWinner() == nil {
		t.Fatal("no provisional winner")
	}
	final, err := s.PrepareEvaluation(nil)
	if err != nil {
		t.Fatal(err)
	}
	s = d6Next(t, s, d6Block(13), nil)
	d6Reject(t, s, d6Block(14), nil, ErrEvaluationPending)
	s = d6Next(t, s, d6Block(14), final)
	if s.Settlement().Ratcheted || s.Settlement().MintedNoets != 0 || s.common.Bonding.Ledger.BalanceOf(f.keys[3].Address) != f.open.common.Bonding.Ledger.BalanceOf(f.keys[3].Address) {
		t.Fatal("fraudulent winner paid or refunded")
	}
}

func TestD6FreeEntryPaysForAvailability(t *testing.T) {
	f := d6Build(t, false, true)
	a := f.keys[4].Address
	if f.open.budget.Candidates != 2 || f.open.budget.WeightBytes != 96 || f.open.common.Bonding.Ledger.LockedBondOf(a) != 0 || f.start.common.Bonding.Ledger.BalanceOf(a)-f.open.common.Bonding.Ledger.BalanceOf(a) != 28 {
		t.Fatal("free-entry admission budget or burn")
	}
	s := f.open
	for h := uint64(8); h <= 14; h++ {
		var job *PreparedEvaluationV12
		if h == 12 || h == 14 {
			var err error
			job, err = s.PrepareEvaluation(nil)
			if err != nil {
				t.Fatal(err)
			}
		}
		s = d6Next(t, s, d6Block(h), job)
	}
	if s.common.Bonding.Ledger.BalanceOf(a) != f.open.common.Bonding.Ledger.BalanceOf(a) || len(s.Settlement().SlashedFreeSlotMiners) != 0 || s.common.FreeSlotBanUntilEpoch[a] != 0 {
		t.Fatal("non-reveal treated as fraud or fee refunded")
	}
}

func TestD6InclusionOrderAndBlockCaps(t *testing.T) {
	f := d6FixtureFor(t, false)
	b := d6Block(6)
	b.Reveals = f.reveals
	forward := d6Next(t, f.start, b, nil)
	b.Reveals = []*ManifestRevealTxV12{f.reveals[1], f.reveals[0]}
	reverse := d6Next(t, f.start, b, nil)
	if forward.StateRoot() == reverse.StateRoot() || forward.budget != reverse.budget {
		t.Fatal("reveal order not committed")
	}
	b.Reveals = make([]*ManifestRevealTxV12, MaxBlockTxs+1)
	d6Reject(t, f.start, b, nil, ErrBlockTooLarge)
	oversized := f.sign(t, 0, f.ids...)
	oversized.Attest.Candidates = make([]ncrypto.Hash, MaxBlockTxBytes/32)
	if _, err := oversized.EstimateBytes(^uint32(0)); !errors.Is(err, ErrBlockTooLarge) {
		t.Fatal(err)
	}
	bad := f.start.window
	bad.Avail = bad.Reveal
	if _, err := NewAvailabilityV12(f.start.common, f.start.epoch, f.start.policy, bad, 5); !errors.Is(err, ErrInvalidEpochSchedule) {
		t.Fatal(err)
	}
}
