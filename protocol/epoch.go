package protocol

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/storage"
)

// Stage enumerates the seven sequential stages of a Noegesis evolutionary epoch.
type Stage uint8

const (
	StageCommit Stage = iota + 1
	StageFutureReality
	StageReveal
	StageCanary
	StageDeterministicEval
	StageBisectionChallenge
	StageRatchetAndMint
	StageFinalized
)

func (s Stage) String() string {
	switch s {
	case StageCommit:
		return "1.COMMIT"
	case StageFutureReality:
		return "2.FUTURE_REALITY"
	case StageReveal:
		return "3.REVEAL"
	case StageCanary:
		return "4.CANARY"
	case StageDeterministicEval:
		return "5.DETERMINISTIC_EVAL"
	case StageBisectionChallenge:
		return "6.BISECTION_CHALLENGE"
	case StageRatchetAndMint:
		return "7.RATCHET_AND_MINT"
	case StageFinalized:
		return "FINALIZED"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", uint8(s))
	}
}

const (
	ErrWrongStage             = ncrypto.SentinelError("protocol: action not allowed in current epoch stage")
	ErrEpochMismatch          = ncrypto.SentinelError("protocol: submission epoch mismatch")
	ErrTierMismatch           = ncrypto.SentinelError("protocol: submission tier mismatch")
	ErrInsufficientBond       = ncrypto.SentinelError("protocol: bond below minimum requirement")
	ErrInsufficientBalance    = ncrypto.SentinelError("protocol: account balance insufficient for bond")
	ErrInsufficientLockedBond = ncrypto.SentinelError("protocol: locked bond balance insufficient (ledger invariant violation)")
	ErrSupplyUnderflow        = ncrypto.SentinelError("protocol: total burned exceeds total genesis + minted (ledger invariant violation)")
	ErrDuplicateCommitment    = ncrypto.SentinelError("protocol: miner already committed in this epoch")
	ErrNoMatchingCommitment   = ncrypto.SentinelError("protocol: reveal has no matching pre-cutoff commitment")
	ErrPlagiarismDetected     = ncrypto.SentinelError("protocol: revealed brain does not match pre-cutoff commitment")
	ErrDuplicateReveal        = ncrypto.SentinelError("protocol: miner already revealed in this epoch")
	ErrNoProvisionalWinner    = ncrypto.SentinelError("protocol: no provisional winner to challenge")
	ErrInvalidExam            = ncrypto.SentinelError("protocol: invalid future reality exam or canary slice")
	ErrNoExamInEpoch          = ncrypto.SentinelError("protocol: epoch has no exam (stagnant; 0 NOE minted)")
	ErrInternalDASInvariant   = ncrypto.SentinelError("protocol: fatal internal local DAS self-check invariant violation")
)

// LedgerAccount holds a single account's liquid balance and escrowed bond
// balance inside the persistent structurally-shared Ledger trie.
type LedgerAccount struct {
	Balance    uint64
	LockedBond uint64
}

// Ledger tracks post-quantum account balances, escrowed bonds, cumulative
// issuance, and permanent deflationary burns in exact integer noets using a
// persistent structurally-shared radix-16 trie (O(1) Clone, O(1) CheckConservation,
// O(touched * log16 N) block updates, and exact sorted iteration with zero sorting).
type Ledger struct {
	accounts       *ncrypto.Trie32[LedgerAccount]
	sumBalances    uint64
	sumLockedBonds uint64
	totalGenesis   uint64
	totalMinted    uint64
	totalBurned    uint64
	touched        []ncrypto.Address // Non-consensus per-block dirty address log
	dirtyBuckets   [4]uint64         // Non-consensus 256-bit first-byte dirty bitset for CoW StateRoot cache
}

// NewLedger initializes an empty protocol ledger.
func NewLedger() *Ledger {
	return &Ledger{}
}

func (l *Ledger) recordTouched(addr ncrypto.Address) {
	l.touched = append(l.touched, addr)
	l.dirtyBuckets[addr[0]>>6] |= 1 << (addr[0] & 63)
}

// HasDirtyBuckets reports whether any account bucket has been mutated since
// the last DrainDirtyBuckets call.
func (l *Ledger) HasDirtyBuckets() bool {
	if l == nil {
		return false
	}
	return (l.dirtyBuckets[0] | l.dirtyBuckets[1] | l.dirtyBuckets[2] | l.dirtyBuckets[3]) != 0
}

// DrainDirtyBuckets returns and clears the non-consensus 256-bit bitset of
// first-byte address buckets modified since the last drain.
func (l *Ledger) DrainDirtyBuckets() [4]uint64 {
	if l == nil {
		return [4]uint64{}
	}
	out := l.dirtyBuckets
	l.dirtyBuckets = [4]uint64{}
	return out
}

// ResetTouched clears the non-consensus per-block touched address log.
func (l *Ledger) ResetTouched() {
	if l != nil {
		l.touched = l.touched[:0]
	}
}

// DrainTouched returns and clears the non-consensus per-block touched address log.
func (l *Ledger) DrainTouched() []ncrypto.Address {
	if l == nil || len(l.touched) == 0 {
		return nil
	}
	out := append([]ncrypto.Address(nil), l.touched...)
	l.touched = l.touched[:0]
	return out
}

// CreditGenesis seeds initial test/bootstrap balances (counts toward supply cap
// accounting cleanly so RemainingReserve never exceeds MaxSupplyNoets).
func (l *Ledger) CreditGenesis(addr ncrypto.Address, amount uint64) {
	acct, _ := l.accounts.Get(addr)
	acct.Balance += amount
	l.accounts = l.accounts.Set(addr, acct)
	l.sumBalances += amount
	l.totalGenesis += amount
	l.recordTouched(addr)
}

// SeedGenesisBalances bulk-seeds genesis balances into an empty Ledger using
// Trie32Builder (zero intermediate copy-on-write allocations), producing an
// identical persistent Ledger state to repeated CreditGenesis calls.
func (l *Ledger) SeedGenesisBalances(addrs []ncrypto.Address, balances map[ncrypto.Address]uint64) {
	if l.accounts != nil {
		for _, a := range addrs {
			l.CreditGenesis(a, balances[a])
		}
		return
	}
	var builder ncrypto.Trie32Builder[LedgerAccount]
	for _, a := range addrs {
		amt := balances[a]
		builder.Set(a, LedgerAccount{Balance: amt})
		l.sumBalances += amt
		l.totalGenesis += amt
		l.dirtyBuckets[a[0]>>6] |= 1 << (a[0] & 63)
	}
	l.accounts = builder.Build()
}

// CheckedCirculatingSupply returns genesis + minted - burned, failing with
// ErrSupplyUnderflow if TotalBurned exceeds TotalGenesis + TotalMinted instead
// of silently masking corruption as 0.
func (l *Ledger) CheckedCirculatingSupply() (uint64, error) {
	total := l.totalGenesis + l.totalMinted
	if total < l.totalGenesis {
		return 0, fmt.Errorf("%w: total supply overflow", ErrSupplyUnderflow)
	}
	if l.totalBurned > total {
		return 0, fmt.Errorf("%w: burned=%d > genesis(%d)+minted(%d)", ErrSupplyUnderflow, l.totalBurned, l.totalGenesis, l.totalMinted)
	}
	return total - l.totalBurned, nil
}

// CirculatingSupply returns current live supply = genesis + minted - burned.
// Panics if the accounting invariant TotalBurned <= TotalGenesis + TotalMinted
// has been violated (never silently clamps underflow to 0).
func (l *Ledger) CirculatingSupply() uint64 {
	s, err := l.CheckedCirculatingSupply()
	if err != nil {
		panic(err.Error())
	}
	return s
}

// RemainingReserve returns unminted reserve U_t = MaxSupplyNoets - TotalMinted.
func (l *Ledger) RemainingReserve() uint64 {
	if l.totalMinted >= MaxSupplyNoets {
		return 0
	}
	return MaxSupplyNoets - l.totalMinted
}

// LockBond moves amount from liquid balance to locked bond escrow.
func (l *Ledger) LockBond(addr ncrypto.Address, amount uint64) error {
	acct, _ := l.accounts.Get(addr)
	if acct.Balance < amount {
		return ErrInsufficientBalance
	}
	acct.Balance -= amount
	acct.LockedBond += amount
	l.accounts = l.accounts.Set(addr, acct)
	l.sumBalances -= amount
	l.sumLockedBonds += amount
	l.recordTouched(addr)
	return nil
}

// UnlockBond returns amount from locked escrow back to liquid balance.
// Fails with ErrInsufficientLockedBond if locked escrow is smaller than amount
// (never silently clamps).
func (l *Ledger) UnlockBond(addr ncrypto.Address, amount uint64) error {
	acct, _ := l.accounts.Get(addr)
	if acct.LockedBond < amount {
		return fmt.Errorf("%w: unlock %s want %d, have %d", ErrInsufficientLockedBond, addr.Short(), amount, acct.LockedBond)
	}
	acct.LockedBond -= amount
	acct.Balance += amount
	l.accounts = l.accounts.Set(addr, acct)
	l.sumLockedBonds -= amount
	l.sumBalances += amount
	l.recordTouched(addr)
	return nil
}

// PayEscrow transfers locked escrow funds atomically from sponsor to beneficiary
// (used by Layer 3 Market Bounties while preserving strict ledger conservation).
func (l *Ledger) PayEscrow(from, to ncrypto.Address, amount uint64) error {
	fromAcct, _ := l.accounts.Get(from)
	if fromAcct.LockedBond < amount {
		return ErrInsufficientLockedBond
	}
	fromAcct.LockedBond -= amount
	l.accounts = l.accounts.Set(from, fromAcct)
	toAcct, _ := l.accounts.Get(to)
	toAcct.Balance += amount
	l.accounts = l.accounts.Set(to, toAcct)
	l.sumLockedBonds -= amount
	l.sumBalances += amount
	l.recordTouched(from)
	l.recordTouched(to)
	return nil
}

// SlashBond removes amount from locked escrow, burning 50% permanently and
// awarding the remaining 50% to beneficiary (or burning 100% if beneficiary is nil).
// Fails with ErrInsufficientLockedBond if locked escrow is smaller than amount.
func (l *Ledger) SlashBond(addr ncrypto.Address, amount uint64, beneficiary *ncrypto.Address) (burned uint64, rewarded uint64, err error) {
	return l.SlashBondWithBountyBps(addr, amount, beneficiary, BasisPoints-SlashBurnBps)
}

// SlashBondWithBountyBps removes amount from locked escrow, awarding at most
// bountyBps/10000 to beneficiary and permanently burning the remainder (or
// burning 100% if beneficiary is nil or bountyBps == 0).
// Fails with ErrInsufficientLockedBond if locked escrow is smaller than amount
// (never silently clamps).
func (l *Ledger) SlashBondWithBountyBps(addr ncrypto.Address, amount uint64, beneficiary *ncrypto.Address, bountyBps uint64) (burned uint64, rewarded uint64, err error) {
	acct, _ := l.accounts.Get(addr)
	if acct.LockedBond < amount {
		return 0, 0, fmt.Errorf("%w: slash %s want %d, have %d", ErrInsufficientLockedBond, addr.Short(), amount, acct.LockedBond)
	}
	acct.LockedBond -= amount
	l.accounts = l.accounts.Set(addr, acct)
	l.sumLockedBonds -= amount
	l.recordTouched(addr)
	if beneficiary == nil || bountyBps == 0 {
		l.totalBurned += amount
		return amount, 0, nil
	}
	if bountyBps > BasisPoints {
		bountyBps = BasisPoints
	}
	rewarded = (amount * bountyBps) / BasisPoints
	burned = amount - rewarded
	l.totalBurned += burned
	benAcct, _ := l.accounts.Get(*beneficiary)
	benAcct.Balance += rewarded
	l.accounts = l.accounts.Set(*beneficiary, benAcct)
	l.sumBalances += rewarded
	l.recordTouched(*beneficiary)
	return burned, rewarded, nil
}

// Mint creates newly issued NOE strictly from RemainingReserve.
func (l *Ledger) Mint(addr ncrypto.Address, amount uint64) {
	if amount == 0 {
		return
	}
	if rem := l.RemainingReserve(); amount > rem {
		amount = rem
	}
	l.totalMinted += amount
	acct, _ := l.accounts.Get(addr)
	acct.Balance += amount
	l.accounts = l.accounts.Set(addr, acct)
	l.sumBalances += amount
	l.recordTouched(addr)
}

// CheckConservation verifies the fundamental accounting invariant in O(1):
// sum(Balances) + sum(LockedBonds) == TotalGenesis + TotalMinted - TotalBurned.
// CheckConservation verifies the O(1) incremental balance + locked bond counters
// against CheckedCirculatingSupply on every block execution hot path.
func (l *Ledger) CheckConservation() error {
	want, err := l.CheckedCirculatingSupply()
	if err != nil {
		return err
	}
	sum := l.sumBalances + l.sumLockedBonds
	if sum < l.sumBalances || sum != want {
		return fmt.Errorf("ledger conservation violated: accounts+locked=%d != circulating=%d", sum, want)
	}
	return nil
}

// CheckConservationFull independently walks EVERY account in the persistent
// accounts trie from scratch, summing all liquid balances and locked bonds and
// asserting exact equality with BOTH the incremental counters (sumBalances,
// sumLockedBonds) AND CheckedCirculatingSupply (Round-9 P0 #2). Called by
// Chain.VerifyChain() and tests as an independent audit of the O(1) counters.
func (l *Ledger) CheckConservationFull() error {
	want, err := l.CheckedCirculatingSupply()
	if err != nil {
		return err
	}
	var fullBal, fullLocked uint64
	var overflowErr error
	l.accounts.ForEachSorted(func(_ [32]byte, acct LedgerAccount) bool {
		if fullBal+acct.Balance < fullBal {
			overflowErr = fmt.Errorf("ledger full conservation overflow summing balances")
			return false
		}
		fullBal += acct.Balance
		if fullLocked+acct.LockedBond < fullLocked {
			overflowErr = fmt.Errorf("ledger full conservation overflow summing locked bonds")
			return false
		}
		fullLocked += acct.LockedBond
		return true
	})
	if overflowErr != nil {
		return overflowErr
	}
	if fullBal != l.sumBalances || fullLocked != l.sumLockedBonds {
		return fmt.Errorf("ledger incremental counter drift: full=(bal:%d,locked:%d) != cached=(bal:%d,locked:%d)",
			fullBal, fullLocked, l.sumBalances, l.sumLockedBonds)
	}
	sum := fullBal + fullLocked
	if sum < fullBal || sum != want {
		return fmt.Errorf("ledger full conservation violated: accounts(%d)+locked(%d)=%d != circulating=%d",
			fullBal, fullLocked, sum, want)
	}
	return nil
}

// RevealSubmission carries a miner's post-cutoff open-source brain reveal and
// claimed deterministic evaluation metrics, signed with FIPS 204 ML-DSA-65.
type RevealSubmission struct {
	MinerAddr         ncrypto.Address
	MinerPubKey       []byte
	Tier              uint32
	Epoch             uint64
	Brain             *evalvm.Brain
	Nonce             [ncrypto.NonceSize]byte
	ClaimedCanaryLoss int64
	ClaimedFullLoss   int64
	ClaimedTraceRoot  ncrypto.Hash
	ClaimedSteps      []ncrypto.Hash // Optional full step checkpoints for interactive bisection
	Signature         []byte
}

func (r *RevealSubmission) signBytes() []byte {
	arch := r.Brain.ArchHash()
	wroot := r.Brain.WeightRoot()
	buf := make([]byte, 0, len(ncrypto.DomainRevealTx)+1+32+4+8+32+32+32+8+8+32)
	buf = append(buf, []byte(ncrypto.DomainRevealTx)...)
	buf = append(buf, 0)
	buf = append(buf, r.MinerAddr[:]...)
	buf = binary.BigEndian.AppendUint32(buf, r.Tier)
	buf = binary.BigEndian.AppendUint64(buf, r.Epoch)
	buf = append(buf, arch[:]...)
	buf = append(buf, wroot[:]...)
	buf = append(buf, r.Nonce[:]...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(r.ClaimedCanaryLoss))
	buf = binary.BigEndian.AppendUint64(buf, uint64(r.ClaimedFullLoss))
	buf = append(buf, r.ClaimedTraceRoot[:]...)
	return buf
}

// SignReveal creates a signed RevealSubmission.
func SignReveal(
	kp *ncrypto.KeyPair,
	tier uint32,
	epoch uint64,
	brain *evalvm.Brain,
	nonce [ncrypto.NonceSize]byte,
	claimedCanaryLoss int64,
	claimedFullLoss int64,
	claimedTraceRoot ncrypto.Hash,
	claimedSteps []ncrypto.Hash,
) (*RevealSubmission, error) {
	return SignRevealV11(kp, tier, epoch, brain, nonce, claimedCanaryLoss, claimedFullLoss, claimedTraceRoot, claimedSteps)
}

// SignRevealV10 signs historical fixture submissions only.
func SignRevealV10(
	kp *ncrypto.KeyPair,
	tier uint32,
	epoch uint64,
	brain *evalvm.Brain,
	nonce [ncrypto.NonceSize]byte,
	claimedCanaryLoss int64,
	claimedFullLoss int64,
	claimedTraceRoot ncrypto.Hash,
	claimedSteps []ncrypto.Hash,
) (*RevealSubmission, error) {
	sub := &RevealSubmission{
		MinerAddr:         kp.Address,
		MinerPubKey:       kp.PublicKeyBytes(),
		Tier:              tier,
		Epoch:             epoch,
		Brain:             brain,
		Nonce:             nonce,
		ClaimedCanaryLoss: claimedCanaryLoss,
		ClaimedFullLoss:   claimedFullLoss,
		ClaimedTraceRoot:  claimedTraceRoot,
		ClaimedSteps:      claimedSteps,
	}
	sig, err := kp.SignDeterministic(ncrypto.ContextReveal, sub.signBytes())
	if err != nil {
		return nil, err
	}
	sub.Signature = sig
	return sub, nil
}

// Clone returns a deep copy of RevealSubmission (including Brain, keys,
// signature, and ClaimedSteps) so external callers cannot alias or mutate
// consensus-owned reveal state (Consensus Invariant #5, Round-8 P1 #7).
func (r *RevealSubmission) Clone() *RevealSubmission {
	if r == nil {
		return nil
	}
	cp := *r
	if r.MinerPubKey != nil {
		cp.MinerPubKey = append([]byte(nil), r.MinerPubKey...)
	}
	if r.Signature != nil {
		cp.Signature = append([]byte(nil), r.Signature...)
	}
	if r.ClaimedSteps != nil {
		cp.ClaimedSteps = append([]ncrypto.Hash(nil), r.ClaimedSteps...)
	}
	cp.Brain = r.Brain.Clone()
	return &cp
}

func cloneSignedCommitment(sc *ncrypto.SignedCommitment) *ncrypto.SignedCommitment {
	if sc == nil {
		return nil
	}
	cp := *sc
	if sc.MinerPubKey != nil {
		cp.MinerPubKey = append([]byte(nil), sc.MinerPubKey...)
	}
	if sc.Signature != nil {
		cp.Signature = append([]byte(nil), sc.Signature...)
	}
	return &cp
}

// VerifyRevealSignature verifies the ML-DSA-65 signature on a reveal submission.
func VerifyRevealSignature(r *RevealSubmission) error { return VerifyRevealSignatureV11(r) }

func VerifyRevealSignatureV10(r *RevealSubmission) error {
	if r == nil || r.Brain == nil || r.Brain.Program == nil || r.Brain.Weights == nil {
		return evalvm.ErrNilBrain
	}
	if ncrypto.AddressFromPublicKey(r.MinerPubKey) != r.MinerAddr {
		return ncrypto.ErrAddressMismatch
	}
	return ncrypto.Verify(r.MinerPubKey, ncrypto.ContextReveal, r.signBytes(), r.Signature)
}

// CandidateStatus describes the lifecycle outcome of a committed miner in an epoch.
type CandidateStatus string

const (
	StatusCommitted      CandidateStatus = "COMMITTED"
	StatusRevealed       CandidateStatus = "REVEALED"
	StatusNonRevealSlash CandidateStatus = "SLASHED_NON_REVEAL"
	// StatusDataWithholdingSlash is reserved for Phase C (SPEC-006) network P2P DAS.
	// In v0.9 (storage.DASModeLocalSelfCheck), TxReveal carries the full Brain inline
	// and SubmitReveal populates e.daStore before canary screening, so a local DAS
	// self-check failure indicates an internal node/storage invariant violation
	// (ErrInternalDASInvariant, fatal) and MUST NEVER slash the miner's bond (Round-11 P1 #4).
	StatusDataWithholdingSlash CandidateStatus = "SLASHED_DATA_WITHHOLDING"
	StatusCanarySlash          CandidateStatus = "SLASHED_CANARY"
	StatusFraudSlash           CandidateStatus = "SLASHED_FRAUD"
	StatusPassedCanary         CandidateStatus = "PASSED_CANARY"
	StatusWinner               CandidateStatus = "WINNER"
	StatusHonestRunnerUp       CandidateStatus = "HONEST_NO_WIN"
)

// CandidateRecord tracks a single miner's state through the seven stages.
type CandidateRecord struct {
	Commitment       *ncrypto.SignedCommitment
	Reveal           *RevealSubmission
	Manifest         *storage.BrainManifest
	DedupSavedBytes  uint64
	Status           CandidateStatus
	Reason           string
	ActualCanaryLoss int64
	BondSlashed      uint64
	BondBurned       uint64
	BondReturned     uint64
	RewardMinted     uint64
}

// BisectionResult records an O(log T) interactive fraud challenge resolution.
type BisectionResult struct {
	Claimant           ncrypto.Address
	Challenger         ncrypto.Address
	Rounds             int
	DisputedStep       uint64
	ClaimantDishonest  bool
	SlashedAmount      uint64
	BurnedAmount       uint64
	ChallengerRewarded uint64
	Details            string
}

// EpochSummary captures the auditable final outcome of an epoch.
type EpochSummary struct {
	Epoch                 uint64
	TierName              string
	BaselineBeforeName    string
	BaselineAfterName     string
	BaselineFullLoss      int64
	BaselineCanaryLoss    int64
	Breakthrough          bool
	WinnerAddr            *ncrypto.Address
	WinnerBrainName       string
	WinnerFullLoss        int64
	DeltaLMicroNats       int64
	WinnerRQ16            int64
	SignificancePassed    bool
	MintedNoets           uint64
	TotalBurnedInEpoch    uint64
	Challenges            []BisectionResult
	Ratcheted             bool
	DedupSavedBytes       uint64
	GCReclaimedChunks     int
	GCReclaimedBytes      uint64
	SlashedFreeSlotMiners []ncrypto.Address // Sorted zero-bond addresses caught falsifying canary/Stage 7 loss
}

// Clone returns a deep copy of EpochSummary so callers cannot mutate
// consensus-owned epoch history entries (Consensus Invariant #5).
func (s *EpochSummary) Clone() *EpochSummary {
	if s == nil {
		return nil
	}
	cp := *s
	if s.WinnerAddr != nil {
		addrCopy := *s.WinnerAddr
		cp.WinnerAddr = &addrCopy
	}
	if s.Challenges != nil {
		cp.Challenges = append([]BisectionResult(nil), s.Challenges...)
	}
	if s.SlashedFreeSlotMiners != nil {
		cp.SlashedFreeSlotMiners = append([]ncrypto.Address(nil), s.SlashedFreeSlotMiners...)
	}
	return &cp
}

// EpochEngine executes the seven-stage deterministic state machine for one epoch.
type EpochEngine struct {
	wireV11 bool
	epoch   uint64
	policy  NichePolicy
	ledger  *Ledger
	stage   Stage

	baseline                *evalvm.Brain
	baselineManifest        *storage.BrainManifest
	daStore                 *storage.CASStore
	daSamples               int
	futureBlockHash         ncrypto.Hash
	examRoot                ncrypto.Hash // Canonical 32-byte commitment to this epoch's locked post-cutoff exam
	canaryExam              *evalvm.Exam
	fullExam                *evalvm.Exam
	baselineCanaryLoss      int64
	baselineFullLoss        int64
	baselineFullStepLosses  []int64
	baselineFullBatchTotals []int64
	noExamStagnant          bool // True when H_exam+1 carried nil ExamPayload (insufficient post-cutoff material -> 0 NOE minted, bonds refunded)

	candidates       map[ncrypto.Address]*CandidateRecord
	candidateOrder   []ncrypto.Address // Deterministic insertion order
	freeSlotsUsed    int               // Zero-NOE adaptive micro-PoW slots consumed in this epoch (capped at MaxFreeEntrySlotsPerEpoch)
	rankedSurvivors  []ncrypto.Address
	provisionalIndex int // Index into RankedSurvivors, or -1 if none
	challenges       []BisectionResult
	totalBurnedEpoch uint64
	skipGC           bool // Set on dry-run proposal clones so CASStore GC does not touch live chunks
	summary          *EpochSummary
}

// CloneForDryRun returns an isolated copy of the EpochEngine backed by clonedLedger
// for zero-mutation BFT proposal construction and validation.
func (e *EpochEngine) CloneForDryRun(clonedLedger *Ledger) *EpochEngine {
	cp := *e
	cp.ledger = clonedLedger
	cp.skipGC = true
	cp.candidates = make(map[ncrypto.Address]*CandidateRecord, len(e.candidates))
	for _, addr := range ncrypto.SortedAddressKeys(e.candidates) {
		if rec := e.candidates[addr]; rec != nil {
			rCopy := *rec
			cp.candidates[addr] = &rCopy
		}
	}
	cp.candidateOrder = append([]ncrypto.Address(nil), e.candidateOrder...)
	cp.rankedSurvivors = append([]ncrypto.Address(nil), e.rankedSurvivors...)
	cp.challenges = append([]BisectionResult(nil), e.challenges...)
	cp.baselineFullStepLosses = append([]int64(nil), e.baselineFullStepLosses...)
	cp.baselineFullBatchTotals = append([]int64(nil), e.baselineFullBatchTotals...)
	cp.summary = nil
	return &cp
}

// Clone returns an isolated O(1) structurally-shared copy of the Ledger balances,
// locked bonds, and supply counters (persistent radix-16 trie root copy).
func (l *Ledger) Clone() *Ledger {
	if l == nil {
		return nil
	}
	return &Ledger{
		accounts:       l.accounts,
		sumBalances:    l.sumBalances,
		sumLockedBonds: l.sumLockedBonds,
		totalGenesis:   l.totalGenesis,
		totalMinted:    l.totalMinted,
		totalBurned:    l.totalBurned,
		dirtyBuckets:   l.dirtyBuckets,
	}
}

// NewEpochEngine creates a Stage 1 (Commit) engine seeded with incumbent baseline M_{t-1}.
// Clones baseline on entry so external mutations cannot alias consensus state (Invariant #5, Round-8 P1 #7).
func NewEpochEngine(epoch uint64, policy NichePolicy, ledger *Ledger, baseline *evalvm.Brain) (*EpochEngine, error) {
	return newEpochEngine(epoch, policy, ledger, baseline, false)
}

// NewEpochEngineV11 selects the v11 rules for the entire epoch, including
// proposal dry runs, challenges and final winner verification.
func NewEpochEngineV11(epoch uint64, policy NichePolicy, ledger *Ledger, baseline *evalvm.Brain) (*EpochEngine, error) {
	return newEpochEngine(epoch, policy, ledger, baseline, true)
}

func newEpochEngine(epoch uint64, policy NichePolicy, ledger *Ledger, baseline *evalvm.Brain, wireV11 bool) (*EpochEngine, error) {
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	baselineCopy := baseline.Clone()
	validate := baselineCopy.Validate
	if wireV11 {
		validate = baselineCopy.ValidateForV11
	}
	if _, err := validate(policy.Tier); err != nil {
		return nil, fmt.Errorf("protocol: invalid incumbent baseline: %w", err)
	}
	return &EpochEngine{
		wireV11:          wireV11,
		epoch:            epoch,
		policy:           policy,
		ledger:           ledger,
		stage:            StageCommit,
		baseline:         baselineCopy,
		candidates:       make(map[ncrypto.Address]*CandidateRecord),
		provisionalIndex: -1,
	}, nil
}

// EnableDAS attaches an in-memory content-addressed tensor store for
// cross-generation payload deduplication, epoch-end garbage collection, and
// the v0.9 local DAS self-check stub (storage.DASModeLocalSelfCheck; true P2P
// network anti-withholding DAS is gated on Phase C SPEC-006).
func (e *EpochEngine) EnableDAS(store *storage.CASStore, samples int) error {
	if store == nil {
		return nil
	}
	if samples <= 0 {
		samples = 4
	}
	manifest, _, err := store.PutBrain(e.baseline)
	if err != nil {
		return err
	}
	e.daStore = store
	e.daSamples = samples
	e.baselineManifest = manifest
	return nil
}

// Stage 1: SubmitCommitment anchors a post-quantum signed blind commitment and locks bond B_i.
func (e *EpochEngine) SubmitCommitment(sc *ncrypto.SignedCommitment) error {
	sc = cloneSignedCommitment(sc)
	if e.stage != StageCommit {
		return fmt.Errorf("%w: got %s, want %s", ErrWrongStage, e.stage, StageCommit)
	}
	if err := ncrypto.VerifySignedCommitment(sc); err != nil {
		return err
	}
	if sc.Epoch != e.epoch {
		return ErrEpochMismatch
	}
	if sc.Tier != e.policy.Tier.TierID {
		return ErrTierMismatch
	}
	if sc.Bond < e.policy.MinBondNoets {
		return ErrInsufficientBond
	}
	if _, exists := e.candidates[sc.MinerAddr]; exists {
		return ErrDuplicateCommitment
	}
	if err := e.ledger.LockBond(sc.MinerAddr, sc.Bond); err != nil {
		return err
	}
	e.candidates[sc.MinerAddr] = &CandidateRecord{
		Commitment: sc,
		Status:     StatusCommitted,
	}
	e.candidateOrder = append(e.candidateOrder, sc.MinerAddr)
	return nil
}

// ComputeCanonicalExamRoot derives a deterministic 32-byte consensus commitment
// over (epoch, futureBlockHash, canaryHash, fullHash) when no Layer 1 RealityBundle
// provenance root overrides it.
func ComputeCanonicalExamRoot(epoch uint64, futureBlockHash, canaryHash, fullHash ncrypto.Hash) ncrypto.Hash {
	var epBuf [8]byte
	binary.BigEndian.PutUint64(epBuf[:], epoch)
	return ncrypto.DomainHash("noegesis/v0/canonical-exam-root", epBuf[:], futureBlockHash[:], fullHash[:], canaryHash[:])
}

func (e *EpochEngine) finalizeFutureReality(
	futureBlockHash ncrypto.Hash,
	canaryExam, fullExam *evalvm.Exam,
	computeRoot func(epoch uint64, futureBlockHash ncrypto.Hash, canary, full *evalvm.Exam) (ncrypto.Hash, error),
) error {
	if e.stage != StageCommit {
		return fmt.Errorf("%w: got %s, want %s", ErrWrongStage, e.stage, StageCommit)
	}
	if futureBlockHash.IsZero() || canaryExam == nil || fullExam == nil || canaryExam.Steps() == 0 || fullExam.Steps() == 0 {
		return ErrInvalidExam
	}
	canaryCopy := canaryExam.Clone()
	fullCopy := fullExam.Clone()
	root, err := computeRoot(e.epoch, futureBlockHash, canaryCopy, fullCopy)
	if err != nil {
		return err
	}
	e.stage = StageFutureReality
	e.futureBlockHash = futureBlockHash
	e.canaryExam = canaryCopy
	e.fullExam = fullCopy
	e.examRoot = root
	e.stage = StageReveal
	return nil
}

// Stage 2: FinalizeFutureReality transitions Commit -> FutureReality -> Reveal by
// locking the post-cutoff public reality exam and canary slice seeded by a future block hash.
func (e *EpochEngine) FinalizeFutureReality(futureBlockHash ncrypto.Hash, canaryExam, fullExam *evalvm.Exam) error {
	return e.finalizeFutureReality(futureBlockHash, canaryExam, fullExam, func(epoch uint64, fbHash ncrypto.Hash, canary, full *evalvm.Exam) (ncrypto.Hash, error) {
		return ComputeCanonicalExamRoot(epoch, fbHash, canary.Hash(), full.Hash()), nil
	})
}

// MarkStagnantNoExam transitions StageCommit -> StageReveal in fail-safe
// no-exam stagnation mode when post-cutoff Layer 1 material is insufficient.
// No reveals are accepted, 0 NOE is minted, and all committed bonds are
// refunded in full at Stage 7 (Axiom 2: never fall back to static memorizable text).
func (e *EpochEngine) MarkStagnantNoExam(futureBlockHash ncrypto.Hash) error {
	if e.stage != StageCommit {
		return fmt.Errorf("%w: got %s, want %s", ErrWrongStage, e.stage, StageCommit)
	}
	if futureBlockHash.IsZero() {
		return ErrInvalidExam
	}
	e.stage = StageFutureReality
	e.futureBlockHash = futureBlockHash
	e.canaryExam = nil
	e.fullExam = nil
	e.examRoot = ncrypto.Hash{}
	e.noExamStagnant = true
	e.stage = StageReveal
	return nil
}

// MarkCertifiedNoExamV11 records an already authenticated decision. The
// nonzero root stays locked until settlement, including through replay.
func (e *EpochEngine) MarkCertifiedNoExamV11(parent, root ncrypto.Hash) error {
	if e.stage != StageCommit {
		return ErrWrongStage
	}
	if parent.IsZero() || root.IsZero() {
		return ErrInvalidExam
	}
	e.futureBlockHash, e.examRoot = parent, root
	e.canaryExam, e.fullExam = nil, nil
	e.noExamStagnant = true
	e.stage = StageReveal
	return nil
}

func (e *EpochEngine) NoExamV11() bool { return e.noExamStagnant && !e.examRoot.IsZero() }

// CheckExamVocabularyV11 checks both streams against the incumbent before
// accepting a block that would otherwise fail at the later ranking boundary.
func (e *EpochEngine) CheckExamVocabularyV11(canary, full *evalvm.Exam) error {
	for _, exam := range []*evalvm.Exam{canary, full} {
		if err := exam.ValidateVocabulary(e.baseline.Program.VocabSize); err != nil {
			return err
		}
	}
	return nil
}

func (e *EpochEngine) evaluate(brain *evalvm.Brain, exam *evalvm.Exam) (*evalvm.EvalResult, error) {
	if e.wireV11 {
		return evalvm.EvaluateV11(brain, exam, e.policy.Tier)
	}
	return evalvm.Evaluate(brain, exam, e.policy.Tier)
}

// Stage 3: SubmitReveal verifies ML-DSA-65 signature AND verifies that the revealed
// (arch_hash, weight_root, nonce) matches the miner's pre-cutoff blind commitment.
// Any attempt to copy/front-run another miner's revealed brain fails cryptographically.
func (e *EpochEngine) SubmitReveal(sub *RevealSubmission) error {
	return e.SubmitRevealV11(sub)
}

// SubmitRevealV10 is restricted to historical engines. It cannot bypass the
// active signature domain on an engine executing Wire v11 blocks.
func (e *EpochEngine) SubmitRevealV10(sub *RevealSubmission) error {
	if e.wireV11 {
		return e.SubmitRevealV11(sub)
	}
	return e.submitReveal(sub, VerifyRevealSignatureV10)
}

func (e *EpochEngine) submitReveal(sub *RevealSubmission, verify func(*RevealSubmission) error) error {
	sub = sub.Clone()
	if e.noExamStagnant {
		return ErrNoExamInEpoch
	}
	if e.stage != StageReveal {
		return fmt.Errorf("%w: got %s, want %s", ErrWrongStage, e.stage, StageReveal)
	}
	if err := verify(sub); err != nil {
		return err
	}
	if sub.Epoch != e.epoch {
		return ErrEpochMismatch
	}
	if sub.Tier != e.policy.Tier.TierID {
		return ErrTierMismatch
	}

	rec, exists := e.candidates[sub.MinerAddr]
	if !exists {
		return ErrNoMatchingCommitment
	}
	if rec.Reveal != nil {
		return ErrDuplicateReveal
	}

	payload := ncrypto.CommitmentPayload{
		MinerAddr:  sub.MinerAddr,
		Tier:       sub.Tier,
		Epoch:      sub.Epoch,
		ArchHash:   sub.Brain.ArchHash(),
		WeightRoot: sub.Brain.WeightRoot(),
		Nonce:      sub.Nonce,
	}
	if !ncrypto.VerifyCommitment(rec.Commitment.Commitment, payload) {
		return ErrPlagiarismDetected
	}

	if e.daStore != nil {
		manifest, stats, err := e.daStore.PutBrain(sub.Brain)
		if err != nil {
			return err
		}
		rec.Manifest = manifest
		rec.DedupSavedBytes = stats.DedupSavedBytes
	}

	rec.Reveal = sub
	rec.Status = StatusRevealed
	return nil
}

// Stage 4: RunCanaryScreening evaluates the baseline and every revealed brain on
// the fast deterministic Canary slice, immediately slashing non-revealers, invalid
// VM submissions, falsified canary claims, and garbage/spam models.
func (e *EpochEngine) RunCanaryScreening() error {
	if e.stage != StageReveal {
		return fmt.Errorf("%w: got %s, want %s", ErrWrongStage, e.stage, StageReveal)
	}
	e.stage = StageCanary
	if e.noExamStagnant {
		e.stage = StageDeterministicEval
		return nil
	}

	baseCanary, err := e.evaluate(e.baseline, e.canaryExam)
	if err != nil {
		return fmt.Errorf("protocol: baseline canary eval failed: %w", err)
	}
	e.baselineCanaryLoss = baseCanary.LossInt64

	for _, addr := range e.candidateOrder {
		rec := e.candidates[addr]
		if rec.Reveal == nil {
			// Griefing penalty for committing without revealing
			penalty := (rec.Commitment.Bond * e.policy.NonRevealPenaltyBps) / BasisPoints
			burned, _, err := e.ledger.SlashBond(addr, penalty, nil)
			if err != nil {
				return err
			}
			remainder := rec.Commitment.Bond - penalty
			if remainder > 0 {
				if err := e.ledger.UnlockBond(addr, remainder); err != nil {
					return err
				}
			}
			rec.Status = StatusNonRevealSlash
			rec.Reason = "failed to reveal after pre-cutoff commitment"
			rec.BondSlashed = penalty
			rec.BondBurned = burned
			rec.BondReturned = remainder
			e.totalBurnedEpoch += burned
			continue
		}

		// LOCAL DAS SELF-CHECK STUB (v0.9 / storage.DASModeLocalSelfCheck):
		// Because v0.9 TxReveal carries the full Brain inline, SubmitReveal
		// generates rec.Manifest from that exact Brain and stores its chunks in
		// e.daStore (whose GC runs strictly after canary screening), a failure
		// here cannot be caused by miner data withholding — it can only indicate
		// an internal node/storage invariant violation. Following CometBFT
		// internal-invariant semantics (Round-11 P1 #4), return a fatal error
		// (ErrInternalDASInvariant) and NEVER slash the miner's bond.
		// (True P2P DAS slashing ships in Phase C, SPEC-006.)
		if e.daStore != nil && rec.Manifest != nil {
			dasSeed := ncrypto.DomainHash("noegesis/v0/das-epoch-seed", e.futureBlockHash[:], addr[:])
			if err := storage.RunDASAuditAgainstRoot(e.daStore, rec.Reveal.Brain.WeightRoot(), rec.Manifest, dasSeed, e.daSamples); err != nil {
				return fmt.Errorf("%w: miner %s: %v", ErrInternalDASInvariant, addr.Short(), err)
			}
		}

		res, evalErr := e.evaluate(rec.Reveal.Brain, e.canaryExam)
		if evalErr != nil {
			burned, _, serr := e.ledger.SlashBond(addr, rec.Commitment.Bond, nil)
			if serr != nil {
				return serr
			}
			rec.Status = StatusCanarySlash
			rec.Reason = fmt.Sprintf("SPEC-001 VM limit/validity failure: %v", evalErr)
			rec.BondSlashed = rec.Commitment.Bond
			rec.BondBurned = burned
			e.totalBurnedEpoch += burned
			continue
		}
		rec.ActualCanaryLoss = res.LossInt64

		if res.LossInt64 != rec.Reveal.ClaimedCanaryLoss {
			burned, _, serr := e.ledger.SlashBond(addr, rec.Commitment.Bond, nil)
			if serr != nil {
				return serr
			}
			rec.Status = StatusCanarySlash
			rec.Reason = fmt.Sprintf("falsified canary loss: claimed %d != actual %d", rec.Reveal.ClaimedCanaryLoss, res.LossInt64)
			rec.BondSlashed = rec.Commitment.Bond
			rec.BondBurned = burned
			e.totalBurnedEpoch += burned
			continue
		}

		if res.LossInt64 > e.baselineCanaryLoss+e.policy.CanarySpamMarginMicroNats {
			burned, _, serr := e.ledger.SlashBond(addr, rec.Commitment.Bond, nil)
			if serr != nil {
				return serr
			}
			rec.Status = StatusCanarySlash
			rec.Reason = fmt.Sprintf("canary spam threshold exceeded: %d > baseline(%d)+margin(%d)",
				res.LossInt64, e.baselineCanaryLoss, e.policy.CanarySpamMarginMicroNats)
			rec.BondSlashed = rec.Commitment.Bond
			rec.BondBurned = burned
			e.totalBurnedEpoch += burned
			continue
		}

		rec.Status = StatusPassedCanary
	}

	e.stage = StageDeterministicEval
	return nil
}

// Stage 5: RunDeterministicRanking evaluates the incumbent baseline on the full
// exam and optimistically ranks canary-passing candidates by claimed Loss_int64.
// Only candidates claiming deltaL >= DeltaL_min qualify for ProvisionalWinner.
func (e *EpochEngine) RunDeterministicRanking() error {
	if e.stage != StageDeterministicEval {
		return fmt.Errorf("%w: got %s, want %s", ErrWrongStage, e.stage, StageDeterministicEval)
	}
	if e.noExamStagnant {
		e.rankedSurvivors = nil
		e.provisionalIndex = -1
		e.stage = StageBisectionChallenge
		return nil
	}

	baseFull, err := e.evaluate(e.baseline, e.fullExam)
	if err != nil {
		return fmt.Errorf("protocol: baseline full eval failed: %w", err)
	}
	e.baselineFullLoss = baseFull.LossInt64
	e.baselineFullStepLosses = baseFull.StepLosses
	e.baselineFullBatchTotals = baseFull.BatchTotalsMicroNats

	var survivors []ncrypto.Address
	for _, addr := range e.candidateOrder {
		if e.candidates[addr].Status == StatusPassedCanary {
			survivors = append(survivors, addr)
		}
	}

	sort.Slice(survivors, func(i, j int) bool {
		ri := e.candidates[survivors[i]]
		rj := e.candidates[survivors[j]]
		if ri.Reveal.ClaimedFullLoss != rj.Reveal.ClaimedFullLoss {
			return ri.Reveal.ClaimedFullLoss < rj.Reveal.ClaimedFullLoss
		}
		return bytes.Compare(ri.Commitment.Commitment[:], rj.Commitment.Commitment[:]) < 0
	})

	e.rankedSurvivors = survivors
	e.selectNextProvisionalWinner(0)
	e.stage = StageBisectionChallenge
	return nil
}

func (e *EpochEngine) selectNextProvisionalWinner(startIdx int) {
	e.provisionalIndex = -1
	for i := startIdx; i < len(e.rankedSurvivors); i++ {
		rec := e.candidates[e.rankedSurvivors[i]]
		if rec.Status != StatusPassedCanary {
			continue
		}
		rQ16, err := ComputeLogRelativeGainQ16(e.baselineFullLoss, rec.Reveal.ClaimedFullLoss)
		if err == nil && rQ16 >= e.policy.RMinQ16 {
			e.provisionalIndex = i
			return
		}
	}
}

// ProvisionalWinner returns the current provisional winner record, or nil if none.
func (e *EpochEngine) ProvisionalWinner() *CandidateRecord {
	if e.provisionalIndex < 0 || e.provisionalIndex >= len(e.rankedSurvivors) {
		return nil
	}
	return e.candidates[e.rankedSurvivors[e.provisionalIndex]]
}

// Stage 6: ChallengeProvisionalWinner executes an O(log T) interactive bisection
// fraud proof between the provisional winner and a bonded challenger, resolving the
// dispute with a single O(1) SPEC-001 step execution.
func (e *EpochEngine) ChallengeProvisionalWinner(challenger *ncrypto.KeyPair) (*BisectionResult, error) {
	if e.stage != StageBisectionChallenge {
		return nil, fmt.Errorf("%w: got %s, want %s", ErrWrongStage, e.stage, StageBisectionChallenge)
	}

	winner := e.ProvisionalWinner()
	if winner == nil {
		return nil, ErrNoProvisionalWinner
	}

	if err := e.ledger.LockBond(challenger.Address, e.policy.ChallengeBondNoets); err != nil {
		return nil, err
	}

	// Honest verifier computes true step checkpoints off-chain for bisection queries
	trueEval, err := e.evaluate(winner.Reveal.Brain, e.fullExam)
	if err != nil {
		return nil, err
	}

	steps := trueEval.Steps
	claimedSteps := winner.Reveal.ClaimedSteps

	// Binary search over [0, steps-1] to isolate earliest diverging step t* in ceil(log2 T) rounds
	rounds := 0
	disputedStep := steps - 1
	if len(claimedSteps) == int(steps) {
		lo := uint64(0)
		hi := steps - 1
		for lo < hi {
			rounds++
			mid := lo + (hi-lo)/2
			if claimedSteps[mid] == trueEval.StepCheckpoints[mid] {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		disputedStep = lo
	} else {
		// Missing/malformed trace checkpoints -> immediately verify final step
		rounds = 1
		disputedStep = steps - 1
	}

	// On-chain O(1) judge executes ONLY disputedStep from agreed pre-state snapshot
	snap, err := evalvm.CaptureStepSnapshot(winner.Reveal.Brain, e.fullExam, e.policy.Tier, disputedStep)
	if err != nil {
		return nil, err
	}
	_, verifiedCheckpoint, verifiedRunning, err := evalvm.VerifySingleStep(winner.Reveal.Brain, e.policy.Tier, snap)
	if err != nil {
		return nil, err
	}

	claimantDishonest := false
	details := ""

	if len(claimedSteps) != int(steps) {
		claimantDishonest = true
		details = fmt.Sprintf("invalid checkpoint trace length %d != %d", len(claimedSteps), steps)
	} else if claimedSteps[disputedStep] != verifiedCheckpoint {
		claimantDishonest = true
		details = fmt.Sprintf("checkpoint fraud proven at step %d in %d bisection rounds", disputedStep, rounds)
	} else if winner.Reveal.ClaimedTraceRoot != trueEval.TraceRoot {
		claimantDishonest = true
		details = "claimed TraceRoot does not match final verified checkpoint"
	} else if disputedStep == steps-1 && winner.Reveal.ClaimedFullLoss != verifiedRunning/int64(steps) {
		claimantDishonest = true
		details = fmt.Sprintf("claimed Loss_int64 %d != verified %d at final step", winner.Reveal.ClaimedFullLoss, verifiedRunning/int64(steps))
	} else if winner.Reveal.ClaimedFullLoss != trueEval.LossInt64 {
		claimantDishonest = true
		details = fmt.Sprintf("claimed Loss_int64 %d != verified %d", winner.Reveal.ClaimedFullLoss, trueEval.LossInt64)
	} else {
		details = fmt.Sprintf("challenge refuted at step %d (%d rounds): claimant honest", disputedStep, rounds)
	}

	res := BisectionResult{
		Claimant:          winner.Commitment.MinerAddr,
		Challenger:        challenger.Address,
		Rounds:            rounds,
		DisputedStep:      disputedStep,
		ClaimantDishonest: claimantDishonest,
		Details:           details,
	}

	if claimantDishonest {
		// Return challenger's bond and slash dishonest claimant per policy.SlashBurnBps.
		if err := e.ledger.UnlockBond(challenger.Address, e.policy.ChallengeBondNoets); err != nil {
			return nil, err
		}
		burned, rewarded, err := e.ledger.SlashBondWithBountyBps(winner.Commitment.MinerAddr, winner.Commitment.Bond, &challenger.Address, BasisPoints-e.policy.SlashBurnBps)
		if err != nil {
			return nil, err
		}
		winner.Status = StatusFraudSlash
		winner.Reason = details
		winner.BondSlashed = winner.Commitment.Bond
		winner.BondBurned = burned
		e.totalBurnedEpoch += burned

		res.SlashedAmount = winner.Commitment.Bond
		res.BurnedAmount = burned
		res.ChallengerRewarded = rewarded

		// Promote next-best surviving candidate meeting DeltaL_min
		e.selectNextProvisionalWinner(e.provisionalIndex + 1)
	} else {
		// False challenge: slash challenger's bond per policy.SlashBurnBps.
		claimantAddr := winner.Commitment.MinerAddr
		burned, rewarded, err := e.ledger.SlashBondWithBountyBps(challenger.Address, e.policy.ChallengeBondNoets, &claimantAddr, BasisPoints-e.policy.SlashBurnBps)
		if err != nil {
			return nil, err
		}
		e.totalBurnedEpoch += burned

		res.SlashedAmount = e.policy.ChallengeBondNoets
		res.BurnedAmount = burned
		res.ChallengerRewarded = 0
		_ = rewarded
	}

	e.challenges = append(e.challenges, res)
	return &res, nil
}

// Stage 7: FinalizeRatchetAndMint completes the epoch:
//   - If an unrefuted provisional winner stands with verified DeltaL >= DeltaL_min:
//     mints NOE reward, returns bond, and ratchets Baseline = Winner.Brain.
//   - If no breakthrough occurred: mints 0 NOE, retains Baseline, and returns all honest bonds.
func (e *EpochEngine) FinalizeRatchetAndMint() (*EpochSummary, error) {
	if e.stage != StageBisectionChallenge {
		return nil, fmt.Errorf("%w: got %s, want %s", ErrWrongStage, e.stage, StageBisectionChallenge)
	}
	e.stage = StageRatchetAndMint

	summary := &EpochSummary{
		Epoch:              e.epoch,
		TierName:           e.policy.Tier.Name,
		BaselineBeforeName: e.baseline.Name,
		BaselineAfterName:  e.baseline.Name,
		BaselineFullLoss:   e.baselineFullLoss,
		BaselineCanaryLoss: e.baselineCanaryLoss,
		Challenges:         append([]BisectionResult(nil), e.challenges...),
	}

	if e.noExamStagnant {
		for _, addr := range e.candidateOrder {
			rec := e.candidates[addr]
			if rec.Commitment.Bond > 0 {
				if err := e.ledger.UnlockBond(addr, rec.Commitment.Bond); err != nil {
					return nil, err
				}
				rec.BondReturned = rec.Commitment.Bond
			}
			rec.Status = StatusHonestRunnerUp
			rec.Reason = "stagnant epoch (no exam issued; bond refunded in full)"
		}
		summary.TotalBurnedInEpoch = e.totalBurnedEpoch
		e.summary = summary
		e.stage = StageFinalized
		return summary.Clone(), nil
	}

	winner := e.ProvisionalWinner()
	// Phase A7 (E1) + SPEC-005 §2–§3: Consensus unconditionally re-verifies EVERY
	// provisional winner (bonded or unbonded), checks log-relative gain r_q16 >= r_min_q16,
	// and enforces the paired batch-means statistical significance gate (mean - Z*se >= 0).
	// Fraudulent claims are slashed 100%; honest candidates that fail r_min or significance
	// retain their bonds and yield cleanly to the next surviving candidate.
	var verifiedWinnerEval *evalvm.EvalResult
	var verifiedWinnerRQ16 int64
	for winner != nil {
		trueEval, evalErr := e.evaluate(winner.Reveal.Brain, e.fullExam)
		if evalErr != nil ||
			trueEval.LossInt64 != winner.Reveal.ClaimedFullLoss ||
			trueEval.TraceRoot != winner.Reveal.ClaimedTraceRoot {
			addr := winner.Commitment.MinerAddr
			if winner.Commitment.Bond > 0 {
				burned, _, serr := e.ledger.SlashBond(addr, winner.Commitment.Bond, nil)
				if serr != nil {
					return nil, serr
				}
				winner.BondSlashed = winner.Commitment.Bond
				winner.BondBurned = burned
				e.totalBurnedEpoch += burned
			}
			winner.Status = StatusFraudSlash
			if evalErr != nil {
				winner.Reason = fmt.Sprintf("stage 7 unconditional re-verification failed: %v", evalErr)
			} else {
				winner.Reason = fmt.Sprintf("stage 7 unconditional re-verification fraud: claimed loss=%d trace=%s, actual loss=%d trace=%s",
					winner.Reveal.ClaimedFullLoss, winner.Reveal.ClaimedTraceRoot.Short(),
					trueEval.LossInt64, trueEval.TraceRoot.Short())
			}
			e.selectNextProvisionalWinner(e.provisionalIndex + 1)
			winner = e.ProvisionalWinner()
			continue
		}

		// SPEC-005 §3 Condition 2: log-relative gain r_q16 >= r_min_q16
		rQ16, rErr := ComputeLogRelativeGainQ16(e.baselineFullLoss, trueEval.LossInt64)
		if rErr != nil || rQ16 < e.policy.RMinQ16 {
			winner.Reason = fmt.Sprintf("below minimum log-relative gain: r_q16=%d < r_min_q16=%d", rQ16, e.policy.RMinQ16)
			e.selectNextProvisionalWinner(e.provisionalIndex + 1)
			winner = e.ProvisionalWinner()
			continue
		}

		// SPEC-005 §3 Condition 3: paired batch-means statistical significance (mean - Z*se >= 0).
		// Always enforced (NichePolicy.Validate guarantees SignificanceMinBatches >= 1).
		batchSize := e.policy.SignificanceBatchBytes
		var baseBatches, candBatches []int64
		if batchSize == evalvm.DefaultBatchBytes {
			baseBatches = e.baselineFullBatchTotals
			candBatches = trueEval.BatchTotalsMicroNats
		} else {
			baseBatches = evalvm.BatchTotals(e.baselineFullStepLosses, batchSize)
			candBatches = evalvm.BatchTotals(trueEval.StepLosses, batchSize)
		}
		sig := CheckBatchSignificance(baseBatches, candBatches, e.policy.SignificanceMinBatches, e.policy.SignificanceZ)
		if !sig.Passed {
			winner.Reason = fmt.Sprintf("failed batch-means significance gate: batches=%d mean=%d se=%d z=%d",
				sig.Batches, sig.Mean, sig.StdErr, e.policy.SignificanceZ)
			e.selectNextProvisionalWinner(e.provisionalIndex + 1)
			winner = e.ProvisionalWinner()
			continue
		}

		verifiedWinnerEval = trueEval
		verifiedWinnerRQ16 = rQ16
		break
	}
	if winner != nil && verifiedWinnerEval != nil {
		// Reward math strictly uses consensus-recomputed verifiedWinnerEval.LossInt64 -> verifiedWinnerRQ16
		// and reads r_min, r_unit, and LambdaQ48 exclusively from e.policy.
		deltaL := e.baselineFullLoss - verifiedWinnerEval.LossInt64
		reward := ComputeEpochReward(
			e.ledger.RemainingReserve(),
			e.policy,
			verifiedWinnerRQ16,
		)

		addr := winner.Commitment.MinerAddr
		e.ledger.Mint(addr, reward)
		if err := e.ledger.UnlockBond(addr, winner.Commitment.Bond); err != nil {
			return nil, err
		}

		winner.Status = StatusWinner
		winner.RewardMinted = reward
		winner.BondReturned = winner.Commitment.Bond

		// Irreversible Open-Source Ratchet: M_t <- Clone(M*) (Consensus Invariant #5, Round-8 P1 #7).
		e.baseline = winner.Reveal.Brain.Clone()
		if winner.Manifest != nil {
			e.baselineManifest = winner.Manifest.Clone()
		}

		summary.Breakthrough = true
		summary.WinnerAddr = &addr
		summary.WinnerBrainName = winner.Reveal.Brain.Name
		summary.WinnerFullLoss = verifiedWinnerEval.LossInt64
		summary.DeltaLMicroNats = deltaL
		summary.WinnerRQ16 = verifiedWinnerRQ16
		summary.SignificancePassed = true
		summary.MintedNoets = reward
		summary.BaselineAfterName = e.baseline.Name
		summary.Ratcheted = true
	}

	// Return bonds to all other honest canary-passing miners, tally dedup savings,
	// and collect fraudulent free-slot (bond == 0) addresses for cooldown enforcement.
	for _, addr := range e.candidateOrder {
		rec := e.candidates[addr]
		summary.DedupSavedBytes += rec.DedupSavedBytes
		if rec.Status == StatusPassedCanary {
			if err := e.ledger.UnlockBond(addr, rec.Commitment.Bond); err != nil {
				return nil, err
			}
			rec.Status = StatusHonestRunnerUp
			rec.BondReturned = rec.Commitment.Bond
		} else if rec.Commitment.Bond == 0 && (rec.Status == StatusFraudSlash || rec.Status == StatusCanarySlash) {
			summary.SlashedFreeSlotMiners = append(summary.SlashedFreeSlotMiners, addr)
		}
	}
	if len(summary.SlashedFreeSlotMiners) > 1 {
		sort.Slice(summary.SlashedFreeSlotMiners, func(i, j int) bool {
			return bytes.Compare(summary.SlashedFreeSlotMiners[i][:], summary.SlashedFreeSlotMiners[j][:]) < 0
		})
	}

	// Reclaim all losing/spam tensor chunks immediately at epoch end, keeping ONLY
	// chunks pinned by the active winning baseline manifest.
	if !e.skipGC && e.daStore != nil && e.baselineManifest != nil {
		reclaimedChunks, reclaimedBytes := e.daStore.GarbageCollect([]*storage.BrainManifest{e.baselineManifest})
		summary.GCReclaimedChunks = reclaimedChunks
		summary.GCReclaimedBytes = reclaimedBytes
	}

	summary.TotalBurnedInEpoch = e.totalBurnedEpoch
	e.summary = summary
	e.stage = StageFinalized
	return summary.Clone(), nil
}
