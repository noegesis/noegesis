package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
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

var (
	ErrWrongStage           = errors.New("protocol: action not allowed in current epoch stage")
	ErrEpochMismatch        = errors.New("protocol: submission epoch mismatch")
	ErrTierMismatch         = errors.New("protocol: submission tier mismatch")
	ErrInsufficientBond       = errors.New("protocol: bond below minimum requirement")
	ErrInsufficientBalance    = errors.New("protocol: account balance insufficient for bond")
	ErrInsufficientLockedBond = errors.New("protocol: locked bond balance insufficient (ledger invariant violation)")
	ErrSupplyUnderflow        = errors.New("protocol: total burned exceeds total genesis + minted (ledger invariant violation)")
	ErrDuplicateCommitment    = errors.New("protocol: miner already committed in this epoch")
	ErrNoMatchingCommitment = errors.New("protocol: reveal has no matching pre-cutoff commitment")
	ErrPlagiarismDetected   = errors.New("protocol: revealed brain does not match pre-cutoff commitment")
	ErrDuplicateReveal      = errors.New("protocol: miner already revealed in this epoch")
	ErrNoProvisionalWinner  = errors.New("protocol: no provisional winner to challenge")
	ErrInvalidExam          = errors.New("protocol: invalid future reality exam or canary slice")
	ErrNoExamInEpoch        = errors.New("protocol: epoch has no exam (stagnant; 0 NOE minted)")
)

// Ledger tracks post-quantum account balances, escrowed bonds, cumulative
// issuance, and permanent deflationary burns in exact integer noets.
type Ledger struct {
	Balances     map[ncrypto.Address]uint64
	LockedBonds  map[ncrypto.Address]uint64
	TotalGenesis uint64
	TotalMinted  uint64
	TotalBurned  uint64
}

// NewLedger initializes an empty protocol ledger.
func NewLedger() *Ledger {
	return &Ledger{
		Balances:    make(map[ncrypto.Address]uint64),
		LockedBonds: make(map[ncrypto.Address]uint64),
	}
}

// CreditGenesis seeds initial test/bootstrap balances (counts toward supply cap
// accounting cleanly so RemainingReserve never exceeds MaxSupplyNoets).
func (l *Ledger) CreditGenesis(addr ncrypto.Address, amount uint64) {
	l.Balances[addr] += amount
	l.TotalGenesis += amount
}

// CheckedCirculatingSupply returns genesis + minted - burned, failing with
// ErrSupplyUnderflow if TotalBurned exceeds TotalGenesis + TotalMinted instead
// of silently masking corruption as 0.
func (l *Ledger) CheckedCirculatingSupply() (uint64, error) {
	total := l.TotalGenesis + l.TotalMinted
	if total < l.TotalGenesis {
		return 0, fmt.Errorf("%w: total supply overflow", ErrSupplyUnderflow)
	}
	if l.TotalBurned > total {
		return 0, fmt.Errorf("%w: burned=%d > genesis(%d)+minted(%d)", ErrSupplyUnderflow, l.TotalBurned, l.TotalGenesis, l.TotalMinted)
	}
	return total - l.TotalBurned, nil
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
	if l.TotalMinted >= MaxSupplyNoets {
		return 0
	}
	return MaxSupplyNoets - l.TotalMinted
}

// LockBond moves amount from liquid balance to locked bond escrow.
func (l *Ledger) LockBond(addr ncrypto.Address, amount uint64) error {
	if l.Balances[addr] < amount {
		return ErrInsufficientBalance
	}
	l.Balances[addr] -= amount
	l.LockedBonds[addr] += amount
	return nil
}

// UnlockBond returns amount from locked escrow back to liquid balance.
// Fails with ErrInsufficientLockedBond if locked escrow is smaller than amount
// (never silently clamps).
func (l *Ledger) UnlockBond(addr ncrypto.Address, amount uint64) error {
	if l.LockedBonds[addr] < amount {
		return fmt.Errorf("%w: unlock %s want %d, have %d", ErrInsufficientLockedBond, addr.Short(), amount, l.LockedBonds[addr])
	}
	l.LockedBonds[addr] -= amount
	l.Balances[addr] += amount
	return nil
}

// PayEscrow transfers locked escrow funds atomically from sponsor to beneficiary
// (used by Layer 3 Market Bounties while preserving strict ledger conservation).
func (l *Ledger) PayEscrow(from, to ncrypto.Address, amount uint64) error {
	if l.LockedBonds[from] < amount {
		return ErrInsufficientLockedBond
	}
	l.LockedBonds[from] -= amount
	l.Balances[to] += amount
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
	if l.LockedBonds[addr] < amount {
		return 0, 0, fmt.Errorf("%w: slash %s want %d, have %d", ErrInsufficientLockedBond, addr.Short(), amount, l.LockedBonds[addr])
	}
	l.LockedBonds[addr] -= amount
	if beneficiary == nil || bountyBps == 0 {
		l.TotalBurned += amount
		return amount, 0, nil
	}
	if bountyBps > BasisPoints {
		bountyBps = BasisPoints
	}
	rewarded = (amount * bountyBps) / BasisPoints
	burned = amount - rewarded
	l.TotalBurned += burned
	l.Balances[*beneficiary] += rewarded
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
	l.TotalMinted += amount
	l.Balances[addr] += amount
}

// CheckConservation verifies the fundamental accounting invariant:
// sum(Balances) + sum(LockedBonds) == TotalGenesis + TotalMinted - TotalBurned.
func (l *Ledger) CheckConservation() error {
	want, err := l.CheckedCirculatingSupply()
	if err != nil {
		return err
	}
	var sum uint64
	for _, b := range l.Balances {
		sum += b
	}
	for _, lb := range l.LockedBonds {
		sum += lb
	}
	if sum != want {
		return fmt.Errorf("ledger conservation violated: accounts+locked=%d != circulating=%d", sum, want)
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

// VerifyRevealSignature verifies the ML-DSA-65 signature on a reveal submission.
func VerifyRevealSignature(r *RevealSubmission) error {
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
	StatusCommitted            CandidateStatus = "COMMITTED"
	StatusRevealed             CandidateStatus = "REVEALED"
	StatusNonRevealSlash CandidateStatus = "SLASHED_NON_REVEAL"
	// StatusDataWithholdingSlash is wired for Phase C (SPEC-006) network P2P DAS.
	// STUB NOTICE (v0.9 / storage.DASModeLocalSelfCheck): unreachable in live v0.9
	// consensus because TxReveal embeds the full Brain inline before PutBrain;
	// exercised only by simulated-withholding unit tests until Phase C ships.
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
	Epoch              uint64
	TierName           string
	BaselineBeforeName string
	BaselineAfterName  string
	BaselineFullLoss   int64
	BaselineCanaryLoss int64
	Breakthrough       bool
	WinnerAddr         *ncrypto.Address
	WinnerBrainName    string
	WinnerFullLoss     int64
	DeltaLMicroNats    int64
	WinnerRQ16         int64
	SignificancePassed bool
	MintedNoets        uint64
	TotalBurnedInEpoch uint64
	Challenges         []BisectionResult
	Ratcheted          bool
	DedupSavedBytes       uint64
	GCReclaimedChunks     int
	GCReclaimedBytes      uint64
	SlashedFreeSlotMiners []ncrypto.Address // Sorted zero-bond addresses caught falsifying canary/Stage 7 loss
}

// EpochEngine executes the seven-stage deterministic state machine for one epoch.
type EpochEngine struct {
	Epoch  uint64
	Policy NichePolicy
	Ledger *Ledger
	Stage  Stage

	Baseline           *evalvm.Brain
	BaselineManifest   *storage.BrainManifest
	DAStore            *storage.CASStore
	DASSamples         int
	FutureBlockHash    ncrypto.Hash
	ExamRoot           ncrypto.Hash // Canonical 32-byte commitment to this epoch's locked post-cutoff exam
	CanaryExam         *evalvm.Exam
	FullExam           *evalvm.Exam
	BaselineCanaryLoss      int64
	BaselineFullLoss        int64
	BaselineFullStepLosses  []int64
	BaselineFullBatchTotals []int64
	NoExamStagnant          bool // True when H_exam+1 carried nil ExamPayload (insufficient post-cutoff material -> 0 NOE minted, bonds refunded)

	Candidates        map[ncrypto.Address]*CandidateRecord
	CandidateOrder    []ncrypto.Address // Deterministic insertion order
	FreeSlotsUsed     int               // Zero-NOE adaptive micro-PoW slots consumed in this epoch (capped at MaxFreeEntrySlotsPerEpoch)
	RankedSurvivors   []ncrypto.Address
	ProvisionalIndex  int // Index into RankedSurvivors, or -1 if none
	Challenges        []BisectionResult
	TotalBurnedEpoch  uint64
	SkipGC            bool // Set on dry-run proposal clones so CASStore GC does not touch live chunks
	Summary           *EpochSummary
}

// CloneForDryRun returns an isolated copy of the EpochEngine backed by clonedLedger
// for zero-mutation BFT proposal construction and validation.
func (e *EpochEngine) CloneForDryRun(clonedLedger *Ledger) *EpochEngine {
	cp := *e
	cp.Ledger = clonedLedger
	cp.SkipGC = true
	cp.Candidates = make(map[ncrypto.Address]*CandidateRecord, len(e.Candidates))
	for addr, rec := range e.Candidates {
		if rec != nil {
			rCopy := *rec
			cp.Candidates[addr] = &rCopy
		}
	}
	cp.CandidateOrder = append([]ncrypto.Address(nil), e.CandidateOrder...)
	cp.RankedSurvivors = append([]ncrypto.Address(nil), e.RankedSurvivors...)
	cp.Challenges = append([]BisectionResult(nil), e.Challenges...)
	cp.BaselineFullStepLosses = append([]int64(nil), e.BaselineFullStepLosses...)
	cp.BaselineFullBatchTotals = append([]int64(nil), e.BaselineFullBatchTotals...)
	cp.Summary = nil
	return &cp
}

// Clone returns an isolated deep copy of the Ledger balances, locked bonds, and supply counters.
func (l *Ledger) Clone() *Ledger {
	cp := &Ledger{
		Balances:     make(map[ncrypto.Address]uint64, len(l.Balances)),
		LockedBonds:  make(map[ncrypto.Address]uint64, len(l.LockedBonds)),
		TotalGenesis: l.TotalGenesis,
		TotalMinted:  l.TotalMinted,
		TotalBurned:  l.TotalBurned,
	}
	for k, v := range l.Balances {
		cp.Balances[k] = v
	}
	for k, v := range l.LockedBonds {
		cp.LockedBonds[k] = v
	}
	return cp
}

// NewEpochEngine creates a Stage 1 (Commit) engine seeded with incumbent baseline M_{t-1}.
func NewEpochEngine(epoch uint64, policy NichePolicy, ledger *Ledger, baseline *evalvm.Brain) (*EpochEngine, error) {
	if _, err := baseline.Validate(policy.Tier); err != nil {
		return nil, fmt.Errorf("protocol: invalid incumbent baseline: %w", err)
	}
	return &EpochEngine{
		Epoch:            epoch,
		Policy:           policy,
		Ledger:           ledger,
		Stage:            StageCommit,
		Baseline:         baseline,
		Candidates:       make(map[ncrypto.Address]*CandidateRecord),
		ProvisionalIndex: -1,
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
	manifest, _, err := store.PutBrain(e.Baseline)
	if err != nil {
		return err
	}
	e.DAStore = store
	e.DASSamples = samples
	e.BaselineManifest = manifest
	return nil
}

// Stage 1: SubmitCommitment anchors a post-quantum signed blind commitment and locks bond B_i.
func (e *EpochEngine) SubmitCommitment(sc *ncrypto.SignedCommitment) error {
	if e.Stage != StageCommit {
		return fmt.Errorf("%w: got %s, want %s", ErrWrongStage, e.Stage, StageCommit)
	}
	if err := ncrypto.VerifySignedCommitment(sc); err != nil {
		return err
	}
	if sc.Epoch != e.Epoch {
		return ErrEpochMismatch
	}
	if sc.Tier != e.Policy.Tier.TierID {
		return ErrTierMismatch
	}
	if sc.Bond < e.Policy.MinBondNoets {
		return ErrInsufficientBond
	}
	if _, exists := e.Candidates[sc.MinerAddr]; exists {
		return ErrDuplicateCommitment
	}
	if err := e.Ledger.LockBond(sc.MinerAddr, sc.Bond); err != nil {
		return err
	}
	e.Candidates[sc.MinerAddr] = &CandidateRecord{
		Commitment: sc,
		Status:     StatusCommitted,
	}
	e.CandidateOrder = append(e.CandidateOrder, sc.MinerAddr)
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

// Stage 2: FinalizeFutureReality transitions Commit -> FutureReality -> Reveal by
// locking the post-cutoff public reality exam and canary slice seeded by a future block hash.
func (e *EpochEngine) FinalizeFutureReality(futureBlockHash ncrypto.Hash, canaryExam, fullExam *evalvm.Exam) error {
	if e.Stage != StageCommit {
		return fmt.Errorf("%w: got %s, want %s", ErrWrongStage, e.Stage, StageCommit)
	}
	if futureBlockHash.IsZero() || canaryExam == nil || fullExam == nil || canaryExam.Steps() == 0 || fullExam.Steps() == 0 {
		return ErrInvalidExam
	}
	e.Stage = StageFutureReality
	e.FutureBlockHash = futureBlockHash
	e.CanaryExam = canaryExam
	e.FullExam = fullExam
	e.ExamRoot = ComputeCanonicalExamRoot(e.Epoch, futureBlockHash, canaryExam.Hash(), fullExam.Hash())
	e.Stage = StageReveal
	return nil
}

// MarkStagnantNoExam transitions StageCommit -> StageReveal in fail-safe
// no-exam stagnation mode when post-cutoff Layer 1 material is insufficient.
// No reveals are accepted, 0 NOE is minted, and all committed bonds are
// refunded in full at Stage 7 (Axiom 2: never fall back to static memorizable text).
func (e *EpochEngine) MarkStagnantNoExam(futureBlockHash ncrypto.Hash) error {
	if e.Stage != StageCommit {
		return fmt.Errorf("%w: got %s, want %s", ErrWrongStage, e.Stage, StageCommit)
	}
	if futureBlockHash.IsZero() {
		return ErrInvalidExam
	}
	e.Stage = StageFutureReality
	e.FutureBlockHash = futureBlockHash
	e.CanaryExam = nil
	e.FullExam = nil
	e.ExamRoot = ncrypto.Hash{}
	e.NoExamStagnant = true
	e.Stage = StageReveal
	return nil
}

// Stage 3: SubmitReveal verifies ML-DSA-65 signature AND verifies that the revealed
// (arch_hash, weight_root, nonce) matches the miner's pre-cutoff blind commitment.
// Any attempt to copy/front-run another miner's revealed brain fails cryptographically.
func (e *EpochEngine) SubmitReveal(sub *RevealSubmission) error {
	if e.NoExamStagnant {
		return ErrNoExamInEpoch
	}
	if e.Stage != StageReveal {
		return fmt.Errorf("%w: got %s, want %s", ErrWrongStage, e.Stage, StageReveal)
	}
	if err := VerifyRevealSignature(sub); err != nil {
		return err
	}
	if sub.Epoch != e.Epoch {
		return ErrEpochMismatch
	}
	if sub.Tier != e.Policy.Tier.TierID {
		return ErrTierMismatch
	}

	rec, exists := e.Candidates[sub.MinerAddr]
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

	if e.DAStore != nil {
		manifest, stats, err := e.DAStore.PutBrain(sub.Brain)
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
	if e.Stage != StageReveal {
		return fmt.Errorf("%w: got %s, want %s", ErrWrongStage, e.Stage, StageReveal)
	}
	e.Stage = StageCanary
	if e.NoExamStagnant {
		e.Stage = StageDeterministicEval
		return nil
	}

	baseCanary, err := evalvm.Evaluate(e.Baseline, e.CanaryExam, e.Policy.Tier)
	if err != nil {
		return fmt.Errorf("protocol: baseline canary eval failed: %w", err)
	}
	e.BaselineCanaryLoss = baseCanary.LossInt64

	for _, addr := range e.CandidateOrder {
		rec := e.Candidates[addr]
		if rec.Reveal == nil {
			// Griefing penalty for committing without revealing
			penalty := (rec.Commitment.Bond * e.Policy.NonRevealPenaltyBps) / BasisPoints
			burned, _, err := e.Ledger.SlashBond(addr, penalty, nil)
			if err != nil {
				return err
			}
			remainder := rec.Commitment.Bond - penalty
			if remainder > 0 {
				if err := e.Ledger.UnlockBond(addr, remainder); err != nil {
					return err
				}
			}
			rec.Status = StatusNonRevealSlash
			rec.Reason = "failed to reveal after pre-cutoff commitment"
			rec.BondSlashed = penalty
			rec.BondBurned = burned
			rec.BondReturned = remainder
			e.TotalBurnedEpoch += burned
			continue
		}

		// LOCAL DAS SELF-CHECK STUB (v0.9 / storage.DASModeLocalSelfCheck):
		// Because v0.9 TxReveal carries the full Brain inline and SubmitReveal just
		// inserted it into e.DAStore, this local audit validates 4 KiB Merkle proof
		// plumbing only (StatusDataWithholdingSlash is unreachable in live v0.9
		// consensus). True network P2P anti-withholding DAS ships in Phase C (SPEC-006).
		if e.DAStore != nil && rec.Manifest != nil {
			dasSeed := ncrypto.DomainHash("noegesis/v0/das-epoch-seed", e.FutureBlockHash[:], addr[:])
			if err := storage.RunDASAudit(e.DAStore, rec.Manifest, dasSeed, e.DASSamples); err != nil {
				burned, _, serr := e.Ledger.SlashBond(addr, rec.Commitment.Bond, nil)
				if serr != nil {
					return serr
				}
				rec.Status = StatusDataWithholdingSlash
				rec.Reason = fmt.Sprintf("Merkle DAS audit failed: %v", err)
				rec.BondSlashed = rec.Commitment.Bond
				rec.BondBurned = burned
				e.TotalBurnedEpoch += burned
				continue
			}
		}

		res, evalErr := evalvm.Evaluate(rec.Reveal.Brain, e.CanaryExam, e.Policy.Tier)
		if evalErr != nil {
			burned, _, serr := e.Ledger.SlashBond(addr, rec.Commitment.Bond, nil)
			if serr != nil {
				return serr
			}
			rec.Status = StatusCanarySlash
			rec.Reason = fmt.Sprintf("SPEC-001 VM limit/validity failure: %v", evalErr)
			rec.BondSlashed = rec.Commitment.Bond
			rec.BondBurned = burned
			e.TotalBurnedEpoch += burned
			continue
		}
		rec.ActualCanaryLoss = res.LossInt64

		if res.LossInt64 != rec.Reveal.ClaimedCanaryLoss {
			burned, _, serr := e.Ledger.SlashBond(addr, rec.Commitment.Bond, nil)
			if serr != nil {
				return serr
			}
			rec.Status = StatusCanarySlash
			rec.Reason = fmt.Sprintf("falsified canary loss: claimed %d != actual %d", rec.Reveal.ClaimedCanaryLoss, res.LossInt64)
			rec.BondSlashed = rec.Commitment.Bond
			rec.BondBurned = burned
			e.TotalBurnedEpoch += burned
			continue
		}

		if res.LossInt64 > e.BaselineCanaryLoss+e.Policy.CanarySpamMarginMicroNats {
			burned, _, serr := e.Ledger.SlashBond(addr, rec.Commitment.Bond, nil)
			if serr != nil {
				return serr
			}
			rec.Status = StatusCanarySlash
			rec.Reason = fmt.Sprintf("canary spam threshold exceeded: %d > baseline(%d)+margin(%d)",
				res.LossInt64, e.BaselineCanaryLoss, e.Policy.CanarySpamMarginMicroNats)
			rec.BondSlashed = rec.Commitment.Bond
			rec.BondBurned = burned
			e.TotalBurnedEpoch += burned
			continue
		}

		rec.Status = StatusPassedCanary
	}

	e.Stage = StageDeterministicEval
	return nil
}

// Stage 5: RunDeterministicRanking evaluates the incumbent baseline on the full
// exam and optimistically ranks canary-passing candidates by claimed Loss_int64.
// Only candidates claiming deltaL >= DeltaL_min qualify for ProvisionalWinner.
func (e *EpochEngine) RunDeterministicRanking() error {
	if e.Stage != StageDeterministicEval {
		return fmt.Errorf("%w: got %s, want %s", ErrWrongStage, e.Stage, StageDeterministicEval)
	}
	if e.NoExamStagnant {
		e.RankedSurvivors = nil
		e.ProvisionalIndex = -1
		e.Stage = StageBisectionChallenge
		return nil
	}

	baseFull, err := evalvm.Evaluate(e.Baseline, e.FullExam, e.Policy.Tier)
	if err != nil {
		return fmt.Errorf("protocol: baseline full eval failed: %w", err)
	}
	e.BaselineFullLoss = baseFull.LossInt64
	e.BaselineFullStepLosses = baseFull.StepLosses
	e.BaselineFullBatchTotals = baseFull.BatchTotalsMicroNats

	var survivors []ncrypto.Address
	for _, addr := range e.CandidateOrder {
		if e.Candidates[addr].Status == StatusPassedCanary {
			survivors = append(survivors, addr)
		}
	}

	sort.Slice(survivors, func(i, j int) bool {
		ri := e.Candidates[survivors[i]]
		rj := e.Candidates[survivors[j]]
		if ri.Reveal.ClaimedFullLoss != rj.Reveal.ClaimedFullLoss {
			return ri.Reveal.ClaimedFullLoss < rj.Reveal.ClaimedFullLoss
		}
		return bytes.Compare(ri.Commitment.Commitment[:], rj.Commitment.Commitment[:]) < 0
	})

	e.RankedSurvivors = survivors
	e.selectNextProvisionalWinner(0)
	e.Stage = StageBisectionChallenge
	return nil
}

func (e *EpochEngine) selectNextProvisionalWinner(startIdx int) {
	e.ProvisionalIndex = -1
	for i := startIdx; i < len(e.RankedSurvivors); i++ {
		rec := e.Candidates[e.RankedSurvivors[i]]
		if rec.Status != StatusPassedCanary {
			continue
		}
		rQ16, err := ComputeLogRelativeGainQ16(e.BaselineFullLoss, rec.Reveal.ClaimedFullLoss)
		if err == nil && rQ16 >= e.Policy.RMinQ16 {
			e.ProvisionalIndex = i
			return
		}
	}
}

// ProvisionalWinner returns the current provisional winner record, or nil if none.
func (e *EpochEngine) ProvisionalWinner() *CandidateRecord {
	if e.ProvisionalIndex < 0 || e.ProvisionalIndex >= len(e.RankedSurvivors) {
		return nil
	}
	return e.Candidates[e.RankedSurvivors[e.ProvisionalIndex]]
}

// Stage 6: ChallengeProvisionalWinner executes an O(log T) interactive bisection
// fraud proof between the provisional winner and a bonded challenger, resolving the
// dispute with a single O(1) SPEC-001 step execution.
func (e *EpochEngine) ChallengeProvisionalWinner(challenger *ncrypto.KeyPair) (*BisectionResult, error) {
	if e.Stage != StageBisectionChallenge {
		return nil, fmt.Errorf("%w: got %s, want %s", ErrWrongStage, e.Stage, StageBisectionChallenge)
	}

	winner := e.ProvisionalWinner()
	if winner == nil {
		return nil, ErrNoProvisionalWinner
	}

	if err := e.Ledger.LockBond(challenger.Address, e.Policy.ChallengeBondNoets); err != nil {
		return nil, err
	}

	// Honest verifier computes true step checkpoints off-chain for bisection queries
	trueEval, err := evalvm.Evaluate(winner.Reveal.Brain, e.FullExam, e.Policy.Tier)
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
	snap, err := evalvm.CaptureStepSnapshot(winner.Reveal.Brain, e.FullExam, e.Policy.Tier, disputedStep)
	if err != nil {
		return nil, err
	}
	_, verifiedCheckpoint, verifiedRunning, err := evalvm.VerifySingleStep(winner.Reveal.Brain, e.Policy.Tier, snap)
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
		// Return challenger's bond and slash dishonest claimant (50% burn, 50% to challenger)
		if err := e.Ledger.UnlockBond(challenger.Address, e.Policy.ChallengeBondNoets); err != nil {
			return nil, err
		}
		burned, rewarded, err := e.Ledger.SlashBond(winner.Commitment.MinerAddr, winner.Commitment.Bond, &challenger.Address)
		if err != nil {
			return nil, err
		}
		winner.Status = StatusFraudSlash
		winner.Reason = details
		winner.BondSlashed = winner.Commitment.Bond
		winner.BondBurned = burned
		e.TotalBurnedEpoch += burned

		res.SlashedAmount = winner.Commitment.Bond
		res.BurnedAmount = burned
		res.ChallengerRewarded = rewarded

		// Promote next-best surviving candidate meeting DeltaL_min
		e.selectNextProvisionalWinner(e.ProvisionalIndex + 1)
	} else {
		// False challenge: slash challenger's bond (50% burn, 50% to honest claimant)
		claimantAddr := winner.Commitment.MinerAddr
		burned, rewarded, err := e.Ledger.SlashBond(challenger.Address, e.Policy.ChallengeBondNoets, &claimantAddr)
		if err != nil {
			return nil, err
		}
		e.TotalBurnedEpoch += burned

		res.SlashedAmount = e.Policy.ChallengeBondNoets
		res.BurnedAmount = burned
		res.ChallengerRewarded = 0
		_ = rewarded
	}

	e.Challenges = append(e.Challenges, res)
	return &res, nil
}

// Stage 7: FinalizeRatchetAndMint completes the epoch:
//   - If an unrefuted provisional winner stands with verified DeltaL >= DeltaL_min:
//     mints NOE reward, returns bond, and ratchets Baseline = Winner.Brain.
//   - If no breakthrough occurred: mints 0 NOE, retains Baseline, and returns all honest bonds.
func (e *EpochEngine) FinalizeRatchetAndMint() (*EpochSummary, error) {
	if e.Stage != StageBisectionChallenge {
		return nil, fmt.Errorf("%w: got %s, want %s", ErrWrongStage, e.Stage, StageBisectionChallenge)
	}
	e.Stage = StageRatchetAndMint

	summary := &EpochSummary{
		Epoch:              e.Epoch,
		TierName:           e.Policy.Tier.Name,
		BaselineBeforeName: e.Baseline.Name,
		BaselineAfterName:  e.Baseline.Name,
		BaselineFullLoss:   e.BaselineFullLoss,
		BaselineCanaryLoss: e.BaselineCanaryLoss,
		Challenges:         append([]BisectionResult(nil), e.Challenges...),
	}

	if e.NoExamStagnant {
		for _, addr := range e.CandidateOrder {
			rec := e.Candidates[addr]
			if rec.Commitment.Bond > 0 {
				if err := e.Ledger.UnlockBond(addr, rec.Commitment.Bond); err != nil {
					return nil, err
				}
				rec.BondReturned = rec.Commitment.Bond
			}
			rec.Status = StatusHonestRunnerUp
			rec.Reason = "stagnant epoch (no exam issued; bond refunded in full)"
		}
		summary.TotalBurnedInEpoch = e.TotalBurnedEpoch
		e.Summary = summary
		e.Stage = StageFinalized
		return summary, nil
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
		trueEval, evalErr := evalvm.Evaluate(winner.Reveal.Brain, e.FullExam, e.Policy.Tier)
		if evalErr != nil ||
			trueEval.LossInt64 != winner.Reveal.ClaimedFullLoss ||
			trueEval.TraceRoot != winner.Reveal.ClaimedTraceRoot {
			addr := winner.Commitment.MinerAddr
			if winner.Commitment.Bond > 0 {
				burned, _, serr := e.Ledger.SlashBond(addr, winner.Commitment.Bond, nil)
				if serr != nil {
					return nil, serr
				}
				winner.BondSlashed = winner.Commitment.Bond
				winner.BondBurned = burned
				e.TotalBurnedEpoch += burned
			}
			winner.Status = StatusFraudSlash
			if evalErr != nil {
				winner.Reason = fmt.Sprintf("stage 7 unconditional re-verification failed: %v", evalErr)
			} else {
				winner.Reason = fmt.Sprintf("stage 7 unconditional re-verification fraud: claimed loss=%d trace=%s, actual loss=%d trace=%s",
					winner.Reveal.ClaimedFullLoss, winner.Reveal.ClaimedTraceRoot.Short(),
					trueEval.LossInt64, trueEval.TraceRoot.Short())
			}
			e.selectNextProvisionalWinner(e.ProvisionalIndex + 1)
			winner = e.ProvisionalWinner()
			continue
		}

		// SPEC-005 §3 Condition 2: log-relative gain r_q16 >= r_min_q16
		rQ16, rErr := ComputeLogRelativeGainQ16(e.BaselineFullLoss, trueEval.LossInt64)
		if rErr != nil || rQ16 < e.Policy.RMinQ16 {
			winner.Reason = fmt.Sprintf("below minimum log-relative gain: r_q16=%d < r_min_q16=%d", rQ16, e.Policy.RMinQ16)
			e.selectNextProvisionalWinner(e.ProvisionalIndex + 1)
			winner = e.ProvisionalWinner()
			continue
		}

		// SPEC-005 §3 Condition 3: paired batch-means statistical significance (mean - Z*se >= 0)
		if e.Policy.SignificanceMinBatches > 0 {
			batchSize := e.Policy.SignificanceBatchBytes
			if batchSize <= 0 {
				batchSize = SignificanceBatchBytes
			}
			var baseBatches, candBatches []int64
			if batchSize == evalvm.DefaultBatchBytes {
				baseBatches = e.BaselineFullBatchTotals
				candBatches = trueEval.BatchTotalsMicroNats
			} else {
				baseBatches = evalvm.BatchTotals(e.BaselineFullStepLosses, batchSize)
				candBatches = evalvm.BatchTotals(trueEval.StepLosses, batchSize)
			}
			sig := CheckBatchSignificance(baseBatches, candBatches, e.Policy.SignificanceMinBatches, e.Policy.SignificanceZ)
			if !sig.Passed {
				winner.Reason = fmt.Sprintf("failed batch-means significance gate: batches=%d mean=%d se=%d z=%d",
					sig.Batches, sig.Mean, sig.StdErr, e.Policy.SignificanceZ)
				e.selectNextProvisionalWinner(e.ProvisionalIndex + 1)
				winner = e.ProvisionalWinner()
				continue
			}
		}

		verifiedWinnerEval = trueEval
		verifiedWinnerRQ16 = rQ16
		break
	}
	if winner != nil && verifiedWinnerEval != nil {
		// Reward math strictly uses consensus-recomputed verifiedWinnerEval.LossInt64 -> verifiedWinnerRQ16.
		deltaL := e.BaselineFullLoss - verifiedWinnerEval.LossInt64
		reward := ComputeEpochReward(
			e.Ledger.RemainingReserve(),
			e.Policy.Tier.TierID,
			verifiedWinnerRQ16,
		)

		addr := winner.Commitment.MinerAddr
		e.Ledger.Mint(addr, reward)
		if err := e.Ledger.UnlockBond(addr, winner.Commitment.Bond); err != nil {
			return nil, err
		}

		winner.Status = StatusWinner
		winner.RewardMinted = reward
		winner.BondReturned = winner.Commitment.Bond

		// Irreversible Open-Source Ratchet: M_t <- M*
		e.Baseline = winner.Reveal.Brain
		if winner.Manifest != nil {
			e.BaselineManifest = winner.Manifest
		}

		summary.Breakthrough = true
		summary.WinnerAddr = &addr
		summary.WinnerBrainName = winner.Reveal.Brain.Name
		summary.WinnerFullLoss = verifiedWinnerEval.LossInt64
		summary.DeltaLMicroNats = deltaL
		summary.WinnerRQ16 = verifiedWinnerRQ16
		summary.SignificancePassed = true
		summary.MintedNoets = reward
		summary.BaselineAfterName = e.Baseline.Name
		summary.Ratcheted = true
	}

	// Return bonds to all other honest canary-passing miners, tally dedup savings,
	// and collect fraudulent free-slot (bond == 0) addresses for cooldown enforcement.
	for _, addr := range e.CandidateOrder {
		rec := e.Candidates[addr]
		summary.DedupSavedBytes += rec.DedupSavedBytes
		if rec.Status == StatusPassedCanary {
			if err := e.Ledger.UnlockBond(addr, rec.Commitment.Bond); err != nil {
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
	if !e.SkipGC && e.DAStore != nil && e.BaselineManifest != nil {
		reclaimedChunks, reclaimedBytes := e.DAStore.GarbageCollect([]*storage.BrainManifest{e.BaselineManifest})
		summary.GCReclaimedChunks = reclaimedChunks
		summary.GCReclaimedBytes = reclaimedBytes
	}

	summary.TotalBurnedInEpoch = e.TotalBurnedEpoch
	e.Summary = summary
	e.Stage = StageFinalized
	return summary, nil
}
