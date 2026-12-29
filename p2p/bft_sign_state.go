package p2p

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

type fatalSentinelError struct {
	msg string
}

func (e fatalSentinelError) Error() string { return e.msg }
func (e fatalSentinelError) Unwrap() error { return ErrFatalConsensusStop }

func wrapFatalStop(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrFatalConsensusStop) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrFatalConsensusStop, err)
}

var (
	// ErrFatalConsensusStop is the single unified LockOutFatal root sentinel
	// across all fatal consensus, WAL persistence, WAL corruption, and local
	// blockstore persistence failures (Round-13 P0 #1). All specific fatal
	// sentinels (ErrFatalConsensusCommit, ErrFatalWALPersist, ErrSignStateCorrupt)
	// and node disk-fatal errors match errors.Is(err, ErrFatalConsensusStop).
	ErrFatalConsensusStop = errors.New("p2p: fatal unrecoverable consensus stop")

	// ErrDoubleSignPrevented is returned when a validator attempts to sign a
	// conflicting block hash for the same (Height, Round, Step) or regress below
	// its persisted high-water mark (Tendermint priv_validator_state).
	ErrDoubleSignPrevented = errors.New("p2p: double-sign prevented by persisted priv_validator_state")

	// ErrSignStateMissing is returned when priv_validator_state.json does not
	// exist. A validator MUST NOT silently start from height 0 without an
	// explicit operator init (P0 #2).
	ErrSignStateMissing = errors.New("p2p: priv_validator_state.json missing (run explicit init-validator-state before starting validator)")

	// ErrSignStateAlreadyExists is returned when InitSignStateStore is invoked
	// on an existing WAL file, preventing accidental watermark reset.
	ErrSignStateAlreadyExists = errors.New("p2p: priv_validator_state.json already exists")

	// ErrSignStateRequired is returned when a validator attempts to sign a BFT
	// vote without a persisted WAL (e.g., empty DataDir).
	ErrSignStateRequired = errors.New("p2p: refusing to sign BFT vote without persisted priv_validator_state WAL (non-empty DataDir required)")

	// ErrSignStateCorrupt is returned when priv_validator_state.json contains an
	// undecodable block body, a block whose canonical hash or height disagrees with
	// its committed LockedBlockHash/ValidBlockHash, or inconsistent hash/round fields.
	// Validators MUST refuse startup rather than silently downgrading WAL state (Round-7 P1 #4).
	ErrSignStateCorrupt error = fatalSentinelError{msg: "p2p: corrupted priv_validator_state WAL"}

	// ErrFatalWALPersist is returned whenever atomically persisting/fsyncing
	// priv_validator_state.json fails (disk full, permission denied, directory
	// fsync error). Following CometBFT FilePV semantics, callers MUST treat this
	// as an unrecoverable fatal consensus stop without mutating in-memory lock
	// or vote state (Round-9 P1 #4).
	ErrFatalWALPersist error = fatalSentinelError{msg: "p2p: fatal priv_validator_state WAL persistence failure"}
)

const (
	// SignStepPropose represents a signed BFT proposal in priv_validator_state.json,
	// strictly ordered before ledger.VoteTypePrevote (1) and ledger.VoteTypeCommit (2)
	// so proposals are fsynced to WAL BEFORE signing/broadcasting (CometBFT FilePV
	// step monotonicity: Propose < Prevote < Precommit; Round-8 P1 #6).
	SignStepPropose ledger.VoteType = 0
)

// ValidatorSignState is the on-disk JSON schema for crash-safe Tendermint Wire v8+
// anti-equivocation & Proof-of-Lock persistence (SPEC-003 §3.6 & §4.5.3).
type ValidatorSignState struct {
	GenesisHashHex          string              `json:"genesis_hash"`
	LastHeight              uint64              `json:"last_height"`
	LastRound               uint32              `json:"last_round"`
	LastStep                ledger.VoteType     `json:"last_step"`
	LastBlockHash           string              `json:"last_block_hash,omitempty"`
	LastSignBytesHex        string              `json:"last_sign_bytes_hex,omitempty"`
	LastSignatureHex        string              `json:"last_signature_hex,omitempty"`
	LastProposalRound       uint32              `json:"last_proposal_round,omitempty"`
	LastProposalValidRound  int64               `json:"last_proposal_valid_round,omitempty"`
	LastProposalBlockHash   string              `json:"last_proposal_block_hash,omitempty"`
	LastProposalBlockHex    string              `json:"last_proposal_block_hex,omitempty"`
	LastPrevoteRound        uint32              `json:"last_prevote_round,omitempty"`
	LastPrevoteBlockHash    string              `json:"last_prevote_block_hash,omitempty"`
	LastPrevoteSignBytesHex string              `json:"last_prevote_sign_bytes_hex,omitempty"`
	LastPrevoteSignatureHex string              `json:"last_prevote_signature_hex,omitempty"`
	LockedHeight            uint64              `json:"locked_height,omitempty"`
	LockedRound             int64               `json:"locked_round"`
	LockedBlockHash         string              `json:"locked_block_hash,omitempty"`
	LockedBlockHex          string              `json:"locked_block_hex,omitempty"`
	ValidHeight             uint64              `json:"valid_height,omitempty"`
	ValidRound              int64               `json:"valid_round"`
	ValidBlockHash          string              `json:"valid_block_hash,omitempty"`
	ValidBlockHex           string              `json:"valid_block_hex,omitempty"`
	ValidPOLPrevotes        []ledger.CommitVote `json:"valid_pol_prevotes,omitempty"`
	SkippedHeight           bool                `json:"skipped_height,omitempty"` // Set by explicit init to skip the in-progress height
}

// walDirSyncer abstracts parent-directory fsync on atomic WAL persistence so
// production code always fsyncs via os.Open + Sync and tests can deterministically
// exercise directory-fsync failure without package-level function variables.
type walDirSyncer interface {
	SyncDir(dirPath string) error
}

type osWALDirSyncer struct{}

func (osWALDirSyncer) SyncDir(dirPath string) error {
	return syncWALDir(dirPath)
}

// FatalLatch is the single authoritative first-error-wins fatal stop latch
// shared across SignStateStore, PeerNode, and DevnetNode (Round-14 P0 #1).
// All latched errors match errors.Is(err, ErrFatalConsensusStop).
// Uses zero channels so p2p/bft_sign_state.go remains strictly compliant with
// TestA4ConsensusInvariantsASTGate; callers requiring a signal channel register
// a callback via SetOnFirstFatal.
type FatalLatch struct {
	mu           sync.Mutex
	err          error
	onFirstFatal func()
}

// NewFatalLatch initializes a fresh un-triggered FatalLatch.
func NewFatalLatch() *FatalLatch {
	return &FatalLatch{}
}

// SetOnFirstFatal registers a callback invoked once when the latch first
// transitions to fatal. If the latch is already triggered, fn runs immediately.
func (l *FatalLatch) SetOnFirstFatal(fn func()) {
	if l == nil || fn == nil {
		return
	}
	l.mu.Lock()
	already := l.err != nil
	if !already {
		prev := l.onFirstFatal
		if prev == nil {
			l.onFirstFatal = fn
		} else {
			l.onFirstFatal = func() {
				prev()
				fn()
			}
		}
	}
	l.mu.Unlock()
	if already {
		fn()
	}
}

// latchNoCallback records err as the single canonical fatal stop error
// (first-error-wins) and returns the latched error plus any one-shot first-fatal
// callback to invoke OUTSIDE all locks.
func (l *FatalLatch) latchNoCallback(err error) (error, func()) {
	if l == nil || err == nil {
		return nil, nil
	}
	wrapped := wrapFatalStop(err)
	var cb func()
	l.mu.Lock()
	if l.err == nil {
		l.err = wrapped
		cb = l.onFirstFatal
		l.onFirstFatal = nil
	} else {
		wrapped = l.err
	}
	l.mu.Unlock()
	return wrapped, cb
}

// Latch records err as the single canonical fatal stop error (first-error-wins),
// wraps it with ErrFatalConsensusStop, invokes any registered first-fatal
// callback outside the lock, and returns the latched error.
func (l *FatalLatch) Latch(err error) error {
	wrapped, cb := l.latchNoCallback(err)
	if cb != nil {
		cb()
	}
	return wrapped
}

// Err returns the single latched fatal error, or nil if healthy.
func (l *FatalLatch) Err() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err
}

// SignStateStore persists the validator's last signed (Height, Round, Step, BlockHash),
// CometBFT FilePV LastSignBytes/LastSignature for idempotent same-(h,r) restart
// re-emission, and active Tendermint lock/valid blocks with atomic temp-file +
// fsync + rename + directory fsync BEFORE emitting any BFT signature.
//
// Once any persistence or WAL self-validation failure occurs, SignStateStore
// latches its shared FatalLatch permanently and refuses all subsequent signing
// or persistence calls (CometBFT FilePV fail-closed halt semantics, Round-10 P0 #3).
type SignStateStore struct {
	wireV11     bool
	mu          sync.Mutex
	path        string
	genesisHash ncrypto.Hash
	state       ValidatorSignState
	dirSyncer   walDirSyncer
	fatalLatch  *FatalLatch
}

func (s *SignStateStore) latchLocked() *FatalLatch {
	if s.fatalLatch == nil {
		s.fatalLatch = NewFatalLatch()
	}
	return s.fatalLatch
}

// AttachFatalLatch binds this SignStateStore to a shared authoritative FatalLatch
// (owned by PeerNode / DevnetNode) so all layers observe the exact same first
// fatal error without independent latches drifting (Round-14 P0 #1 / Round-15 P0 #3).
func (s *SignStateStore) AttachFatalLatch(shared *FatalLatch) {
	if s == nil || shared == nil {
		return
	}
	var cb func()
	s.mu.Lock()
	if s.fatalLatch != nil && s.fatalLatch != shared {
		if prev := s.fatalLatch.Err(); prev != nil {
			_, cb = shared.latchNoCallback(prev)
		}
	}
	s.fatalLatch = shared
	s.mu.Unlock()
	if cb != nil {
		cb()
	}
}

// FatalError returns the latched fatal WAL persistence/corruption error, if any.
func (s *SignStateStore) FatalError() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	l := s.fatalLatch
	s.mu.Unlock()
	return l.Err()
}

// LockOutFatal permanently locks this SignStateStore after a fatal consensus or
// WAL error so no subsequent signing or persistence call can succeed.
// All locked-out errors unify under ErrFatalConsensusStop (Round-13/14/15 P0 #1/#3).
// Latching happens under s.mu (with callbacks invoked after unlock) so a
// concurrent AttachFatalLatch can never swap latches across an unlocked gap.
func (s *SignStateStore) LockOutFatal(err error) {
	if s == nil || err == nil {
		return
	}
	s.mu.Lock()
	_, cb := s.latchLocked().latchNoCallback(err)
	s.mu.Unlock()
	if cb != nil {
		cb()
	}
}

func (s *SignStateStore) latchCorruptLocked(err error) error {
	if s != nil && err != nil && errors.Is(err, ErrSignStateCorrupt) {
		return s.latchLocked().Latch(err)
	}
	return err
}

func (s *SignStateStore) syncer() walDirSyncer {
	if s != nil && s.dirSyncer != nil {
		return s.dirSyncer
	}
	return osWALDirSyncer{}
}

// OpenSignStateStore strictly loads an existing priv_validator_state.json bound
// to genesisHash. If the WAL file is missing, it returns ErrSignStateMissing
// instead of silently resetting to height 0 (P0 #2).
func OpenSignStateStore(path string, genesisHash ncrypto.Hash) (*SignStateStore, error) {
	return openSignStateStore(path, genesisHash, false)
}

func openSignStateStore(path string, genesisHash ncrypto.Hash, wireV11 bool) (*SignStateStore, error) {
	if path == "" {
		return nil, ErrSignStateRequired
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: %s", ErrSignStateMissing, path)
		}
		return nil, fmt.Errorf("p2p: read sign state %s: %w", path, err)
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: empty sign state file %s", ErrSignStateMissing, path)
	}
	var st ValidatorSignState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("p2p: parse sign state %s: %w", path, err)
	}
	if st.GenesisHashHex == "" || st.GenesisHashHex != genesisHash.Hex() {
		return nil, fmt.Errorf("p2p: sign state %s genesis %q != chain genesis %s", path, st.GenesisHashHex, genesisHash.Hex())
	}
	if err := validateWALSignStateForWire(&st, wireV11); err != nil {
		return nil, fmt.Errorf("p2p: sign state %s: %w", path, err)
	}
	return &SignStateStore{
		wireV11:     wireV11,
		path:        path,
		genesisHash: genesisHash,
		state:       st,
	}, nil
}

// OpenSignStateStoreWithValidators strictly loads priv_validator_state.json,
// performs full stateless block-body validation, and cryptographically verifies
// persisted ValidPOLPrevotes against vs (Round-8 P1 #6).
func OpenSignStateStoreWithValidators(path string, genesisHash ncrypto.Hash, vs *ledger.ValidatorSet) (*SignStateStore, error) {
	store, err := OpenSignStateStore(path, genesisHash)
	if err != nil {
		return nil, err
	}
	if err := store.VerifyConsensusContext(0, nil, func(uint64) *ledger.ValidatorSet { return vs }); err != nil {
		return nil, err
	}
	return store, nil
}

func decodeWALHashHex(field, hexStr string) (ncrypto.Hash, error) {
	raw, err := hex.DecodeString(hexStr)
	if err != nil || len(raw) != 32 {
		return ncrypto.Hash{}, fmt.Errorf("%w: invalid %s %q", ErrSignStateCorrupt, field, hexStr)
	}
	var h ncrypto.Hash
	copy(h[:], raw)
	return h, nil
}

// validateBlockBodyStateless is the shared stateless block-body gate used by
// WAL load validation, pending-quorum missing-block fetch delivery (Round-11
// P0 #2), proposal entry gating, and MsgBlock sync gating (Round-11/13 P0 #2).
// Cheap count, byte-bound, schedule, and SHA-256 commitment checks (TxCount,
// TxRoot, EvidenceHash, ExamRoot) run BEFORE expensive ML-DSA-65 signature
// verifications (ProposerSig, VerifyTx, VerifyEquivocationEvidence).
// Any failure is strictly a stateless commitment/signature defect (peer fault
// on the network, or ErrSignStateCorrupt on WAL load) — never a local execution
// divergence.
func validateBlockBodyStateless(blk *ledger.Block, sched *ledger.EpochSchedule, requireNilQC bool) error {
	return validateBlockBodyWithLimit(blk, sched, requireNilQC, MaxEncodedBlockBytes)
}

// Local WAL replay has no transport ceiling. All other checks still apply.
const replayWithoutFrameLimit = -1

func validateBlockBodyWithLimit(blk *ledger.Block, sched *ledger.EpochSchedule, requireNilQC bool, limit int) error {
	if blk == nil {
		return errors.New("nil block")
	}
	if blk.Header.Height == 0 {
		return errors.New("cannot lock/validate genesis height 0")
	}
	if blk.Header.Round > ledger.MaxBFTRound {
		return fmt.Errorf("header round %d exceeds MaxBFTRound %d", blk.Header.Round, ledger.MaxBFTRound)
	}
	if requireNilQC && blk.QC != nil {
		return errors.New("unexpected non-nil QC on pre-finality block")
	}
	if len(blk.ProposerPubKey) != ncrypto.PublicKeySize || ncrypto.AddressFromPublicKey(blk.ProposerPubKey) != blk.Header.Proposer {
		return errors.New("proposer public key/address mismatch")
	}
	// Cheap count, nil-element, byte-size, and commitment-root checks FIRST
	// (before ML-DSA-65 signature verification across up to MaxBlockTxs=2048).
	if len(blk.Txs) > ledger.MaxBlockTxs {
		return fmt.Errorf("tx count %d exceeds MaxBlockTxs %d", len(blk.Txs), ledger.MaxBlockTxs)
	}
	if blk.Header.TxCount != uint32(len(blk.Txs)) {
		return fmt.Errorf("header TxCount %d != len(Txs) %d", blk.Header.TxCount, len(blk.Txs))
	}
	var txBytes uint64
	for i, tx := range blk.Txs {
		if tx == nil {
			return fmt.Errorf("nil tx at index %d", i)
		}
		txBytes += ledger.EstimateTxBytesV10(tx)
		if txBytes > ledger.MaxBlockTxBytes {
			return fmt.Errorf("tx bytes %d exceeds MaxBlockTxBytes %d", txBytes, ledger.MaxBlockTxBytes)
		}
	}
	if ledger.ComputeTxRoot(blk.Txs) != blk.Header.TxRoot {
		return errors.New("TxRoot mismatch")
	}
	if len(blk.Evidence) > ledger.MaxBlockEvidenceCount {
		return fmt.Errorf("evidence count %d exceeds MaxBlockEvidenceCount %d", len(blk.Evidence), ledger.MaxBlockEvidenceCount)
	}
	var evBytes uint64
	for i, ev := range blk.Evidence {
		if ev == nil {
			return fmt.Errorf("nil evidence at index %d", i)
		}
		evBytes += ledger.EstimateEvidenceBytes(ev)
		if evBytes > ledger.MaxBlockEvidenceBytes {
			return fmt.Errorf("evidence bytes %d exceeds MaxBlockEvidenceBytes %d", evBytes, ledger.MaxBlockEvidenceBytes)
		}
	}
	if ledger.ComputeEvidenceRoot(blk.Evidence) != blk.Header.EvidenceHash {
		return errors.New("EvidenceHash mismatch")
	}
	if blk.ExamPayload != nil {
		if err := blk.ExamPayload.Validate(); err != nil {
			return fmt.Errorf("invalid ExamPayload: %v", err)
		}
		expectedRoot := blk.ExamPayload.CanonicalExamRoot(blk.Header.Epoch, blk.Header.PrevHash)
		if blk.Header.ExamRoot != expectedRoot {
			return fmt.Errorf("ExamRoot %s != CanonicalExamRoot %s", blk.Header.ExamRoot.Short(), expectedRoot.Short())
		}
	}
	if sched != nil {
		if err := validateBlockSchedule(blk, sched); err != nil {
			return err
		}
	}
	// Whole-block canonical re-encoding size bound BEFORE ML-DSA-65 verification
	// (Round-15 P0 #2): rejects relay-padded uncommitted fields (ExamPayload.Name,
	// Brain.Name, unused tx fields, etc.) as a recoverable peer fault so
	// the block can be forwarded within the corresponding frame budget.
	if limit != replayWithoutFrameLimit {
		if _, err := checkBlockLimit(blk, limit); err != nil {
			return err
		}
	}
	// Expensive ML-DSA-65 signature verifications ONLY after all cheap commitment checks pass.
	if err := ncrypto.Verify(blk.ProposerPubKey, ledger.ContextBlock, blk.Header.Encode(), blk.ProposerSig); err != nil {
		return fmt.Errorf("invalid proposer signature over Header.Encode: %v", err)
	}
	for i, tx := range blk.Txs {
		if err := ledger.VerifyTx(tx); err != nil {
			return fmt.Errorf("tx[%d] failed stateless VerifyTx: %v", i, err)
		}
	}
	for i, ev := range blk.Evidence {
		if err := ledger.VerifyEquivocationEvidence(ev); err != nil {
			return fmt.Errorf("evidence[%d] failed stateless VerifyEquivocationEvidence: %v", i, err)
		}
	}
	return nil
}

func validateBlockSchedule(blk *ledger.Block, sched *ledger.EpochSchedule) error {
	if sched == nil || blk == nil {
		return nil
	}
	if blk.Header.Epoch == 0 {
		return errors.New("invalid epoch 0")
	}
	hStart, _, hExam, _, hFinal := sched.Bounds(blk.Header.Epoch)
	h := blk.Header.Height
	if h < hStart || h > hFinal {
		return fmt.Errorf("height %d outside epoch %d bounds [%d,%d]", h, blk.Header.Epoch, hStart, hFinal)
	}
	if h <= hExam {
		if blk.ExamPayload != nil {
			return fmt.Errorf("premature ExamPayload at height %d <= H_exam %d", h, hExam)
		}
		if !blk.Header.ExamRoot.IsZero() {
			return fmt.Errorf("premature non-zero ExamRoot at height %d <= H_exam %d", h, hExam)
		}
	} else if h == hExam+1 {
		if blk.ExamPayload == nil && !blk.Header.ExamRoot.IsZero() {
			return fmt.Errorf("nil ExamPayload with non-zero ExamRoot at H_exam+1 (%d)", h)
		}
	} else if blk.ExamPayload != nil {
		return fmt.Errorf("unexpected ExamPayload at height %d (only allowed at H_exam+1=%d)", h, hExam+1)
	}
	return nil
}

// validateWALBlockStateless runs full stateless block-body validation on a WAL
// block payload (Round-8 P1 #6 & Round-9 P1 #4).
func validateWALBlockStateless(field string, blk *ledger.Block) error {
	if err := validateBlockBodyWithLimit(blk, nil, true, replayWithoutFrameLimit); err != nil {
		return fmt.Errorf("%w: %s %v", ErrSignStateCorrupt, field, err)
	}
	return nil
}

func validateWALBlockSchedule(field string, blk *ledger.Block, sched *ledger.EpochSchedule) error {
	if err := validateBlockSchedule(blk, sched); err != nil {
		return fmt.Errorf("%w: %s %v", ErrSignStateCorrupt, field, err)
	}
	return nil
}

func decodeAndVerifyWALBlock(field, blockHex string, expectedHeight uint64, expectedHash ncrypto.Hash) (*ledger.Block, error) {
	blkBytes, err := hex.DecodeString(blockHex)
	if err != nil {
		return nil, fmt.Errorf("%w: %s invalid hex: %v", ErrSignStateCorrupt, field, err)
	}
	blk, err := decodeBlockFromWAL(blkBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %s decode failed: %v", ErrSignStateCorrupt, field, err)
	}
	if blk.Header.Height != expectedHeight {
		return nil, fmt.Errorf("%w: %s height %d != committed height %d", ErrSignStateCorrupt, field, blk.Header.Height, expectedHeight)
	}
	if got := blk.Hash(); got != expectedHash {
		return nil, fmt.Errorf("%w: %s hash %s != committed hash %s", ErrSignStateCorrupt, field, got.Hex(), expectedHash.Hex())
	}
	if err := validateWALBlockStateless(field, blk); err != nil {
		return nil, err
	}
	return blk, nil
}

// validateWALSignState strictly verifies every persisted hash, step, POL
// structure, and block payload in priv_validator_state.json at startup
// (Round-7 P1 #4 & Round-8 P1 #6). Any decode error, trailing bytes, invalid
// proposer signature, root mismatch, missing LockedBlockHex for LockedHeight>0,
// or missing/malformed POL prevotes fails closed with ErrSignStateCorrupt.
func validateWALSignState(st *ValidatorSignState) error {
	return validateWALSignStateForWire(st, false)
}

func validateWALSignStateForWire(st *ValidatorSignState, wireV11 bool) error {
	if st.LastStep != SignStepPropose && st.LastStep != ledger.VoteTypePrevote && st.LastStep != ledger.VoteTypeCommit {
		return fmt.Errorf("%w: invalid last_step %d", ErrSignStateCorrupt, st.LastStep)
	}
	if st.LastHeight == 0 {
		if st.LastRound != 0 || st.LastStep != SignStepPropose || st.LastBlockHash != "" || st.LastSignBytesHex != "" || st.LastSignatureHex != "" || st.LastPrevoteBlockHash != "" || st.LastPrevoteSignBytesHex != "" || st.LastPrevoteSignatureHex != "" || st.LastProposalBlockHash != "" || st.LastProposalBlockHex != "" || st.SkippedHeight {
			return fmt.Errorf("%w: non-empty vote/proposal metadata with last_height=0", ErrSignStateCorrupt)
		}
	}
	if st.LastBlockHash != "" {
		if _, err := decodeWALHashHex("last_block_hash", st.LastBlockHash); err != nil {
			return err
		}
	}
	if st.LastSignBytesHex != "" {
		if _, err := hex.DecodeString(st.LastSignBytesHex); err != nil {
			return fmt.Errorf("%w: invalid last_sign_bytes_hex: %v", ErrSignStateCorrupt, err)
		}
	}
	if st.LastSignatureHex != "" {
		sig, err := hex.DecodeString(st.LastSignatureHex)
		if err != nil || len(sig) != ncrypto.SignatureSize {
			return fmt.Errorf("%w: invalid last_signature_hex (len=%d)", ErrSignStateCorrupt, len(sig))
		}
	}
	if st.LastProposalBlockHash != "" {
		lastPropHash, err := decodeWALHashHex("last_proposal_block_hash", st.LastProposalBlockHash)
		if err != nil {
			return err
		}
		if st.LastProposalBlockHex != "" {
			if st.LastSignBytesHex == "" || st.LastSignatureHex == "" {
				return fmt.Errorf("%w: last_proposal_block_hex requires non-empty last_sign_bytes_hex and last_signature_hex", ErrSignStateCorrupt)
			}
			if _, err := decodeWALProposal(wireV11, "last_proposal_block_hex", st.LastProposalBlockHex, st.LastHeight, lastPropHash); err != nil {
				return err
			}
		}
	} else if st.LastProposalBlockHex != "" {
		return fmt.Errorf("%w: last_proposal_block_hex present without last_proposal_block_hash", ErrSignStateCorrupt)
	}
	if st.LastPrevoteBlockHash != "" {
		if _, err := decodeWALHashHex("last_prevote_block_hash", st.LastPrevoteBlockHash); err != nil {
			return err
		}
	}
	if st.LastPrevoteSignBytesHex != "" {
		if _, err := hex.DecodeString(st.LastPrevoteSignBytesHex); err != nil {
			return fmt.Errorf("%w: invalid last_prevote_sign_bytes_hex: %v", ErrSignStateCorrupt, err)
		}
	}
	if st.LastPrevoteSignatureHex != "" {
		sig, err := hex.DecodeString(st.LastPrevoteSignatureHex)
		if err != nil || len(sig) != ncrypto.SignatureSize {
			return fmt.Errorf("%w: invalid last_prevote_signature_hex (len=%d)", ErrSignStateCorrupt, len(sig))
		}
	}

	var lockedHash ncrypto.Hash
	var lockedBlk *walProposal
	if st.LockedHeight == 0 {
		if st.LockedBlockHash != "" || st.LockedBlockHex != "" {
			return fmt.Errorf("%w: locked block metadata present with locked_height=0", ErrSignStateCorrupt)
		}
		st.LockedRound = -1
	} else {
		if st.LockedRound < 0 || st.LockedRound > int64(ledger.MaxBFTRound) {
			return fmt.Errorf("%w: locked_height=%d with out-of-range locked_round=%d", ErrSignStateCorrupt, st.LockedHeight, st.LockedRound)
		}
		var err error
		lockedHash, err = decodeWALHashHex("locked_block_hash", st.LockedBlockHash)
		if err != nil {
			return err
		}
		if st.LockedBlockHex == "" {
			return fmt.Errorf("%w: locked_height=%d missing required locked_block_hex", ErrSignStateCorrupt, st.LockedHeight)
		}
		lockedBlk, err = decodeWALProposal(wireV11, "locked_block_hex", st.LockedBlockHex, st.LockedHeight, lockedHash)
		if err != nil {
			return err
		}
	}

	if st.ValidHeight == 0 {
		if st.ValidBlockHash != "" || st.ValidBlockHex != "" || len(st.ValidPOLPrevotes) > 0 {
			return fmt.Errorf("%w: valid block metadata present with valid_height=0", ErrSignStateCorrupt)
		}
		st.ValidRound = -1
	} else {
		if st.ValidRound < 0 || st.ValidRound > int64(ledger.MaxBFTRound) {
			return fmt.Errorf("%w: valid_height=%d with out-of-range valid_round=%d", ErrSignStateCorrupt, st.ValidHeight, st.ValidRound)
		}
		validHash, err := decodeWALHashHex("valid_block_hash", st.ValidBlockHash)
		if err != nil {
			return err
		}
		if st.ValidBlockHex != "" {
			if _, err := decodeWALProposal(wireV11, "valid_block_hex", st.ValidBlockHex, st.ValidHeight, validHash); err != nil {
				return err
			}
		} else {
			// Single-copy WAL deduplication (Round-7 P1 #4): ValidBlockHex may be
			// omitted ONLY when ValidHeight/ValidBlockHash matches LockedHeight/
			// LockedBlockHash and the single verified block body is in LockedBlockHex.
			if !(st.LockedHeight == st.ValidHeight && st.LockedBlockHash == st.ValidBlockHash && lockedBlk != nil) {
				return fmt.Errorf("%w: valid_height=%d missing valid_block_hex without matching locked_block_hex", ErrSignStateCorrupt, st.ValidHeight)
			}
		}
		if len(st.ValidPOLPrevotes) == 0 {
			return fmt.Errorf("%w: valid_height=%d missing required valid_pol_prevotes", ErrSignStateCorrupt, st.ValidHeight)
		}
		seen := make(map[ncrypto.Address]bool, len(st.ValidPOLPrevotes))
		for i, cv := range st.ValidPOLPrevotes {
			if cv.ValidatorAddr == (ncrypto.Address{}) {
				return fmt.Errorf("%w: valid_pol_prevotes[%d] zero validator address", ErrSignStateCorrupt, i)
			}
			if seen[cv.ValidatorAddr] {
				return fmt.Errorf("%w: valid_pol_prevotes duplicate validator %s", ErrSignStateCorrupt, cv.ValidatorAddr.Short())
			}
			if len(cv.Signature) != ncrypto.SignatureSize {
				return fmt.Errorf("%w: valid_pol_prevotes[%d] invalid signature length %d", ErrSignStateCorrupt, i, len(cv.Signature))
			}
			seen[cv.ValidatorAddr] = true
		}
	}
	return nil
}

// VerifyConsensusContext performs consensus-context-dependent WAL validation
// (Round-8 P1 #6): schedule-aware ExamPayload/ExamRoot bounds on persisted
// locked/valid blocks, committee membership of block proposers, and full
// ML-DSA-65 cryptographic + 2/3+ quorum verification of ValidPOLPrevotes.
//
// When activeHeight > 0, heights <= activeHeight MUST have a verifiable
// committee for activeHeight (failing closed with ErrSignStateCorrupt on any
// signature, membership, or quorum mismatch). When activeHeight == 0, every
// persisted height is verified against vsForHeight(h).
func (s *SignStateStore) VerifyConsensusContext(activeHeight uint64, sched *ledger.EpochSchedule, vsForHeight func(uint64) *ledger.ValidatorSet) (retErr error) {
	if s == nil {
		return ErrSignStateRequired
	}
	defer func() {
		if retErr != nil && errors.Is(retErr, ErrSignStateCorrupt) {
			s.LockOutFatal(retErr)
		}
	}()
	st := s.State()

	var lockedBlk *ledger.Block
	if st.LockedHeight > 0 {
		lockedHash, err := decodeWALHashHex("locked_block_hash", st.LockedBlockHash)
		if err != nil {
			return err
		}
		lockedBlk, err = decodeAndVerifyWALBlock("locked_block_hex", st.LockedBlockHex, st.LockedHeight, lockedHash)
		if err != nil {
			return err
		}
		if err := validateWALBlockSchedule("locked_block_hex", lockedBlk, sched); err != nil {
			return err
		}
		if vsForHeight != nil && (activeHeight == 0 || st.LockedHeight <= activeHeight) {
			vs := vsForHeight(st.LockedHeight)
			if vs == nil && (activeHeight == 0 || st.LockedHeight == activeHeight) {
				return fmt.Errorf("%w: locked_height=%d has no validator set", ErrSignStateCorrupt, st.LockedHeight)
			}
			if vs != nil && !vs.HasValidator(lockedBlk.Header.Proposer) {
				return fmt.Errorf("%w: locked_block_hex proposer %s not in validator set at height %d",
					ErrSignStateCorrupt, lockedBlk.Header.Proposer.Short(), st.LockedHeight)
			}
		}
	}

	if st.ValidHeight > 0 {
		validHash, err := decodeWALHashHex("valid_block_hash", st.ValidBlockHash)
		if err != nil {
			return err
		}
		var validBlk *ledger.Block
		if st.ValidBlockHex != "" {
			validBlk, err = decodeAndVerifyWALBlock("valid_block_hex", st.ValidBlockHex, st.ValidHeight, validHash)
			if err != nil {
				return err
			}
		} else {
			validBlk = lockedBlk
		}
		if err := validateWALBlockSchedule("valid_block_hex", validBlk, sched); err != nil {
			return err
		}
		if vsForHeight != nil && (activeHeight == 0 || st.ValidHeight <= activeHeight) {
			vs := vsForHeight(st.ValidHeight)
			if vs == nil {
				if activeHeight == 0 || st.ValidHeight == activeHeight {
					return fmt.Errorf("%w: valid_height=%d has no validator set to verify POL", ErrSignStateCorrupt, st.ValidHeight)
				}
				return nil
			}
			if validBlk != nil && !vs.HasValidator(validBlk.Header.Proposer) {
				return fmt.Errorf("%w: valid_block_hex proposer %s not in validator set at height %d",
					ErrSignStateCorrupt, validBlk.Header.Proposer.Short(), st.ValidHeight)
			}
			if err := ledger.VerifyPOLPrevotes(vs, s.genesisHash, st.ValidHeight, st.ValidRound, validHash, st.ValidPOLPrevotes); err != nil {
				return fmt.Errorf("%w: valid_pol_prevotes failed cryptographic verification: %v", ErrSignStateCorrupt, err)
			}
		}
	}
	return nil
}

// InitSignStateStore explicitly creates and fsyncs a new priv_validator_state.json
// bound to genesisHash. It refuses to overwrite an existing WAL file.
//
// When skipThroughHeight > 0 (required when recovering a validator on a live
// chain whose tip is H, passing skipThroughHeight = H + 1), the WAL marks
// LastHeight = skipThroughHeight with SkippedHeight = true so the validator
// refuses to sign the in-progress height and resumes safely at skipThroughHeight + 1.
// Pass skipThroughHeight = 0 only for brand-new genesis initialization (tip == 0).
func InitSignStateStore(path string, genesisHash ncrypto.Hash, skipThroughHeight uint64) (*SignStateStore, error) {
	if path == "" {
		return nil, ErrSignStateRequired
	}
	if _, err := os.Stat(path); err == nil {
		return nil, fmt.Errorf("%w: %s", ErrSignStateAlreadyExists, path)
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("p2p: stat sign state %s: %w", path, err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("p2p: mkdir sign state dir: %w", err)
	}
	st := ValidatorSignState{
		GenesisHashHex: genesisHash.Hex(),
		LastHeight:     skipThroughHeight,
		LockedRound:    -1,
		ValidRound:     -1,
		SkippedHeight:  skipThroughHeight > 0,
	}
	if skipThroughHeight > 0 {
		st.LastRound = ^uint32(0)
		st.LastStep = ledger.VoteTypeCommit
	}
	if err := atomicWriteSyncJSONWithSyncer(path, st, osWALDirSyncer{}); err != nil {
		return nil, fmt.Errorf("%w: fsync init sign state %s: %v", ErrFatalWALPersist, path, err)
	}
	return &SignStateStore{
		path:        path,
		genesisHash: genesisHash,
		state:       st,
	}, nil
}

// State returns a deep-copied snapshot of the persisted ValidatorSignState.
func (s *SignStateStore) State() ValidatorSignState {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := s.state
	if len(s.state.ValidPOLPrevotes) > 0 {
		cp.ValidPOLPrevotes = make([]ledger.CommitVote, len(s.state.ValidPOLPrevotes))
		for i, v := range s.state.ValidPOLPrevotes {
			v.Signature = append([]byte(nil), v.Signature...)
			cp.ValidPOLPrevotes[i] = v
		}
	}
	return cp
}

// GenesisHash returns the chain genesis hash this WAL is bound to.
func (s *SignStateStore) GenesisHash() ncrypto.Hash {
	if s == nil {
		return ncrypto.Hash{}
	}
	return s.genesisHash
}

// blocksDifferOnlyByTimestamp reports whether a and b have identical consensus
// headers in every field except Header.TimestampUnix (so a restarted proposer at
// the exact same (height, round) whose local clock ticked forward can safely
// re-emit its original persisted block and signature per CometBFT FilePV).
func blocksDifferOnlyByTimestamp(a, b *ledger.Block) bool {
	if a == nil || b == nil {
		return false
	}
	ah := a.Header
	bh := b.Header
	ah.TimestampUnix = 0
	bh.TimestampUnix = 0
	return ah == bh
}

// SignAndPersistProposal implements CometBFT FilePV proposal signing with
// persisted LastSignBytes, LastSignature, and LastProposalBlockHex (Round-9 P1 #4):
//   - On a fresh (height, round): signs the proposal, fsyncs (h, r, SignStepPropose,
//     blockHash, signBytes, signature, blockWire) to priv_validator_state.json BEFORE
//     returning the signature, and returns ErrFatalWALPersist on any disk/fsync error.
//   - After a crash-restart at the exact same (height, round, SignStepPropose):
//     if blk is identical OR differs ONLY in Header.TimestampUnix (and matches
//     validRound), re-emits the exact original persisted block and original
//     signature without signing a conflicting block. If any non-timestamp header
//     field differs, refuses with ErrDoubleSignPrevented.
func (s *SignStateStore) SignAndPersistProposal(kp *ncrypto.KeyPair, genesisHash ncrypto.Hash, round uint32, validRound int64, blk *ledger.Block) (*ledger.Block, []byte, error) {
	if blk == nil {
		return nil, nil, ErrDoubleSignPrevented
	}
	emit, sig, err := s.signAndPersistProposal(kp, genesisHash, round, validRound, &walProposal{legacy: blk})
	if err != nil {
		return nil, nil, err
	}
	return emit.legacy, sig, nil
}

func (s *SignStateStore) signAndPersistProposal(kp *ncrypto.KeyPair, genesisHash ncrypto.Hash, round uint32, validRound int64, blk *walProposal) (*walProposal, []byte, error) {
	if s == nil {
		return nil, nil, ErrSignStateRequired
	}
	if kp == nil {
		return nil, nil, ErrNoValidatorKey
	}
	if s.wireV11 != (blk.v11 != nil) || genesisHash != s.genesisHash {
		return nil, nil, ErrDoubleSignPrevented
	}
	height, blockHash := blk.coordinates()
	if height == 0 || round > ledger.MaxBFTRound {
		return nil, nil, fmt.Errorf("%w: invalid proposal coordinates", ErrDoubleSignPrevented)
	}
	if blockHash.IsZero() {
		return nil, nil, fmt.Errorf("%w: zero proposal block hash", ErrDoubleSignPrevented)
	}
	hashHex := hex.EncodeToString(blockHash[:])

	s.mu.Lock()
	defer s.mu.Unlock()
	if ferr := s.latchLocked().Err(); ferr != nil {
		return nil, nil, ferr
	}

	cur := s.state
	switch {
	case height < cur.LastHeight:
		return nil, nil, fmt.Errorf("%w: proposal height %d < last_height %d", ErrDoubleSignPrevented, height, cur.LastHeight)
	case height == cur.LastHeight:
		if cur.SkippedHeight {
			return nil, nil, fmt.Errorf("%w: height %d was explicitly skipped by init-validator-state; wait for height %d",
				ErrDoubleSignPrevented, height, cur.LastHeight+1)
		}
		if round < cur.LastRound {
			return nil, nil, fmt.Errorf("%w: proposal (h=%d, r=%d) < last_round %d", ErrDoubleSignPrevented, height, round, cur.LastRound)
		}
		if round == cur.LastRound {
			if cur.LastStep > SignStepPropose {
				return nil, nil, fmt.Errorf("%w: proposal (h=%d, r=%d, step=%d) < last_step %d", ErrDoubleSignPrevented, height, round, SignStepPropose, cur.LastStep)
			}
			if cur.LastBlockHash != "" {
				var persistedBlk *walProposal
				if cur.LastProposalBlockHex != "" {
					persistedHash, herr := decodeWALHashHex("last_proposal_block_hash", cur.LastBlockHash)
					if herr != nil {
						return nil, nil, s.latchCorruptLocked(herr)
					}
					var berr error
					persistedBlk, berr = decodeWALProposal(s.wireV11, "last_proposal_block_hex", cur.LastProposalBlockHex, height, persistedHash)
					if berr != nil {
						return nil, nil, s.latchCorruptLocked(berr)
					}
				}
				sameBlock := cur.LastBlockHash == hashHex
				onlyTimestampDiff := !sameBlock && persistedBlk != nil && cur.LastProposalValidRound == validRound && persistedBlk.timestampOnly(blk)
				if !sameBlock && !onlyTimestampDiff {
					return nil, nil, fmt.Errorf("%w: conflicting proposal block hash at (h=%d, r=%d) prev=%s refused=%s",
						ErrDoubleSignPrevented, height, round, cur.LastBlockHash, hashHex)
				}
				emitBlk := blk
				if persistedBlk != nil {
					emitBlk = persistedBlk
				}
				_, emitHash := emitBlk.coordinates()
				wantSignBytes := ledger.BFTProposalSignBytes(genesisHash, height, round, validRound, emitHash)
				// CometBFT FilePV fail-closed invariant (Round-11 P1 #5): no legacy
				// re-sign fallback. Same-(h, r) proposal re-emission requires persisted
				// LastSignBytesHex and LastSignatureHex matching wantSignBytes byte-for-byte.
				if cur.LastSignatureHex == "" || cur.LastSignBytesHex == "" {
					return nil, nil, fmt.Errorf("%w: missing persisted proposal signature/signBytes at (h=%d, r=%d)",
						ErrDoubleSignPrevented, height, round)
				}
				savedSB, err1 := hex.DecodeString(cur.LastSignBytesHex)
				savedSig, err2 := hex.DecodeString(cur.LastSignatureHex)
				if err1 == nil && err2 == nil && bytes.Equal(savedSB, wantSignBytes) &&
					ncrypto.Verify(kp.PublicKeyBytes(), ledger.ContextBFTProposal, savedSB, savedSig) == nil {
					return emitBlk, savedSig, nil
				}
				return nil, nil, fmt.Errorf("%w: conflicting proposal sign bytes at (h=%d, r=%d) validRound=%d (persisted validRound=%d)",
					ErrDoubleSignPrevented, height, round, validRound, cur.LastProposalValidRound)
			}
		}
	}

	blkWire, err := blk.encode()
	if err != nil {
		return nil, nil, s.latchCorruptLocked(err)
	}
	signBytes := ledger.BFTProposalSignBytes(genesisHash, height, round, validRound, blockHash)
	sig, err := ledger.SignProposal(kp, genesisHash, height, round, validRound, blockHash)
	if err != nil {
		return nil, nil, err
	}

	next := ValidatorSignState{
		GenesisHashHex:          s.genesisHash.Hex(),
		LastHeight:              height,
		LastRound:               round,
		LastStep:                SignStepPropose,
		LastBlockHash:           hashHex,
		LastSignBytesHex:        hex.EncodeToString(signBytes),
		LastSignatureHex:        hex.EncodeToString(sig),
		LastProposalRound:       round,
		LastProposalValidRound:  validRound,
		LastProposalBlockHash:   hashHex,
		LastProposalBlockHex:    hex.EncodeToString(blkWire),
		LastPrevoteRound:        cur.LastPrevoteRound,
		LastPrevoteBlockHash:    cur.LastPrevoteBlockHash,
		LastPrevoteSignBytesHex: cur.LastPrevoteSignBytesHex,
		LastPrevoteSignatureHex: cur.LastPrevoteSignatureHex,
		LockedHeight:            cur.LockedHeight,
		LockedRound:             cur.LockedRound,
		LockedBlockHash:         cur.LockedBlockHash,
		LockedBlockHex:          cur.LockedBlockHex,
		ValidHeight:             cur.ValidHeight,
		ValidRound:              cur.ValidRound,
		ValidBlockHash:          cur.ValidBlockHash,
		ValidBlockHex:           cur.ValidBlockHex,
		ValidPOLPrevotes:        cur.ValidPOLPrevotes,
		SkippedHeight:           false,
	}
	if height > cur.LastHeight {
		next.LockedHeight = 0
		next.LockedRound = -1
		next.LockedBlockHash = ""
		next.LockedBlockHex = ""
		next.ValidHeight = 0
		next.ValidRound = -1
		next.ValidBlockHash = ""
		next.ValidBlockHex = ""
		next.ValidPOLPrevotes = nil
		next.LastPrevoteRound = 0
		next.LastPrevoteBlockHash = ""
		next.LastPrevoteSignBytesHex = ""
		next.LastPrevoteSignatureHex = ""
	} else if round > cur.LastRound {
		next.LastPrevoteRound = 0
		next.LastPrevoteBlockHash = ""
		next.LastPrevoteSignBytesHex = ""
		next.LastPrevoteSignatureHex = ""
	}
	if err := atomicWriteSyncJSONWithSyncer(s.path, next, s.syncer()); err != nil {
		ferr := s.latchLocked().Latch(fmt.Errorf("%w: fsync proposal sign state %s: %v", ErrFatalWALPersist, s.path, err))
		return nil, nil, ferr
	}
	s.state = next
	if blk.v11 != nil {
		// The network and the vote log must own the same immutable bytes
		// persisted in the WAL, even if the producer reuses its input buffers.
		owned, err := decodePendingBlockV11(blkWire)
		if err != nil {
			return nil, nil, s.latchCorruptLocked(err)
		}
		blk = &walProposal{v11: owned, header: blk.header}
	}
	return blk, sig, nil
}

// SignAndPersistVote implements CometBFT FilePV vote signing with persisted
// LastSignBytes and LastSignature (Round-9 P1 #4): re-emits the persisted
// signature on an idempotent same-(height, round, step, blockHash) restart,
// refuses conflicting hashes or sign bytes with ErrDoubleSignPrevented, and
// permanently latches ErrFatalWALPersist on any atomic write / directory fsync
// failure BEFORE returning the signature.
func (s *SignStateStore) SignAndPersistVote(kp *ncrypto.KeyPair, genesisHash ncrypto.Hash, height uint64, round uint32, step ledger.VoteType, blockHash ncrypto.Hash) (ledger.CommitVote, error) {
	if s == nil {
		return ledger.CommitVote{}, ErrSignStateRequired
	}
	if kp == nil {
		return ledger.CommitVote{}, ErrNoValidatorKey
	}
	if height == 0 || (step != ledger.VoteTypePrevote && step != ledger.VoteTypeCommit) {
		return ledger.CommitVote{}, fmt.Errorf("%w: invalid vote WAL coordinates (h=%d, r=%d, step=%d)", ErrDoubleSignPrevented, height, round, step)
	}
	if s.wireV11 && (genesisHash != s.genesisHash || round > ledger.MaxBFTRound) {
		return ledger.CommitVote{}, ErrDoubleSignPrevented
	}
	hashHex := hex.EncodeToString(blockHash[:])
	signBytes := ledger.BFTVoteSignBytes(genesisHash, height, round, step, blockHash)

	s.mu.Lock()
	defer s.mu.Unlock()
	if ferr := s.latchLocked().Err(); ferr != nil {
		return ledger.CommitVote{}, ferr
	}

	cur := s.state
	switch {
	case height < cur.LastHeight:
		return ledger.CommitVote{}, fmt.Errorf("%w: height %d < last_height %d", ErrDoubleSignPrevented, height, cur.LastHeight)
	case height == cur.LastHeight:
		if cur.SkippedHeight {
			return ledger.CommitVote{}, fmt.Errorf("%w: height %d was explicitly skipped by init-validator-state; wait for height %d",
				ErrDoubleSignPrevented, height, cur.LastHeight+1)
		}
		if round < cur.LastRound {
			return ledger.CommitVote{}, fmt.Errorf("%w: (h=%d, r=%d) < last_round %d", ErrDoubleSignPrevented, height, round, cur.LastRound)
		}
		if round == cur.LastRound {
			if step < cur.LastStep {
				return ledger.CommitVote{}, fmt.Errorf("%w: (h=%d, r=%d, step=%d) < last_step %d", ErrDoubleSignPrevented, height, round, step, cur.LastStep)
			}
			if step == cur.LastStep {
				if cur.LastBlockHash != "" && cur.LastBlockHash != hashHex {
					return ledger.CommitVote{}, fmt.Errorf("%w: conflicting block hash at (h=%d, r=%d, step=%d) prev=%s refused=%s",
						ErrDoubleSignPrevented, height, round, step, cur.LastBlockHash, hashHex)
				}
				if cur.LastBlockHash == hashHex {
					if cur.LastSignatureHex != "" || cur.LastSignBytesHex != "" {
						savedSB, err1 := hex.DecodeString(cur.LastSignBytesHex)
						savedSig, err2 := hex.DecodeString(cur.LastSignatureHex)
						if err1 == nil && err2 == nil && bytes.Equal(savedSB, signBytes) &&
							ncrypto.Verify(kp.PublicKeyBytes(), ledger.ContextBFTCommit, savedSB, savedSig) == nil {
							return ledger.CommitVote{ValidatorAddr: kp.Address, Signature: savedSig}, nil
						}
						return ledger.CommitVote{}, fmt.Errorf("%w: conflicting vote sign bytes at (h=%d, r=%d, step=%d)",
							ErrDoubleSignPrevented, height, round, step)
					}
					return ledger.SignBFTVote(kp, genesisHash, height, round, step, blockHash)
				}
			}
		}
	}

	cv, err := ledger.SignBFTVote(kp, genesisHash, height, round, step, blockHash)
	if err != nil {
		return ledger.CommitVote{}, err
	}
	next := ValidatorSignState{
		GenesisHashHex:          s.genesisHash.Hex(),
		LastHeight:              height,
		LastRound:               round,
		LastStep:                step,
		LastBlockHash:           hashHex,
		LastSignBytesHex:        hex.EncodeToString(signBytes),
		LastSignatureHex:        hex.EncodeToString(cv.Signature),
		LastProposalRound:       cur.LastProposalRound,
		LastProposalValidRound:  cur.LastProposalValidRound,
		LastProposalBlockHash:   cur.LastProposalBlockHash,
		LastProposalBlockHex:    cur.LastProposalBlockHex,
		LastPrevoteRound:        cur.LastPrevoteRound,
		LastPrevoteBlockHash:    cur.LastPrevoteBlockHash,
		LastPrevoteSignBytesHex: cur.LastPrevoteSignBytesHex,
		LastPrevoteSignatureHex: cur.LastPrevoteSignatureHex,
		LockedHeight:            cur.LockedHeight,
		LockedRound:             cur.LockedRound,
		LockedBlockHash:         cur.LockedBlockHash,
		LockedBlockHex:          cur.LockedBlockHex,
		ValidHeight:             cur.ValidHeight,
		ValidRound:              cur.ValidRound,
		ValidBlockHash:          cur.ValidBlockHash,
		ValidBlockHex:           cur.ValidBlockHex,
		ValidPOLPrevotes:        cur.ValidPOLPrevotes,
		SkippedHeight:           false,
	}
	if height > cur.LastHeight {
		next.LockedHeight = 0
		next.LockedRound = -1
		next.LockedBlockHash = ""
		next.LockedBlockHex = ""
		next.ValidHeight = 0
		next.ValidRound = -1
		next.ValidBlockHash = ""
		next.ValidBlockHex = ""
		next.ValidPOLPrevotes = nil
		next.LastProposalRound = 0
		next.LastProposalValidRound = 0
		next.LastProposalBlockHash = ""
		next.LastProposalBlockHex = ""
		next.LastPrevoteRound = 0
		next.LastPrevoteBlockHash = ""
		next.LastPrevoteSignBytesHex = ""
		next.LastPrevoteSignatureHex = ""
	}
	if step == ledger.VoteTypePrevote {
		next.LastPrevoteRound = round
		next.LastPrevoteBlockHash = hashHex
		next.LastPrevoteSignBytesHex = hex.EncodeToString(signBytes)
		next.LastPrevoteSignatureHex = hex.EncodeToString(cv.Signature)
		if height == cur.LastHeight && round > cur.LastRound {
			next.LastProposalRound = 0
			next.LastProposalValidRound = 0
			next.LastProposalBlockHash = ""
			next.LastProposalBlockHex = ""
		}
	} else if round > cur.LastRound {
		next.LastProposalRound = 0
		next.LastProposalValidRound = 0
		next.LastProposalBlockHash = ""
		next.LastProposalBlockHex = ""
		next.LastPrevoteRound = 0
		next.LastPrevoteBlockHash = ""
		next.LastPrevoteSignBytesHex = ""
		next.LastPrevoteSignatureHex = ""
	}
	if err := atomicWriteSyncJSONWithSyncer(s.path, next, s.syncer()); err != nil {
		ferr := s.latchLocked().Latch(fmt.Errorf("%w: fsync sign state %s: %v", ErrFatalWALPersist, s.path, err))
		return ledger.CommitVote{}, ferr
	}
	s.state = next
	return cv, nil
}

// RecoverVoteFromWAL reconstructs the validator's already-signed vote for
// (height, round, step, blockHash) strictly from the SignStateStore's cached
// signature and sign bytes (Round-11 P1 #5), without calling ledger.SignBFTVote
// directly during crash recovery. Refuses if the store is fatally locked or if
// the persisted sign bytes / signature do not verify against kp.
func (s *SignStateStore) RecoverVoteFromWAL(kp *ncrypto.KeyPair, genesisHash ncrypto.Hash, height uint64, round uint32, step ledger.VoteType, blockHash ncrypto.Hash) (ledger.CommitVote, error) {
	if s == nil {
		return ledger.CommitVote{}, ErrSignStateRequired
	}
	if kp == nil {
		return ledger.CommitVote{}, ErrNoValidatorKey
	}
	hashHex := hex.EncodeToString(blockHash[:])
	wantSB := ledger.BFTVoteSignBytes(genesisHash, height, round, step, blockHash)

	s.mu.Lock()
	defer s.mu.Unlock()
	if ferr := s.latchLocked().Err(); ferr != nil {
		return ledger.CommitVote{}, ferr
	}
	cur := s.state
	var sbHex, sigHex string
	switch {
	case cur.LastHeight == height && cur.LastRound == round && cur.LastStep == step && cur.LastBlockHash == hashHex:
		sbHex = cur.LastSignBytesHex
		sigHex = cur.LastSignatureHex
	case step == ledger.VoteTypePrevote && cur.LastHeight == height && cur.LastRound == round && cur.LastStep == ledger.VoteTypeCommit &&
		cur.LastPrevoteRound == round && cur.LastPrevoteBlockHash == hashHex:
		sbHex = cur.LastPrevoteSignBytesHex
		sigHex = cur.LastPrevoteSignatureHex
	default:
		return ledger.CommitVote{}, fmt.Errorf("%w: no persisted vote at (h=%d, r=%d, step=%d)", ErrDoubleSignPrevented, height, round, step)
	}
	if sbHex == "" || sigHex == "" {
		return ledger.CommitVote{}, s.latchCorruptLocked(fmt.Errorf("%w: missing cached vote signature at (h=%d, r=%d, step=%d)", ErrSignStateCorrupt, height, round, step))
	}
	savedSB, err1 := hex.DecodeString(sbHex)
	savedSig, err2 := hex.DecodeString(sigHex)
	if err1 != nil || err2 != nil || !bytes.Equal(savedSB, wantSB) ||
		ncrypto.Verify(kp.PublicKeyBytes(), ledger.ContextBFTCommit, savedSB, savedSig) != nil {
		return ledger.CommitVote{}, s.latchCorruptLocked(fmt.Errorf("%w: persisted vote signature mismatch at (h=%d, r=%d, step=%d)", ErrSignStateCorrupt, height, round, step))
	}
	return ledger.CommitVote{ValidatorAddr: kp.Address, Signature: savedSig}, nil
}

// PersistLock atomically fsyncs the validator's Tendermint Proof-of-Lock state
// (LockedHeight, LockedRound, LockedBlockHash, LockedBlockHex) so a crash-restart
// restores the exact verified lock block before participating in subsequent rounds.
// LockedHeight > 0 requires a non-empty valid WireBlock body (Round-8 P1 #6).
func (s *SignStateStore) PersistLock(height uint64, lockedRound int64, lockedBlockHash ncrypto.Hash, lockedBlockWire []byte) error {
	return s.PersistLockAndValid(height, true, lockedRound, lockedBlockHash, lockedBlockWire, -1, ncrypto.Hash{}, nil, nil)
}

// PersistLockAndValid atomically fsyncs the validator's Tendermint Proof-of-Lock
// (lockedValue, lockedRound) and ValidValue (validValue, validRound, validPOL)
// including full canonical WireBlock bytes so a crash-restart after locking
// retains the verified proposal block body for both direct commit and POL
// re-proposal (CometBFT WAL block persistence, SPEC-003 §3.6 & §4.5.3).
func (s *SignStateStore) PersistLockAndValid(
	height uint64,
	updateLock bool,
	lockedRound int64,
	lockedBlockHash ncrypto.Hash,
	lockedBlockWire []byte,
	validRound int64,
	validBlockHash ncrypto.Hash,
	validBlockWire []byte,
	validPOL []ledger.CommitVote,
) error {
	if s == nil {
		return ErrSignStateRequired
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ferr := s.latchLocked().Err(); ferr != nil {
		return ferr
	}

	cur := s.state
	next := cur

	// If Valid previously shared LockedBlockHex (single-copy dedup) and updateLock
	// is about to overwrite or clear LockedBlockHex, materialize ValidBlockHex first
	// so the existing valid block body is never lost.
	if updateLock &&
		cur.ValidHeight > 0 && cur.ValidBlockHash != "" && cur.ValidBlockHex == "" &&
		cur.LockedHeight == cur.ValidHeight && cur.LockedBlockHash == cur.ValidBlockHash &&
		cur.LockedBlockHex != "" {
		next.ValidBlockHex = cur.LockedBlockHex
	}

	if updateLock {
		if lockedRound >= 0 && !lockedBlockHash.IsZero() {
			next.LockedHeight = height
			next.LockedRound = lockedRound
			next.LockedBlockHash = hex.EncodeToString(lockedBlockHash[:])
			if len(lockedBlockWire) > 0 {
				next.LockedBlockHex = hex.EncodeToString(lockedBlockWire)
			} else {
				next.LockedBlockHex = ""
			}
		} else {
			next.LockedHeight = 0
			next.LockedRound = -1
			next.LockedBlockHash = ""
			next.LockedBlockHex = ""
		}
	}
	if validRound >= 0 && !validBlockHash.IsZero() {
		next.ValidHeight = height
		next.ValidRound = validRound
		next.ValidBlockHash = hex.EncodeToString(validBlockHash[:])
		if len(validBlockWire) > 0 {
			next.ValidBlockHex = hex.EncodeToString(validBlockWire)
		} else {
			next.ValidBlockHex = ""
		}
		if len(validPOL) > 0 {
			polCopy := make([]ledger.CommitVote, len(validPOL))
			for i, v := range validPOL {
				v.Signature = append([]byte(nil), v.Signature...)
				polCopy[i] = v
			}
			next.ValidPOLPrevotes = polCopy
		} else {
			next.ValidPOLPrevotes = nil
		}
	}

	// Single-copy WAL deduplication (Round-7 P1 #4): when Locked and Valid point
	// to the exact same block at the same height, store the block body once in
	// LockedBlockHex and omit ValidBlockHex.
	if next.LockedHeight > 0 && next.ValidHeight == next.LockedHeight &&
		next.LockedBlockHash != "" && next.LockedBlockHash == next.ValidBlockHash {
		if next.LockedBlockHex == "" && next.ValidBlockHex != "" {
			next.LockedBlockHex = next.ValidBlockHex
		}
		next.ValidBlockHex = ""
	}

	// Fail closed BEFORE writing to disk: never persist a WAL state that fails
	// stateless block-body / POL / mandatory-body validation on reload (Round-8 P1 #6).
	if err := validateWALSignStateForWire(&next, s.wireV11); err != nil {
		return s.latchCorruptLocked(err)
	}

	if err := atomicWriteSyncJSONWithSyncer(s.path, next, s.syncer()); err != nil {
		return s.latchLocked().Latch(fmt.Errorf("%w: fsync lock/valid state %s: %v", ErrFatalWALPersist, s.path, err))
	}
	s.state = next
	return nil
}

func atomicWriteSyncJSON(path string, v ValidatorSignState) error {
	return atomicWriteSyncJSONWithSyncer(path, v, osWALDirSyncer{})
}

func atomicWriteSyncJSONWithSyncer(path string, v ValidatorSignState, syncer walDirSyncer) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if syncer == nil {
		syncer = osWALDirSyncer{}
	}
	if err := syncer.SyncDir(filepath.Dir(path)); err != nil {
		return err
	}
	return nil
}
