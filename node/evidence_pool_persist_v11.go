package node

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

// ErrEvidencePoolCorrupt is returned when <DataDir>/evidence_pool.json cannot
// be parsed strictly, contains unknown fields or an unrecognized schema_version,
// or carries an entry that fails non-expiry/non-executed chain validation.
// Callers MUST refuse startup/load rather than silently clearing or overwriting
// the on-disk file (SPEC-003 §3.6, Wire v11 Plan item 05b).
var ErrEvidencePoolCorrupt = errors.New("node: corrupted evidence_pool.json")

// EvidencePoolLoadReportV11 reports structured counters from loading
// <DataDir>/evidence_pool.json against a live chain.
type EvidencePoolLoadReportV11 struct {
	TotalInFile     int
	Loaded          int
	DroppedExpired  int
	DroppedExecuted int
	DroppedByPolicy int
}

// EvidencePoolPathV11 returns the canonical on-disk path for the Wire v11
// persisted evidence pool inside dataDir.
func EvidencePoolPathV11(dataDir string) string {
	return filepath.Join(dataDir, ledger.EvidencePoolV11FileName)
}

// SaveEvidencePoolV11 atomically persists pool to <dataDir>/evidence_pool.json
// via write-to-temp -> fsync -> close -> rename -> dir fsync so a crash at any
// point leaves either the intact old file or the intact new file.
//
// Test-only until Wire v11 cutover (docs/WIRE-V11-PLAN.md item 05b / item 22).
func SaveEvidencePoolV11(dataDir string, pool *ledger.EvidencePoolV11) error {
	if dataDir == "" {
		return errors.New("node: SaveEvidencePoolV11 requires non-empty dataDir")
	}
	if pool == nil {
		pool = ledger.NewEvidencePoolV11()
	}
	raw, err := pool.EncodeJSON()
	if err != nil {
		return fmt.Errorf("node: encode evidence pool v11: %w", err)
	}
	return saveEvidencePoolV11File(dataDir, raw, nil, syncPersistDir)
}

// saveEvidencePoolV11File performs the crash-safe atomic write sequence
// (remove stale .tmp -> create .tmp 0600 -> write -> fsync -> close -> rename
// -> dir fsync). beforeRename and dirSync are package-private test seams; nil
// beforeRename runs straight through and nil dirSync defaults to syncPersistDir.
func saveEvidencePoolV11File(
	dataDir string,
	raw []byte,
	beforeRename func(tmpPath, finalPath string) error,
	dirSync func(string) error,
) error {
	if dirSync == nil {
		dirSync = syncPersistDir
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return fmt.Errorf("node: create evidence pool dir %s: %w", dataDir, err)
	}
	finalPath := EvidencePoolPathV11(dataDir)
	tmpPath := finalPath + ".tmp"

	if rmErr := os.Remove(tmpPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
		return fmt.Errorf("node: remove stale evidence pool tmp %s: %w", tmpPath, rmErr)
	}
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("node: create evidence pool tmp %s: %w", tmpPath, err)
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("node: write evidence pool tmp %s: %w", tmpPath, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("node: fsync evidence pool tmp %s: %w", tmpPath, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("node: close evidence pool tmp %s: %w", tmpPath, err)
	}
	if beforeRename != nil {
		if err := beforeRename(tmpPath, finalPath); err != nil {
			return err
		}
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("node: rename evidence pool %s -> %s: %w", tmpPath, finalPath, err)
	}
	if err := dirSync(dataDir); err != nil {
		return fmt.Errorf("node: fsync evidence pool dir %s: %w", dataDir, err)
	}
	return nil
}

// LoadEvidencePoolV11 loads and re-validates <dataDir>/evidence_pool.json
// against chain, writing any expired/executed drop summary to os.Stderr.
//
// Test-only until Wire v11 cutover (docs/WIRE-V11-PLAN.md item 05b / item 22).
func LoadEvidencePoolV11(dataDir string, chain ledger.EvidenceChainV11) (*ledger.EvidencePoolV11, EvidencePoolLoadReportV11, error) {
	return LoadEvidencePoolV11WithLogger(dataDir, chain, os.Stderr)
}

// LoadEvidencePoolV11WithLogger loads <dataDir>/evidence_pool.json, re-validates
// every entry against chain via ValidateEvidenceV11(ev, EvidenceValidatePool, 0),
// drops expired and already-executed entries (recording counts and writing a
// summary line to logW), applies Rules 2 and 3, and returns ErrEvidencePoolCorrupt
// without modifying the file on any parse, schema, unknown-field, or non-expiry
// validation error.
func LoadEvidencePoolV11WithLogger(dataDir string, chain ledger.EvidenceChainV11, logW io.Writer) (*ledger.EvidencePoolV11, EvidencePoolLoadReportV11, error) {
	var report EvidencePoolLoadReportV11
	if dataDir == "" {
		return nil, report, errors.New("node: LoadEvidencePoolV11 requires non-empty dataDir")
	}
	if chain == nil {
		return nil, report, errors.New("node: LoadEvidencePoolV11 requires non-nil chain")
	}
	path := EvidencePoolPathV11(dataDir)
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ledger.NewEvidencePoolV11(), report, nil
		}
		return nil, report, fmt.Errorf("node: read %s: %w", path, err)
	}
	if len(raw) == 0 {
		return nil, report, fmt.Errorf("%w: empty file %s", ErrEvidencePoolCorrupt, path)
	}
	if bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
		return nil, report, fmt.Errorf("%w: unexpected UTF-8 BOM in %s", ErrEvidencePoolCorrupt, path)
	}

	var doc ledger.PersistedEvidencePoolV11
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, report, fmt.Errorf("%w: decode %s: %v", ErrEvidencePoolCorrupt, path, err)
	}
	var trailing struct{}
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, report, fmt.Errorf("%w: trailing data in %s", ErrEvidencePoolCorrupt, path)
	}
	if doc.SchemaVersion != ledger.EvidencePoolV11SchemaVersion {
		return nil, report, fmt.Errorf("%w: unsupported schema_version %d (want %d)", ErrEvidencePoolCorrupt, doc.SchemaVersion, ledger.EvidencePoolV11SchemaVersion)
	}
	if doc.Entries == nil {
		return nil, report, fmt.Errorf("%w: missing entries field in %s", ErrEvidencePoolCorrupt, path)
	}
	// Require byte-for-byte equality with the canonical encoder shared with
	// SaveEvidencePoolV11 so case-variant keys, duplicate keys (e.g. two
	// "source" keys), and non-canonical whitespace/indentation are rejected.
	canonical, cerr := ledger.EncodePersistedEvidencePoolV11(doc)
	if cerr != nil {
		return nil, report, fmt.Errorf("%w: re-encode %s: %v", ErrEvidencePoolCorrupt, path, cerr)
	}
	if !bytes.Equal(raw, canonical) {
		return nil, report, fmt.Errorf("%w: non-canonical JSON encoding in %s", ErrEvidencePoolCorrupt, path)
	}
	// Require entries to be strictly ascending by (height, vote_a_validator_addr).
	for i := 1; i < len(doc.Entries); i++ {
		prev := doc.Entries[i-1]
		cur := doc.Entries[i]
		if cur.Height < prev.Height || (cur.Height == prev.Height && cur.VoteAValidator <= prev.VoteAValidator) {
			return nil, report, fmt.Errorf("%w: entries[%d] (%d, %s) not strictly ascending after entries[%d] (%d, %s) in %s",
				ErrEvidencePoolCorrupt, i, cur.Height, cur.VoteAValidator, i-1, prev.Height, prev.VoteAValidator, path)
		}
	}

	pool := ledger.NewEvidencePoolV11()
	report.TotalInFile = len(doc.Entries)
	nextHeight := chain.Height() + 1
	epDur := chain.Schedule().EpochDuration()

	for i, pe := range doc.Entries {
		entry, derr := ledger.DecodePersistedEvidenceEntryV11(pe)
		if derr != nil {
			return nil, report, fmt.Errorf("%w: entry %d: %v", ErrEvidencePoolCorrupt, i, derr)
		}
		admitted, serr := pool.Submit(chain, entry.Evidence, entry.Source)
		if serr != nil {
			// Genuinely expired entries (Height <= tip+1 and age >= EpochDuration)
			// are dropped and counted; future heights (> tip+1) are treated as
			// file corruption because they cannot arise from a valid prior tip.
			isExpired := errors.Is(serr, ledger.ErrStaleEvidence) &&
				entry.Evidence.Height > 0 &&
				entry.Evidence.Height <= nextHeight &&
				(epDur == 0 || nextHeight-entry.Evidence.Height >= epDur)
			if isExpired {
				report.DroppedExpired++
				continue
			}
			if errors.Is(serr, ledger.ErrDuplicateEvidence) {
				report.DroppedExecuted++
				continue
			}
			if errors.Is(serr, ledger.ErrMempoolFull) {
				report.DroppedByPolicy++
				continue
			}
			return nil, report, fmt.Errorf("%w: entry %d validation failed: %v", ErrEvidencePoolCorrupt, i, serr)
		}
		if !admitted {
			report.DroppedByPolicy++
		}
	}
	report.Loaded = pool.Len()
	if logW != nil && (report.DroppedExpired > 0 || report.DroppedExecuted > 0) {
		fmt.Fprintf(logW, "[NOEGESIS EVIDENCE POOL] loaded %d entries from %s (dropped expired=%d executed=%d)\n",
			report.Loaded, path, report.DroppedExpired, report.DroppedExecuted)
	}
	return pool, report, nil
}

// PersistentEvidencePoolV11 pairs an in-memory Wire v11 EvidencePoolV11 with
// crash-safe persistence to <DataDir>/evidence_pool.json and isolated dry-run
// cloning that never mutates the live pool or touches disk.
//
// Test-only until Wire v11 cutover (docs/WIRE-V11-PLAN.md item 05b / item 22).
type PersistentEvidencePoolV11 struct {
	dataDir string
	pool    *ledger.EvidencePoolV11
	dryRun  bool
}

// NewPersistentEvidencePoolV11 wraps pool with atomic persistence in dataDir.
func NewPersistentEvidencePoolV11(dataDir string, pool *ledger.EvidencePoolV11) *PersistentEvidencePoolV11 {
	if pool == nil {
		pool = ledger.NewEvidencePoolV11()
	}
	return &PersistentEvidencePoolV11{
		dataDir: dataDir,
		pool:    pool,
	}
}

// Pool returns a deep copy of the underlying in-memory pool.
func (s *PersistentEvidencePoolV11) Pool() *ledger.EvidencePoolV11 {
	if s == nil {
		return ledger.NewEvidencePoolV11()
	}
	return s.pool.Clone()
}

// Len returns the number of entries in the pool.
func (s *PersistentEvidencePoolV11) Len() int {
	if s == nil || s.pool == nil {
		return 0
	}
	return s.pool.Len()
}

// Get returns a deep copy of the pending entry for offender, if present.
func (s *PersistentEvidencePoolV11) Get(offender ncrypto.Address) (ledger.EvidencePoolEntryV11, bool) {
	if s == nil || s.pool == nil {
		return ledger.EvidencePoolEntryV11{}, false
	}
	return s.pool.Get(offender)
}

// CloneForDryRun returns an isolated dry-run copy backed by a deep-cloned pool
// with persistence disabled so candidate-block dry runs never mutate the live
// pool or write to <DataDir>/evidence_pool.json.
func (s *PersistentEvidencePoolV11) CloneForDryRun() *PersistentEvidencePoolV11 {
	if s == nil {
		return &PersistentEvidencePoolV11{
			pool:   ledger.NewEvidencePoolV11(),
			dryRun: true,
		}
	}
	return &PersistentEvidencePoolV11{
		dataDir: "",
		pool:    s.pool.CloneForDryRun(),
		dryRun:  true,
	}
}

// Submit validates and admits ev into the pool, atomically persisting to disk
// when the pool changes on a non-dry-run instance.
func (s *PersistentEvidencePoolV11) Submit(chain ledger.EvidenceChainV11, ev *ledger.EquivocationEvidence, source ledger.EvidenceSourceV11) (bool, error) {
	if s == nil || s.pool == nil {
		return false, errors.New("node: nil PersistentEvidencePoolV11")
	}
	var rollback *ledger.EvidencePoolV11
	if !s.dryRun && s.dataDir != "" {
		rollback = s.pool.Clone()
	}
	admitted, err := s.pool.Submit(chain, ev, source)
	if err != nil || !admitted {
		return admitted, err
	}
	if !s.dryRun && s.dataDir != "" {
		if perr := SaveEvidencePoolV11(s.dataDir, s.pool); perr != nil {
			s.pool = rollback
			return false, perr
		}
	}
	return true, nil
}

// Remove deletes offender's pending entry, atomically persisting on non-dry-run
// instances when an entry was removed.
func (s *PersistentEvidencePoolV11) Remove(offender ncrypto.Address) (bool, error) {
	if s == nil || s.pool == nil {
		return false, nil
	}
	var rollback *ledger.EvidencePoolV11
	if !s.dryRun && s.dataDir != "" {
		rollback = s.pool.Clone()
	}
	removed := s.pool.Remove(offender)
	if removed && !s.dryRun && s.dataDir != "" {
		if perr := SaveEvidencePoolV11(s.dataDir, s.pool); perr != nil {
			s.pool = rollback
			return false, perr
		}
	}
	return removed, nil
}

// PruneAfterBlock prunes executed and expired entries after a block commit,
// atomically persisting on non-dry-run instances when entries were removed.
func (s *PersistentEvidencePoolV11) PruneAfterBlock(chain ledger.EvidenceChainV11) (ledger.EvidencePoolPruneReportV11, error) {
	if s == nil || s.pool == nil {
		return ledger.EvidencePoolPruneReportV11{}, nil
	}
	var rollback *ledger.EvidencePoolV11
	if !s.dryRun && s.dataDir != "" {
		rollback = s.pool.Clone()
	}
	report := s.pool.PruneAfterBlock(chain)
	if (report.RemovedExpired > 0 || report.RemovedExecuted > 0) && !s.dryRun && s.dataDir != "" {
		if perr := SaveEvidencePoolV11(s.dataDir, s.pool); perr != nil {
			s.pool = rollback
			return report, perr
		}
	}
	return report, nil
}
