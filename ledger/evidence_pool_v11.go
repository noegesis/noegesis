package ledger

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

const (
	// EvidencePoolV11SchemaVersion is the on-disk JSON schema version for
	// <DataDir>/evidence_pool.json (SPEC-003 §3.6, Wire v11 Plan item 05b).
	EvidencePoolV11SchemaVersion = 1

	// EvidencePoolV11FileName is the canonical filename for persisted pending
	// Wire v11 equivocation evidence inside <DataDir> (SPEC-003 §3.6).
	EvidencePoolV11FileName = "evidence_pool.json"
)

// EvidenceSourceV11 records how a Wire v11 evidence entry entered the local
// evidence pool (local policy only; never committed on-chain).
type EvidenceSourceV11 uint8

const (
	// EvidenceSourceUnknown is the invalid zero value.
	EvidenceSourceUnknown EvidenceSourceV11 = iota
	// EvidenceSourceLocal marks equivocation observed directly by this node in
	// consensus (conflicting BFT votes received via the local consensus path).
	EvidenceSourceLocal
	// EvidenceSourceRemote marks equivocation received from a peer over MsgEvidence.
	EvidenceSourceRemote
)

// Valid reports whether s is a recognized Wire v11 evidence source.
func (s EvidenceSourceV11) Valid() bool {
	return s == EvidenceSourceLocal || s == EvidenceSourceRemote
}

// String returns the canonical lowercase JSON/log tag for s.
func (s EvidenceSourceV11) String() string {
	switch s {
	case EvidenceSourceLocal:
		return "local"
	case EvidenceSourceRemote:
		return "remote"
	default:
		return "unknown"
	}
}

// ParseEvidenceSourceV11 parses a canonical lowercase evidence source string.
func ParseEvidenceSourceV11(raw string) (EvidenceSourceV11, error) {
	switch raw {
	case "local":
		return EvidenceSourceLocal, nil
	case "remote":
		return EvidenceSourceRemote, nil
	default:
		return EvidenceSourceUnknown, fmt.Errorf("%w: invalid evidence source %q", ErrInvalidEvidence, raw)
	}
}

// EvidencePoolEntryV11 pairs a verified EquivocationEvidence with its local or
// remote provenance tag.
type EvidencePoolEntryV11 struct {
	Evidence *EquivocationEvidence
	Source   EvidenceSourceV11
}

// Clone returns a deep copy of e.
func (e EvidencePoolEntryV11) Clone() EvidencePoolEntryV11 {
	return EvidencePoolEntryV11{
		Evidence: e.Evidence.Clone(),
		Source:   e.Source,
	}
}

// EvidencePoolPruneReportV11 summarizes entries removed by PruneAfterBlock.
type EvidencePoolPruneReportV11 struct {
	RemovedExpired  int
	RemovedExecuted int
}

// PersistedEvidencePoolV11 is the canonical JSON document layout for
// <DataDir>/evidence_pool.json. Entries are sorted strictly by
// (Height asc, Offender asc) so identical pools serialize byte-identically.
type PersistedEvidencePoolV11 struct {
	SchemaVersion int                         `json:"schema_version"`
	Entries       []PersistedEvidenceEntryV11 `json:"entries"`
}

// PersistedEvidenceEntryV11 encodes every field of EquivocationEvidence plus
// its provenance source using lowercase hex for all hashes and byte slices.
type PersistedEvidenceEntryV11 struct {
	Source            string `json:"source"`
	GenesisHash       string `json:"genesis_hash"`
	Height            uint64 `json:"height"`
	Round             uint32 `json:"round"`
	RoundB            uint32 `json:"round_b"`
	VoteType          uint8  `json:"vote_type"`
	BlockHashA        string `json:"block_hash_a"`
	BlockHashB        string `json:"block_hash_b"`
	OffenderPubKeyHex string `json:"offender_pubkey_hex"`
	VoteAValidator    string `json:"vote_a_validator_addr"`
	VoteASigHex       string `json:"vote_a_signature_hex"`
	VoteBValidator    string `json:"vote_b_validator_addr"`
	VoteBSigHex       string `json:"vote_b_signature_hex"`
}

// EvidenceChainV11 is the committed state used for admission, pruning and
// restart. The pool never infers a historical committee from the current one.
type EvidenceChainV11 interface {
	Height() uint64
	Schedule() EpochSchedule
	ValidateEvidenceV11(*EquivocationEvidence, EvidenceValidationModeV11, uint64) error
	HasSlashedOffenderV11(ncrypto.Address) bool
}

// HasSlashedOffenderV11 reports whether offender already has any equivocation
// evidence executed in a committed block on c (SPEC-003 §3.6 Evidence Pool
// Policy). Pure read-only helper; iterates deterministically over sorted keys.
//
// Test-only until Wire v11 cutover (docs/WIRE-V11-PLAN.md item 05b / item 22).
func (c *Chain) HasSlashedOffenderV11(offender ncrypto.Address) bool {
	if c == nil {
		return false
	}
	return hasSlashedOffenderV11(c.slashedEquivocations, offender)
}

func hasSlashedOffenderV11(slashed map[string]bool, offender ncrypto.Address) bool {
	if len(slashed) == 0 {
		return false
	}
	prefix := string(offender[:])
	for _, k := range ncrypto.SortedKeys(slashed) {
		if slashed[k] && len(k) == 40 && k[:32] == prefix {
			return true
		}
	}
	return false
}

// EvidencePoolV11 implements the Wire v11 CometBFT Evidence Pool Policy
// (SPEC-003 §3.6, docs/WIRE-V11-PLAN.md item 05b):
//   - At most one pending entry per Offender (indexed by Offender).
//   - Same-offender replacement: local replaces remote (never vice versa);
//     same source keeps strictly larger Height; equal source and Height keeps
//     the existing entry.
//   - Capacity DefaultMaxEvidencePoolSize (256): remote admission evicts the
//     oldest remote entry (smallest Height, tie-break smallest Offender bytes)
//     unless incoming remote is not newer (height <= oldest remote) or no
//     remote entry exists; local admission evicts one oldest remote entry if
//     present and is permitted to exceed 256 when all entries are local.
//   - Local policy only: does not alter block validity, wire encoding, state
//     roots, or Wire v10 behavior.
//
// Test-only until Wire v11 cutover (docs/WIRE-V11-PLAN.md item 05b / item 22).
type EvidencePoolV11 struct {
	byOffender map[ncrypto.Address]EvidencePoolEntryV11
	maxSize    int
}

// NewEvidencePoolV11 constructs an empty Wire v11 evidence pool with default
// capacity DefaultMaxEvidencePoolSize (256).
func NewEvidencePoolV11() *EvidencePoolV11 {
	return &EvidencePoolV11{
		byOffender: make(map[ncrypto.Address]EvidencePoolEntryV11),
		maxSize:    DefaultMaxEvidencePoolSize,
	}
}

func (p *EvidencePoolV11) capacity() int {
	if p == nil || p.maxSize <= 0 {
		return DefaultMaxEvidencePoolSize
	}
	return p.maxSize
}

func (p *EvidencePoolV11) ensureMap() {
	if p.byOffender == nil {
		p.byOffender = make(map[ncrypto.Address]EvidencePoolEntryV11)
	}
	if p.maxSize <= 0 {
		p.maxSize = DefaultMaxEvidencePoolSize
	}
}

// MaxSize returns the configured remote-eviction capacity threshold (256).
func (p *EvidencePoolV11) MaxSize() int {
	return p.capacity()
}

// Len returns the number of pending evidence entries currently in the pool.
func (p *EvidencePoolV11) Len() int {
	if p == nil {
		return 0
	}
	return len(p.byOffender)
}

// Get returns a deep copy of the pending entry for offender, if present.
func (p *EvidencePoolV11) Get(offender ncrypto.Address) (EvidencePoolEntryV11, bool) {
	if p == nil || p.byOffender == nil {
		return EvidencePoolEntryV11{}, false
	}
	entry, ok := p.byOffender[offender]
	if !ok {
		return EvidencePoolEntryV11{}, false
	}
	return entry.Clone(), true
}

// Remove deletes any pending entry for offender, reporting whether one existed.
func (p *EvidencePoolV11) Remove(offender ncrypto.Address) bool {
	if p == nil || p.byOffender == nil {
		return false
	}
	if _, ok := p.byOffender[offender]; !ok {
		return false
	}
	delete(p.byOffender, offender)
	return true
}

// Clone returns an isolated deep copy of the pool and all contained evidence.
func (p *EvidencePoolV11) Clone() *EvidencePoolV11 {
	if p == nil {
		return NewEvidencePoolV11()
	}
	out := &EvidencePoolV11{
		byOffender: make(map[ncrypto.Address]EvidencePoolEntryV11, len(p.byOffender)),
		maxSize:    p.capacity(),
	}
	for _, offender := range ncrypto.SortedAddressKeys(p.byOffender) {
		out.byOffender[offender] = p.byOffender[offender].Clone()
	}
	return out
}

// CloneForDryRun returns an isolated deep copy of the pool intended for
// candidate-block dry-run execution so mutations never affect the live pool.
func (p *EvidencePoolV11) CloneForDryRun() *EvidencePoolV11 {
	return p.Clone()
}

// shouldReplaceSameOffenderV11 implements the architect-ruled same-offender
// replacement policy:
//
//	a) local replaces remote; remote never replaces local;
//	b) equal source keeps strictly larger Height;
//	c) equal source and equal Height keeps the existing entry.
func shouldReplaceSameOffenderV11(existing, incoming EvidencePoolEntryV11) bool {
	if incoming.Source != existing.Source {
		return incoming.Source == EvidenceSourceLocal
	}
	if incoming.Evidence.Height > existing.Evidence.Height {
		return true
	}
	return false
}

// oldestRemoteEntryLocked returns the remote entry with the smallest Height,
// breaking Height ties by lexicographically smallest Offender address bytes.
func (p *EvidencePoolV11) oldestRemoteEntryLocked() (ncrypto.Address, EvidencePoolEntryV11, bool) {
	var bestAddr ncrypto.Address
	var bestEntry EvidencePoolEntryV11
	found := false
	// Iterating SortedAddressKeys guarantees ascending Offender byte order, so
	// strict `<` on Height breaks ties in favor of the smallest Offender address.
	for _, addr := range ncrypto.SortedAddressKeys(p.byOffender) {
		entry := p.byOffender[addr]
		if entry.Source != EvidenceSourceRemote || entry.Evidence == nil {
			continue
		}
		if !found || entry.Evidence.Height < bestEntry.Evidence.Height {
			bestAddr = addr
			bestEntry = entry
			found = true
		}
	}
	return bestAddr, bestEntry, found
}

// Submit validates ev via ValidateEvidenceV11(ev, EvidenceValidatePool, 0) and
// applies the Wire v11 Evidence Pool Policy (one entry per Offender, source
// priority, and bounded remote eviction).
//
// Return values:
//   - (true, nil): ev was admitted (either as a new offender or replacing an
//     existing entry for the same offender).
//   - (false, nil): ev is valid, but an existing entry for the same offender
//     takes precedence under Rule 2 and was retained unchanged.
//   - (false, err): ev failed ValidateEvidenceV11, offender was already
//     executed in a committed block (ErrDuplicateEvidence), source is invalid
//     (ErrInvalidEvidence), or a remote entry was rejected because the pool is
//     full under Rule 3 (ErrMempoolFull).
func (p *EvidencePoolV11) Submit(c EvidenceChainV11, ev *EquivocationEvidence, source EvidenceSourceV11) (bool, error) {
	if p == nil {
		return false, fmt.Errorf("%w: nil evidence pool", ErrInvalidEvidence)
	}
	if !source.Valid() {
		return false, fmt.Errorf("%w: invalid evidence source %d", ErrInvalidEvidence, uint8(source))
	}
	if err := c.ValidateEvidenceV11(ev, EvidenceValidatePool, 0); err != nil {
		return false, err
	}
	offender := ev.VoteA.ValidatorAddr
	if c.HasSlashedOffenderV11(offender) {
		return false, fmt.Errorf("%w: offender %s already executed in a committed block", ErrDuplicateEvidence, offender.Short())
	}

	p.ensureMap()
	incoming := EvidencePoolEntryV11{
		Evidence: ev.Clone(),
		Source:   source,
	}

	// Rule 2: at most one pending entry per Offender. Check same-offender
	// replacement before pool-full eviction because in-place replacement never
	// increases pool size.
	if existing, exists := p.byOffender[offender]; exists {
		if shouldReplaceSameOffenderV11(existing, incoming) {
			p.byOffender[offender] = incoming
			return true, nil
		}
		return false, nil
	}

	// Rule 3: capacity enforcement (DefaultMaxEvidencePoolSize = 256).
	if len(p.byOffender) >= p.capacity() {
		victimAddr, victimEntry, hasRemote := p.oldestRemoteEntryLocked()
		if source == EvidenceSourceRemote {
			if !hasRemote {
				return false, fmt.Errorf("%w: evidence pool full with local entries (%d)", ErrMempoolFull, len(p.byOffender))
			}
			if incoming.Evidence.Height <= victimEntry.Evidence.Height {
				return false, fmt.Errorf("%w: incoming remote evidence height %d is not newer than oldest remote height %d", ErrMempoolFull, incoming.Evidence.Height, victimEntry.Evidence.Height)
			}
			delete(p.byOffender, victimAddr)
			p.byOffender[offender] = incoming
			return true, nil
		}
		// Local evidence: evict oldest remote entry if one exists; otherwise
		// allow the pool to grow above 256 so locally observed equivocations
		// are never dropped due to pool fullness.
		if hasRemote {
			delete(p.byOffender, victimAddr)
		}
	}

	p.byOffender[offender] = incoming
	return true, nil
}

// PruneAfterBlock removes entries whose Offender has been executed in any
// committed block on c, or whose age at the next height (c.Height() + 1) has
// reached Schedule.EpochDuration() (age >= EpochDuration). Unexecuted valid
// entries (including evidence omitted from a block under SPEC-003 §3.8.2 item 4)
// remain in the pool until executed or expired.
func (p *EvidencePoolV11) PruneAfterBlock(c EvidenceChainV11) EvidencePoolPruneReportV11 {
	var report EvidencePoolPruneReportV11
	if p == nil || c == nil || len(p.byOffender) == 0 {
		return report
	}
	nextHeight := c.Height() + 1
	epDur := c.Schedule().EpochDuration()
	for _, offender := range ncrypto.SortedAddressKeys(p.byOffender) {
		entry := p.byOffender[offender]
		if c.HasSlashedOffenderV11(offender) {
			delete(p.byOffender, offender)
			report.RemovedExecuted++
			continue
		}
		if entry.Evidence == nil || epDur == 0 || (nextHeight >= entry.Evidence.Height && nextHeight-entry.Evidence.Height >= epDur) {
			delete(p.byOffender, offender)
			report.RemovedExpired++
			continue
		}
	}
	return report
}

// EntriesSorted returns deep copies of all pending entries sorted canonically
// by (Height asc, Offender asc).
func (p *EvidencePoolV11) EntriesSorted() []EvidencePoolEntryV11 {
	if p == nil || len(p.byOffender) == 0 {
		return nil
	}
	addrs := ncrypto.SortedAddressKeys(p.byOffender)
	out := make([]EvidencePoolEntryV11, 0, len(addrs))
	for _, addr := range addrs {
		out = append(out, p.byOffender[addr].Clone())
	}
	sort.Slice(out, func(i, j int) bool {
		hi := out[i].Evidence.Height
		hj := out[j].Evidence.Height
		if hi != hj {
			return hi < hj
		}
		return bytes.Compare(out[i].Evidence.VoteA.ValidatorAddr[:], out[j].Evidence.VoteA.ValidatorAddr[:]) < 0
	})
	return out
}

// PendingEvidence returns deep copies of all pending EquivocationEvidence
// items sorted canonically by (Height asc, Offender asc).
func (p *EvidencePoolV11) PendingEvidence() []*EquivocationEvidence {
	entries := p.EntriesSorted()
	if len(entries) == 0 {
		return nil
	}
	out := make([]*EquivocationEvidence, len(entries))
	for i := range entries {
		out[i] = entries[i].Evidence
	}
	return out
}

// EncodePersistedEvidencePoolV11 serializes doc into the canonical UTF-8 JSON
// byte representation (2-space indented with trailing newline) shared by both
// SaveEvidencePoolV11 (via EvidencePoolV11.EncodeJSON) and strict canonical
// verification in LoadEvidencePoolV11WithLogger.
func EncodePersistedEvidencePoolV11(doc PersistedEvidencePoolV11) ([]byte, error) {
	if doc.Entries == nil {
		doc.Entries = []PersistedEvidenceEntryV11{}
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("ledger: marshal evidence pool v11 json: %w", err)
	}
	raw = append(raw, '\n')
	return raw, nil
}

// EncodeJSON serializes the pool into deterministic UTF-8 JSON with
// schema_version, lowercase hex for all hashes and byte slices, and entries
// ordered by (Height asc, Offender asc).
func (p *EvidencePoolV11) EncodeJSON() ([]byte, error) {
	entries := p.EntriesSorted()
	persisted := make([]PersistedEvidenceEntryV11, len(entries))
	for i, e := range entries {
		if e.Evidence == nil || !e.Source.Valid() {
			return nil, fmt.Errorf("%w: cannot encode invalid pool entry %d", ErrInvalidEvidence, i)
		}
		ev := e.Evidence
		persisted[i] = PersistedEvidenceEntryV11{
			Source:            e.Source.String(),
			GenesisHash:       hex.EncodeToString(ev.GenesisHash[:]),
			Height:            ev.Height,
			Round:             ev.Round,
			RoundB:            ev.RoundB,
			VoteType:          uint8(ev.VoteType),
			BlockHashA:        hex.EncodeToString(ev.BlockHashA[:]),
			BlockHashB:        hex.EncodeToString(ev.BlockHashB[:]),
			OffenderPubKeyHex: hex.EncodeToString(ev.OffenderPubKey),
			VoteAValidator:    hex.EncodeToString(ev.VoteA.ValidatorAddr[:]),
			VoteASigHex:       hex.EncodeToString(ev.VoteA.Signature),
			VoteBValidator:    hex.EncodeToString(ev.VoteB.ValidatorAddr[:]),
			VoteBSigHex:       hex.EncodeToString(ev.VoteB.Signature),
		}
	}
	doc := PersistedEvidencePoolV11{
		SchemaVersion: EvidencePoolV11SchemaVersion,
		Entries:       persisted,
	}
	return EncodePersistedEvidencePoolV11(doc)
}

func decodeStrictLowerHexV11(field, s string) ([]byte, error) {
	if len(s)%2 != 0 {
		return nil, fmt.Errorf("%w: field %s has odd hex length %d", ErrInvalidEvidence, field, len(s))
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return nil, fmt.Errorf("%w: field %s must be lowercase hex", ErrInvalidEvidence, field)
		}
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%w: field %s hex decode: %v", ErrInvalidEvidence, field, err)
	}
	return b, nil
}

func decodeStrictLowerHex32V11(field, s string) ([32]byte, error) {
	var out [32]byte
	if len(s) != 64 {
		return out, fmt.Errorf("%w: field %s must be 64 lowercase hex chars (got %d)", ErrInvalidEvidence, field, len(s))
	}
	b, err := decodeStrictLowerHexV11(field, s)
	if err != nil {
		return out, err
	}
	copy(out[:], b)
	return out, nil
}

// DecodePersistedEvidenceEntryV11 validates and decodes a single JSON entry
// into an EvidencePoolEntryV11, enforcing strict lowercase hex encoding and a
// valid source tag.
func DecodePersistedEvidenceEntryV11(pe PersistedEvidenceEntryV11) (EvidencePoolEntryV11, error) {
	src, err := ParseEvidenceSourceV11(pe.Source)
	if err != nil {
		return EvidencePoolEntryV11{}, err
	}
	genHash, err := decodeStrictLowerHex32V11("genesis_hash", pe.GenesisHash)
	if err != nil {
		return EvidencePoolEntryV11{}, err
	}
	blkHashA, err := decodeStrictLowerHex32V11("block_hash_a", pe.BlockHashA)
	if err != nil {
		return EvidencePoolEntryV11{}, err
	}
	blkHashB, err := decodeStrictLowerHex32V11("block_hash_b", pe.BlockHashB)
	if err != nil {
		return EvidencePoolEntryV11{}, err
	}
	pubKey, err := decodeStrictLowerHexV11("offender_pubkey_hex", pe.OffenderPubKeyHex)
	if err != nil {
		return EvidencePoolEntryV11{}, err
	}
	valA, err := decodeStrictLowerHex32V11("vote_a_validator_addr", pe.VoteAValidator)
	if err != nil {
		return EvidencePoolEntryV11{}, err
	}
	sigA, err := decodeStrictLowerHexV11("vote_a_signature_hex", pe.VoteASigHex)
	if err != nil {
		return EvidencePoolEntryV11{}, err
	}
	valB, err := decodeStrictLowerHex32V11("vote_b_validator_addr", pe.VoteBValidator)
	if err != nil {
		return EvidencePoolEntryV11{}, err
	}
	sigB, err := decodeStrictLowerHexV11("vote_b_signature_hex", pe.VoteBSigHex)
	if err != nil {
		return EvidencePoolEntryV11{}, err
	}
	ev := &EquivocationEvidence{
		GenesisHash:    ncrypto.Hash(genHash),
		Height:         pe.Height,
		Round:          pe.Round,
		RoundB:         pe.RoundB,
		VoteType:       VoteType(pe.VoteType),
		BlockHashA:     ncrypto.Hash(blkHashA),
		BlockHashB:     ncrypto.Hash(blkHashB),
		OffenderPubKey: pubKey,
		VoteA: CommitVote{
			ValidatorAddr: ncrypto.Address(valA),
			Signature:     sigA,
		},
		VoteB: CommitVote{
			ValidatorAddr: ncrypto.Address(valB),
			Signature:     sigB,
		},
	}
	return EvidencePoolEntryV11{
		Evidence: ev,
		Source:   src,
	}, nil
}
