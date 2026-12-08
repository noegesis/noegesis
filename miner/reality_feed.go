package miner

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

const (
	DomainLayer1Rank     = "noegesis/v0/layer1-rank"
	DomainLayer1ExamRoot = "noegesis/v0/layer1-exam-root"
	MaxFeedFetchBytes    = 2 << 20 // 2 MiB strict bound on public feed HTTP fetch

	// Exam-size scaling milestones coupled with protocol/monetary.go significance gates:
	//  - v0.9 interim (devnet/testnet): 1,536 B full / 192 B canary (matches InterimDevnetDesktopPolicy 64 B × 16).
	//  - Mainnet minimum (SPEC-005 §3 DefaultEdgePolicy): 128 KiB full (4,096 B × 32 batches) / 16 KiB canary.
	//  - Phase B target (SPEC-004 §6): 512 KiB Layer 1 + 32 KiB Layer 2 = 544 KiB total.
	InterimExamFullBytes       = 1_536
	InterimExamCanaryBytes     = 192
	MainnetMinExamFullBytes    = 128 * 1024
	MainnetTargetExamFullBytes = 512 * 1024
	MainnetTargetCanaryBytes   = 16 * 1024
	MainnetMaxBytesPerArtifact = 4 * 1024
)

var (
	ErrInsufficientSources   = errors.New("miner: layer 1 reality bundle requires more distinct post-cutoff sources")
	ErrInsufficientReality   = errors.New("miner: insufficient post-cutoff reality bytes after filtering and source caps")
	ErrInvalidRealityPolicy  = errors.New("miner: invalid layer 1 reality assembly policy")
	ErrRealityBundleMismatch = errors.New("miner: layer 1 reality bundle failed canonical verification")
	ErrUnrecognizedSource    = errors.New("miner: layer 1 reality source is not in the policy allowlist")
	ErrOriginMismatch        = errors.New("miner: layer 1 reality artifact failed independent origin verification")
)

// RealityArtifact represents a single public post-cutoff world artifact
// (e.g. a newly published arXiv paper abstract, merged open-source commit, or RFC).
type RealityArtifact struct {
	Source        string
	ID            string
	PublishedUnix int64
	Content       []byte
}

// RealityPolicy defines deterministic assembly and validation parameters for
// v0.9 Phase A2 Layer 1 reality bundles.
//
// Honest v0.9 trust boundary: in Phase A2, consensus cannot perform live HTTP
// origin fetches without breaking deterministic replay (AGENTS §2.1). Therefore
// VerifyRealityBundle / VerifyRealityBundleIntegrity enforce structural
// self-consistency, allowlisted sources, and cutoff timestamps ONLY—they assume
// a trusted H_exam proposer unless validators run off-consensus pre-vote cross-
// checks via VerifyRealityBundleAgainstObserved. Phase B (SPEC-004) replaces
// this entire path with proposer-neutral on-chain TxExamData + burned DataFee +
// commit-reveal beacon + 10% trimmed paired scoring.
type RealityPolicy struct {
	CutoffUnix          int64    // H_commit timestamp: artifacts with PublishedUnix <= CutoffUnix are strictly rejected
	WindowEndUnix       int64    // Optional H_exam upper bound (0 = unbounded)
	MinDistinctSources  int      // Minimum independent allowlisted sources required (default 2)
	MaxSourceShareBps   int      // Max share any single source may contribute in bps (default 4000 = 40%)
	MaxBytesPerArtifact int      // Max bytes admitted from any single artifact (default 1024; 4096 on mainnet)
	MinArtifactBytes    int      // Minimum bytes for non-trivial content (default 32)
	TargetFullBytes     int      // Target full exam length in bytes
	TargetCanaryBytes   int      // Target canary exam length in bytes
	AllowedSources      []string // Canonical lowercase source allowlist (empty disables allowlist check)
}

// DefaultAllowedSources returns the canonical public Layer 1 source allowlist
// used to reject arbitrary self-invented source tags during v0.9 assembly and
// verification.
func DefaultAllowedSources() []string {
	return []string{
		"arxiv",
		"github",
		"github-commits",
		"hackernews",
		"ietf-rfc",
		"rfc",
		"wikipedia",
	}
}

func buildAllowedSourceSet(list []string) map[string]bool {
	if len(list) == 0 {
		return nil
	}
	allowed := make(map[string]bool, len(list))
	for _, s := range list {
		norm := strings.ToLower(strings.TrimSpace(s))
		if norm != "" {
			allowed[norm] = true
		}
	}
	return allowed
}

// DefaultRealityPolicy returns hardened v0.9 defaults requiring at least 2
// distinct allowlisted sources and capping any single source at 40% of the exam.
func DefaultRealityPolicy(cutoffUnix, windowEndUnix int64, canaryBytes, fullBytes int) RealityPolicy {
	return RealityPolicy{
		CutoffUnix:          cutoffUnix,
		WindowEndUnix:       windowEndUnix,
		MinDistinctSources:  2,
		MaxSourceShareBps:   4_000, // 40% single-source hard cap
		MaxBytesPerArtifact: 1_024,
		MinArtifactBytes:    32,
		TargetFullBytes:     fullBytes,
		TargetCanaryBytes:   canaryBytes,
		AllowedSources:      DefaultAllowedSources(),
	}
}

// MainnetRealityPolicy returns the target Layer 1 sizing profile coupled with
// protocol.DefaultEdgePolicy (4,096 B × 32 = 128 KiB statistical significance
// minimum; SPEC-004 §6 scales further to 512 KiB L1 + 32 KiB L2).
func MainnetRealityPolicy(cutoffUnix, windowEndUnix int64) RealityPolicy {
	return RealityPolicy{
		CutoffUnix:          cutoffUnix,
		WindowEndUnix:       windowEndUnix,
		MinDistinctSources:  3,
		MaxSourceShareBps:   4_000,
		MaxBytesPerArtifact: MainnetMaxBytesPerArtifact,
		MinArtifactBytes:    64,
		TargetFullBytes:     MainnetMinExamFullBytes,
		TargetCanaryBytes:   MainnetTargetCanaryBytes,
		AllowedSources:      DefaultAllowedSources(),
	}
}

// SelectedArtifact records an auditable provenance entry inside RealityBundle.
type SelectedArtifact struct {
	Source        string       `json:"source"`
	ID            string       `json:"id"`
	PublishedUnix int64        `json:"published_unix"`
	ContentHash   ncrypto.Hash `json:"content_hash"`
	AdmittedBytes int          `json:"admitted_bytes"`
}

// RealityBundle is a canonical, order-independent Layer 1 post-cutoff exam
// assembled from multiple independent public reality streams.
type RealityBundle struct {
	Epoch           uint64             `json:"epoch"`
	CutoffUnix      int64              `json:"cutoff_unix"`
	FutureBlockHash ncrypto.Hash       `json:"future_block_hash"`
	ExamRoot        ncrypto.Hash       `json:"exam_root"`
	CanaryRoot      ncrypto.Hash       `json:"canary_root"`
	SourceBytes     map[string]int     `json:"source_bytes"`
	Selected        []SelectedArtifact `json:"selected"`
	RawBytes        []byte             `json:"-"`
	CanaryExam      *evalvm.Exam       `json:"-"`
	FullExam        *evalvm.Exam       `json:"-"`
}

func normalizeArtifactBytes(raw []byte, maxBytes int) []byte {
	// Canonicalize CRLF -> LF and trim leading/trailing ASCII whitespace
	norm := bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	norm = bytes.TrimSpace(norm)
	if maxBytes > 0 && len(norm) > maxBytes {
		norm = norm[:maxBytes]
	}
	return norm
}

type rankedArtifact struct {
	source   string
	id       string
	pubUnix  int64
	content  []byte
	cHash    ncrypto.Hash
	rankKey  ncrypto.Hash
}

// AssembleLayer1RealityBundle deterministically filters, deduplicates,
// futureBlockHash-shuffles, source-caps, and assembles multi-source post-cutoff
// artifacts into a canonical Layer 1 RealityBundle.
//
// Any two nodes given the same set of artifacts in ANY arrival order compute the
// exact same ExamRoot, CanaryRoot, FullExam, and CanaryExam down to the last bit.
func AssembleLayer1RealityBundle(
	epoch uint64,
	futureBlockHash ncrypto.Hash,
	artifacts []RealityArtifact,
	policy RealityPolicy,
) (*RealityBundle, error) {
	if policy.MinDistinctSources < 1 {
		policy.MinDistinctSources = 1
	}
	if policy.MaxSourceShareBps <= 0 || policy.MaxSourceShareBps > 10_000 {
		return nil, fmt.Errorf("%w: MaxSourceShareBps=%d out of (0, 10000]", ErrInvalidRealityPolicy, policy.MaxSourceShareBps)
	}
	if policy.TargetCanaryBytes < 2 || policy.TargetFullBytes < policy.TargetCanaryBytes {
		return nil, fmt.Errorf("%w: invalid exam sizes canary=%d full=%d", ErrInvalidRealityPolicy, policy.TargetCanaryBytes, policy.TargetFullBytes)
	}
	if policy.MinArtifactBytes < 1 {
		policy.MinArtifactBytes = 1
	}

	// Step 1 & 2: Strict Arrow-of-Time filter + canonical normalization + global deduplication.
	// First sort inputs canonically by (Source, ID, PublishedUnix, ContentHash) so
	// cross-source duplicate resolution is 100% independent of input arrival order!
	type preItem struct {
		src     string
		id      string
		pubUnix int64
		content []byte
		cHash   ncrypto.Hash
	}
	allowedSources := buildAllowedSourceSet(policy.AllowedSources)
	pre := make([]preItem, 0, len(artifacts))
	for _, a := range artifacts {
		src := strings.ToLower(strings.TrimSpace(a.Source))
		id := strings.TrimSpace(a.ID)
		if src == "" || id == "" {
			continue
		}
		if allowedSources != nil && !allowedSources[src] {
			continue
		}
		// Axiom 2 (Arrow of Time): strictly posterior to H_commit cutoff!
		if a.PublishedUnix <= policy.CutoffUnix {
			continue
		}
		if policy.WindowEndUnix > 0 && a.PublishedUnix > policy.WindowEndUnix {
			continue
		}
		norm := normalizeArtifactBytes(a.Content, policy.MaxBytesPerArtifact)
		if len(norm) < policy.MinArtifactBytes {
			continue
		}
		cHash := ncrypto.DomainHash("noegesis/v0/layer1-content", norm)
		pre = append(pre, preItem{
			src:     src,
			id:      id,
			pubUnix: a.PublishedUnix,
			content: norm,
			cHash:   cHash,
		})
	}
	sort.Slice(pre, func(i, j int) bool {
		if pre[i].src != pre[j].src {
			return pre[i].src < pre[j].src
		}
		if pre[i].id != pre[j].id {
			return pre[i].id < pre[j].id
		}
		if pre[i].pubUnix != pre[j].pubUnix {
			return pre[i].pubUnix < pre[j].pubUnix
		}
		return bytes.Compare(pre[i].cHash[:], pre[j].cHash[:]) < 0
	})

	seenID := make(map[string]bool, len(pre))
	seenContent := make(map[ncrypto.Hash]bool, len(pre))
	bySource := make(map[string][]rankedArtifact)

	for _, item := range pre {
		keyID := item.src + "\x00" + item.id
		if seenID[keyID] || seenContent[item.cHash] {
			continue // Drop duplicate IDs and cross-source copy-paste spam!
		}
		seenID[keyID] = true
		seenContent[item.cHash] = true

		rk := ncrypto.DomainHashFields(
			DomainLayer1Rank,
			futureBlockHash[:],
			[]byte(item.src),
			[]byte(item.id),
			item.cHash[:],
		)
		bySource[item.src] = append(bySource[item.src], rankedArtifact{
			source:  item.src,
			id:      item.id,
			pubUnix: item.pubUnix,
			content: item.content,
			cHash:   item.cHash,
			rankKey: rk,
		})
	}

	if len(bySource) < policy.MinDistinctSources {
		return nil, fmt.Errorf("%w: got %d distinct sources, need >= %d",
			ErrInsufficientSources, len(bySource), policy.MinDistinctSources)
	}

	// Step 3: Sort source names deterministically, and rank artifacts within each
	// source by unpredictable futureBlockHash-derived rankKey.
	sources := make([]string, 0, len(bySource))
	for s := range bySource {
		sources = append(sources, s)
		list := bySource[s]
		sort.Slice(list, func(i, j int) bool {
			return bytes.Compare(list[i].rankKey[:], list[j].rankKey[:]) < 0
		})
		bySource[s] = list
	}
	sort.Strings(sources)

	// Step 4: Fair round-robin admission enforcing MaxSourceShareBps per source!
	maxPerSource := (policy.TargetFullBytes * policy.MaxSourceShareBps) / 10_000
	if maxPerSource < 1 {
		maxPerSource = 1
	}

	sourceUsed := make(map[string]int, len(sources))
	cursor := make(map[string]int, len(sources))
	var assembled []byte
	var selected []SelectedArtifact

	for len(assembled) < policy.TargetFullBytes {
		progressed := false
		for _, src := range sources {
			if len(assembled) >= policy.TargetFullBytes {
				break
			}
			remSource := maxPerSource - sourceUsed[src]
			if remSource <= 0 {
				continue
			}
			list := bySource[src]
			idx := cursor[src]
			if idx >= len(list) {
				continue
			}
			art := list[idx]
			cursor[src] = idx + 1

			remTotal := policy.TargetFullBytes - len(assembled)
			take := len(art.content)
			if take > remSource {
				take = remSource
			}
			if take > remTotal {
				take = remTotal
			}
			if take <= 0 {
				continue
			}

			chunk := art.content[:take]
			assembled = append(assembled, chunk...)
			sourceUsed[src] += take
			selected = append(selected, SelectedArtifact{
				Source:        art.source,
				ID:            art.id,
				PublishedUnix: art.pubUnix,
				ContentHash:   art.cHash,
				AdmittedBytes: take,
			})
			progressed = true
		}
		if !progressed {
			break
		}
	}

	// Verify minimum diversity survived actual admission and exam length is met
	activeSources := 0
	for _, n := range sourceUsed {
		if n > 0 {
			activeSources++
		}
	}
	if activeSources < policy.MinDistinctSources {
		return nil, fmt.Errorf("%w: only %d sources admitted bytes", ErrInsufficientSources, activeSources)
	}
	if len(assembled) < policy.TargetFullBytes {
		return nil, fmt.Errorf("%w: admitted %d bytes < target %d bytes (after %d bps/source cap)",
			ErrInsufficientReality, len(assembled), policy.TargetFullBytes, policy.MaxSourceShareBps)
	}

	// Step 5: Build deterministic FullExam + futureBlockHash-sliced CanaryExam
	examName := fmt.Sprintf("ep%d-layer1-reality", epoch)
	canary, full, err := BuildPostCutoffExam(
		examName,
		futureBlockHash,
		assembled,
		policy.TargetCanaryBytes,
		policy.TargetFullBytes,
	)
	if err != nil {
		return nil, err
	}

	// Compute canonical ExamRoot committing to epoch, cutoff, futureBlockHash,
	// full exam hash, canary hash, and every selected artifact's provenance!
	var meta [16]byte
	binary.BigEndian.PutUint64(meta[0:8], epoch)
	binary.BigEndian.PutUint64(meta[8:16], uint64(policy.CutoffUnix))
	fullH := full.Hash()
	canaryH := canary.Hash()

	parts := [][]byte{meta[:], futureBlockHash[:], fullH[:], canaryH[:]}
	for _, s := range selected {
		var sm [16]byte
		binary.BigEndian.PutUint64(sm[0:8], uint64(s.PublishedUnix))
		binary.BigEndian.PutUint64(sm[8:16], uint64(s.AdmittedBytes))
		parts = append(parts, []byte(s.Source), []byte(s.ID), s.ContentHash[:], sm[:])
	}
	examRoot := ncrypto.DomainHashFields(DomainLayer1ExamRoot, parts...)

	return &RealityBundle{
		Epoch:           epoch,
		CutoffUnix:      policy.CutoffUnix,
		FutureBlockHash: futureBlockHash,
		ExamRoot:        examRoot,
		CanaryRoot:      canaryH,
		SourceBytes:     sourceUsed,
		Selected:        selected,
		RawBytes:        assembled,
		CanaryExam:      canary,
		FullExam:        full,
	}, nil
}

// VerifyRealityBundle independently checks a RealityBundle's Arrow-of-Time
// timestamps, allowlisted sources, per-source share limits, duplicate IDs/hashes,
// and canonical ExamRoot.
//
// NOTE: This checks structural and policy self-consistency ONLY. It does NOT
// verify that the reported (Source, ID, PublishedUnix, Content) actually came
// from external origin feeds; call VerifyRealityBundleAgainstObserved off-consensus
// before voting to cross-check against independently fetched feeds.
func VerifyRealityBundle(b *RealityBundle, policy RealityPolicy) error {
	if b == nil || b.FullExam == nil || b.CanaryExam == nil {
		return ErrRealityBundleMismatch
	}
	if policy.MaxSourceShareBps <= 0 || policy.MaxSourceShareBps > 10_000 {
		return fmt.Errorf("%w: MaxSourceShareBps=%d out of (0, 10000]", ErrInvalidRealityPolicy, policy.MaxSourceShareBps)
	}
	allowedSources := buildAllowedSourceSet(policy.AllowedSources)
	maxPerSource := (policy.TargetFullBytes * policy.MaxSourceShareBps) / 10_000
	counts := make(map[string]int)
	seenID := make(map[string]bool, len(b.Selected))
	seenContent := make(map[ncrypto.Hash]bool, len(b.Selected))
	total := 0
	for _, s := range b.Selected {
		normSrc := strings.ToLower(strings.TrimSpace(s.Source))
		normID := strings.TrimSpace(s.ID)
		if normSrc == "" || normSrc != s.Source || normID == "" || normID != s.ID {
			return fmt.Errorf("%w: non-canonical artifact metadata (%q/%q)", ErrRealityBundleMismatch, s.Source, s.ID)
		}
		if allowedSources != nil && !allowedSources[s.Source] {
			return fmt.Errorf("%w: %q", ErrUnrecognizedSource, s.Source)
		}
		if s.AdmittedBytes <= 0 || (policy.MaxBytesPerArtifact > 0 && s.AdmittedBytes > policy.MaxBytesPerArtifact) {
			return fmt.Errorf("%w: artifact %s/%s admitted bytes %d out of bounds", ErrRealityBundleMismatch, s.Source, s.ID, s.AdmittedBytes)
		}
		if s.PublishedUnix <= b.CutoffUnix {
			return fmt.Errorf("%w: artifact %s/%s predates cutoff %d", ErrRealityBundleMismatch, s.Source, s.ID, b.CutoffUnix)
		}
		if policy.WindowEndUnix > 0 && s.PublishedUnix > policy.WindowEndUnix {
			return fmt.Errorf("%w: artifact %s/%s postdates window %d", ErrRealityBundleMismatch, s.Source, s.ID, policy.WindowEndUnix)
		}
		keyID := s.Source + "\x00" + s.ID
		if seenID[keyID] || seenContent[s.ContentHash] {
			return fmt.Errorf("%w: duplicate artifact %s/%s", ErrRealityBundleMismatch, s.Source, s.ID)
		}
		seenID[keyID] = true
		seenContent[s.ContentHash] = true
		counts[s.Source] += s.AdmittedBytes
		total += s.AdmittedBytes
	}
	if len(counts) < policy.MinDistinctSources {
		return fmt.Errorf("%w: distinct sources %d < %d", ErrRealityBundleMismatch, len(counts), policy.MinDistinctSources)
	}
	for src, n := range counts {
		if n > maxPerSource {
			return fmt.Errorf("%w: source %q exceeded cap %d > %d", ErrRealityBundleMismatch, src, n, maxPerSource)
		}
	}
	if total != len(b.RawBytes) || total != len(b.FullExam.Tokens) {
		return fmt.Errorf("%w: total admitted bytes %d mismatch", ErrRealityBundleMismatch, total)
	}

	var meta [16]byte
	binary.BigEndian.PutUint64(meta[0:8], b.Epoch)
	binary.BigEndian.PutUint64(meta[8:16], uint64(b.CutoffUnix))
	fullH := b.FullExam.Hash()
	canaryH := b.CanaryExam.Hash()
	if canaryH != b.CanaryRoot {
		return fmt.Errorf("%w: canary root mismatch", ErrRealityBundleMismatch)
	}
	parts := [][]byte{meta[:], b.FutureBlockHash[:], fullH[:], canaryH[:]}
	for _, s := range b.Selected {
		var sm [16]byte
		binary.BigEndian.PutUint64(sm[0:8], uint64(s.PublishedUnix))
		binary.BigEndian.PutUint64(sm[8:16], uint64(s.AdmittedBytes))
		parts = append(parts, []byte(s.Source), []byte(s.ID), s.ContentHash[:], sm[:])
	}
	if want := ncrypto.DomainHashFields(DomainLayer1ExamRoot, parts...); want != b.ExamRoot {
		return fmt.Errorf("%w: exam root mismatch", ErrRealityBundleMismatch)
	}
	return nil
}

// VerifyRealityBundleIntegrity performs structural self-consistency verification
// ONLY on a RealityBundle received over P2P or loaded from disk:
//  1. Enforces Arrow-of-Time (PublishedUnix > CutoffUnix) and uniqueness on every selected artifact.
//  2. Verifies admitted byte totals and SourceBytes map match Selected provenance.
//  3. Re-derives CanaryExam and FullExam from RawBytes + FutureBlockHash via
//     BuildPostCutoffExam to guarantee tokens cannot be decoupled from RawBytes.
//  4. Verifies CanaryRoot and canonical ExamRoot bit-for-bit.
//
// Security boundary: this function performs NO network origin lookup and cannot
// detect a malicious proposer fabricating plausible entries under allowlisted
// source names. In v0.9, Layer 1 assumes either a trusted proposer or off-consensus
// validator pre-vote checks via VerifyRealityBundleAgainstObserved; Phase B
// (SPEC-004) removes proposer discretion via on-chain TxExamData.
func VerifyRealityBundleIntegrity(b *RealityBundle) error {
	if b == nil || b.FullExam == nil || b.CanaryExam == nil {
		return ErrRealityBundleMismatch
	}
	if len(b.RawBytes) < 2 || len(b.Selected) == 0 || len(b.Selected) > 1024 {
		return fmt.Errorf("%w: invalid bundle size raw=%d selected=%d", ErrRealityBundleMismatch, len(b.RawBytes), len(b.Selected))
	}
	canaryLen := len(b.CanaryExam.Tokens)
	if canaryLen < 2 || canaryLen > len(b.RawBytes) {
		return fmt.Errorf("%w: invalid canary len %d", ErrRealityBundleMismatch, canaryLen)
	}

	counts := make(map[string]int)
	seenID := make(map[string]bool, len(b.Selected))
	seenContent := make(map[ncrypto.Hash]bool, len(b.Selected))
	total := 0
	for _, s := range b.Selected {
		normSrc := strings.ToLower(strings.TrimSpace(s.Source))
		normID := strings.TrimSpace(s.ID)
		if normSrc == "" || normSrc != s.Source || normID == "" || normID != s.ID || s.AdmittedBytes <= 0 {
			return fmt.Errorf("%w: invalid selected artifact metadata", ErrRealityBundleMismatch)
		}
		if s.PublishedUnix <= b.CutoffUnix {
			return fmt.Errorf("%w: artifact %s/%s predates cutoff %d", ErrRealityBundleMismatch, s.Source, s.ID, b.CutoffUnix)
		}
		keyID := s.Source + "\x00" + s.ID
		if seenID[keyID] || seenContent[s.ContentHash] {
			return fmt.Errorf("%w: duplicate artifact %s/%s", ErrRealityBundleMismatch, s.Source, s.ID)
		}
		seenID[keyID] = true
		seenContent[s.ContentHash] = true
		counts[s.Source] += s.AdmittedBytes
		total += s.AdmittedBytes
	}
	if total != len(b.RawBytes) || total != len(b.FullExam.Tokens) {
		return fmt.Errorf("%w: admitted bytes %d != raw %d / full %d", ErrRealityBundleMismatch, total, len(b.RawBytes), len(b.FullExam.Tokens))
	}
	if len(b.SourceBytes) != len(counts) {
		return fmt.Errorf("%w: source_bytes map size mismatch", ErrRealityBundleMismatch)
	}
	for src, n := range counts {
		if b.SourceBytes[src] != n {
			return fmt.Errorf("%w: source_bytes[%q]=%d != %d", ErrRealityBundleMismatch, src, b.SourceBytes[src], n)
		}
	}

	rebuiltCanary, rebuiltFull, err := BuildPostCutoffExam(
		fmt.Sprintf("ep%d-layer1-reality", b.Epoch),
		b.FutureBlockHash,
		b.RawBytes,
		canaryLen,
		len(b.RawBytes),
	)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrRealityBundleMismatch, err)
	}
	if rebuiltFull.Hash() != b.FullExam.Hash() {
		return fmt.Errorf("%w: full exam tokens do not match RawBytes", ErrRealityBundleMismatch)
	}
	if rebuiltCanary.Hash() != b.CanaryExam.Hash() || rebuiltCanary.Hash() != b.CanaryRoot {
		return fmt.Errorf("%w: canary exam does not match FutureBlockHash slice", ErrRealityBundleMismatch)
	}

	var meta [16]byte
	binary.BigEndian.PutUint64(meta[0:8], b.Epoch)
	binary.BigEndian.PutUint64(meta[8:16], uint64(b.CutoffUnix))
	fullH := rebuiltFull.Hash()
	canaryH := rebuiltCanary.Hash()
	parts := [][]byte{meta[:], b.FutureBlockHash[:], fullH[:], canaryH[:]}
	for _, s := range b.Selected {
		var sm [16]byte
		binary.BigEndian.PutUint64(sm[0:8], uint64(s.PublishedUnix))
		binary.BigEndian.PutUint64(sm[8:16], uint64(s.AdmittedBytes))
		parts = append(parts, []byte(s.Source), []byte(s.ID), s.ContentHash[:], sm[:])
	}
	if want := ncrypto.DomainHashFields(DomainLayer1ExamRoot, parts...); want != b.ExamRoot {
		return fmt.Errorf("%w: exam root mismatch", ErrRealityBundleMismatch)
	}
	return nil
}

// VerifyRealityBundleAgainstObserved cross-checks a proposed RealityBundle
// against artifacts independently fetched off-consensus by a validator before
// signing a BFT prevote. It is intentionally I/O-free (taking an already-fetched
// snapshot) so it never couples HTTP into consensus replay.
//
// For every Selected entry, it verifies:
//  1. Structural integrity and policy compliance (allowlist, caps, ExamRoot).
//  2. (Source, ID) exists in the validator's independently observed snapshot.
//  3. PublishedUnix and normalized ContentHash match the observed origin artifact.
//  4. The admitted byte slice in RawBytes matches the normalized origin bytes.
func VerifyRealityBundleAgainstObserved(b *RealityBundle, observed []RealityArtifact, policy RealityPolicy) error {
	if err := VerifyRealityBundleIntegrity(b); err != nil {
		return err
	}
	if err := VerifyRealityBundle(b, policy); err != nil {
		return err
	}

	type obsEntry struct {
		pubUnix int64
		content []byte
		cHash   ncrypto.Hash
	}
	index := make(map[string]obsEntry, len(observed))
	for _, a := range observed {
		src := strings.ToLower(strings.TrimSpace(a.Source))
		id := strings.TrimSpace(a.ID)
		if src == "" || id == "" {
			continue
		}
		norm := normalizeArtifactBytes(a.Content, policy.MaxBytesPerArtifact)
		if len(norm) < policy.MinArtifactBytes {
			continue
		}
		cHash := ncrypto.DomainHash("noegesis/v0/layer1-content", norm)
		key := src + "\x00" + id
		if _, exists := index[key]; !exists {
			index[key] = obsEntry{
				pubUnix: a.PublishedUnix,
				content: norm,
				cHash:   cHash,
			}
		}
	}

	off := 0
	for _, s := range b.Selected {
		key := s.Source + "\x00" + s.ID
		obs, ok := index[key]
		if !ok {
			return fmt.Errorf("%w: artifact %s/%s absent from independently observed feeds", ErrOriginMismatch, s.Source, s.ID)
		}
		if obs.pubUnix != s.PublishedUnix {
			return fmt.Errorf("%w: artifact %s/%s timestamp %d != observed %d", ErrOriginMismatch, s.Source, s.ID, s.PublishedUnix, obs.pubUnix)
		}
		if obs.cHash != s.ContentHash {
			return fmt.Errorf("%w: artifact %s/%s content hash mismatch against observed origin", ErrOriginMismatch, s.Source, s.ID)
		}
		if s.AdmittedBytes > len(obs.content) || off+s.AdmittedBytes > len(b.RawBytes) {
			return fmt.Errorf("%w: artifact %s/%s admitted bytes %d exceed observed content %d", ErrOriginMismatch, s.Source, s.ID, s.AdmittedBytes, len(obs.content))
		}
		if !bytes.Equal(b.RawBytes[off:off+s.AdmittedBytes], obs.content[:s.AdmittedBytes]) {
			return fmt.Errorf("%w: artifact %s/%s raw exam slice diverges from observed origin bytes", ErrOriginMismatch, s.Source, s.ID)
		}
		off += s.AdmittedBytes
	}
	if off != len(b.RawBytes) {
		return fmt.Errorf("%w: verified bytes %d != raw bytes %d", ErrOriginMismatch, off, len(b.RawBytes))
	}
	return nil
}

// --- Zero-Dependency Public Reality Feed Parsers (arXiv Atom / GitHub Atom / JSON Commits) ---

type atomFeed struct {
	Entries []atomEntry `xml:"entry"`
}

type atomEntry struct {
	ID        string `xml:"id"`
	Title     string `xml:"title"`
	Summary   string `xml:"summary"`
	Content   string `xml:"content"`
	Published string `xml:"published"`
	Updated   string `xml:"updated"`
}

func parseISO8601Unix(ts string) (int64, bool) {
	ts = strings.TrimSpace(ts)
	if ts == "" {
		return 0, false
	}
	for _, layout := range []string{time.RFC3339, time.RFC3339Nano, "2006-01-02T15:04:05Z"} {
		if t, err := time.Parse(layout, ts); err == nil {
			return t.Unix(), true
		}
	}
	return 0, false
}

// ParseAtomFeed parses standard Atom XML feeds (such as arXiv API responses and
// GitHub repository commit/release Atom feeds) into canonical RealityArtifacts.
func ParseAtomFeed(source string, xmlData []byte) ([]RealityArtifact, error) {
	var feed atomFeed
	if err := xml.Unmarshal(xmlData, &feed); err != nil {
		return nil, fmt.Errorf("miner: parse atom feed %q: %w", source, err)
	}
	out := make([]RealityArtifact, 0, len(feed.Entries))
	for _, e := range feed.Entries {
		pubStr := e.Published
		if pubStr == "" {
			pubStr = e.Updated
		}
		pubUnix, ok := parseISO8601Unix(pubStr)
		if !ok {
			continue
		}
		body := strings.TrimSpace(e.Summary)
		if body == "" {
			body = strings.TrimSpace(e.Content)
		}
		text := strings.TrimSpace(e.Title)
		if body != "" {
			text = text + "\n" + body
		}
		out = append(out, RealityArtifact{
			Source:        source,
			ID:            strings.TrimSpace(e.ID),
			PublishedUnix: pubUnix,
			Content:       []byte(text),
		})
	}
	return out, nil
}

type githubCommitDTO struct {
	SHA    string `json:"sha"`
	Commit struct {
		Message string `json:"message"`
		Author  struct {
			Date string `json:"date"`
		} `json:"author"`
		Committer struct {
			Date string `json:"date"`
		} `json:"committer"`
	} `json:"commit"`
}

// ParseGitHubCommitsJSON parses public GitHub REST `/commits` JSON arrays into RealityArtifacts.
func ParseGitHubCommitsJSON(source string, jsonData []byte) ([]RealityArtifact, error) {
	var rows []githubCommitDTO
	if err := json.Unmarshal(jsonData, &rows); err != nil {
		return nil, fmt.Errorf("miner: parse github commits %q: %w", source, err)
	}
	out := make([]RealityArtifact, 0, len(rows))
	for _, r := range rows {
		dateStr := r.Commit.Committer.Date
		if dateStr == "" {
			dateStr = r.Commit.Author.Date
		}
		pubUnix, ok := parseISO8601Unix(dateStr)
		if !ok || strings.TrimSpace(r.SHA) == "" {
			continue
		}
		out = append(out, RealityArtifact{
			Source:        source,
			ID:            strings.TrimSpace(r.SHA),
			PublishedUnix: pubUnix,
			Content:       []byte(strings.TrimSpace(r.Commit.Message)),
		})
	}
	return out, nil
}

// FetchLiveAtomFeed fetches a public Atom XML feed with strict timeout and size cap.
func FetchLiveAtomFeed(ctx context.Context, source, feedURL string) ([]RealityArtifact, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "noegesis-layer1-assembler/0.5")
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("miner: fetch %s HTTP %d", feedURL, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxFeedFetchBytes))
	if err != nil {
		return nil, err
	}
	return ParseAtomFeed(source, raw)
}
