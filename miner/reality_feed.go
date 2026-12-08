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
)

var (
	ErrInsufficientSources   = errors.New("miner: layer 1 reality bundle requires more distinct post-cutoff sources")
	ErrInsufficientReality   = errors.New("miner: insufficient post-cutoff reality bytes after filtering and source caps")
	ErrInvalidRealityPolicy  = errors.New("miner: invalid layer 1 reality assembly policy")
	ErrRealityBundleMismatch = errors.New("miner: layer 1 reality bundle failed canonical verification")
)

// RealityArtifact represents a single public post-cutoff world artifact
// (e.g. a newly published arXiv paper abstract, merged open-source commit, or RFC).
type RealityArtifact struct {
	Source        string
	ID            string
	PublishedUnix int64
	Content       []byte
}

// RealityPolicy defines deterministic consensus rules preventing single-source
// post-cutoff reality poisoning (WHITEPAPER.md Section 7.1 Open Problem #1).
type RealityPolicy struct {
	CutoffUnix          int64 // H_commit timestamp: artifacts with PublishedUnix <= CutoffUnix are strictly rejected
	WindowEndUnix       int64 // Optional H_exam upper bound (0 = unbounded)
	MinDistinctSources  int   // Minimum independent sources required (default 2)
	MaxSourceShareBps   int   // Max share any single source may contribute in bps (default 4000 = 40%)
	MaxBytesPerArtifact int   // Max bytes admitted from any single artifact (default 1024)
	MinArtifactBytes    int   // Minimum bytes for non-trivial content (default 32)
	TargetFullBytes     int   // Target full exam length in bytes
	TargetCanaryBytes   int   // Target canary exam length in bytes
}

// DefaultRealityPolicy returns hardened anti-poisoning defaults requiring at
// least 2 independent sources and capping any single source at 40% of the exam.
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
	pre := make([]preItem, 0, len(artifacts))
	for _, a := range artifacts {
		src := strings.ToLower(strings.TrimSpace(a.Source))
		id := strings.TrimSpace(a.ID)
		if src == "" || id == "" {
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

		rk := ncrypto.DomainHash(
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
	examRoot := ncrypto.DomainHash(DomainLayer1ExamRoot, parts...)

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
// timestamps, per-source anti-poisoning share limits, and canonical ExamRoot.
func VerifyRealityBundle(b *RealityBundle, policy RealityPolicy) error {
	if b == nil || b.FullExam == nil || b.CanaryExam == nil {
		return ErrRealityBundleMismatch
	}
	maxPerSource := (policy.TargetFullBytes * policy.MaxSourceShareBps) / 10_000
	counts := make(map[string]int)
	total := 0
	for _, s := range b.Selected {
		if s.PublishedUnix <= b.CutoffUnix {
			return fmt.Errorf("%w: artifact %s/%s predates cutoff %d", ErrRealityBundleMismatch, s.Source, s.ID, b.CutoffUnix)
		}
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
	if want := ncrypto.DomainHash(DomainLayer1ExamRoot, parts...); want != b.ExamRoot {
		return fmt.Errorf("%w: exam root mismatch", ErrRealityBundleMismatch)
	}
	return nil
}

// VerifyRealityBundleIntegrity performs zero-trust self-consistency verification
// on a RealityBundle received over P2P or loaded from disk:
//  1. Enforces Arrow-of-Time (PublishedUnix > CutoffUnix) on every selected artifact.
//  2. Verifies admitted byte totals and SourceBytes map match Selected provenance.
//  3. Re-derives CanaryExam and FullExam from RawBytes + FutureBlockHash via
//     BuildPostCutoffExam to guarantee tokens cannot be decoupled from RawBytes.
//  4. Verifies CanaryRoot and canonical ExamRoot bit-for-bit.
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
	total := 0
	for _, s := range b.Selected {
		if strings.TrimSpace(s.Source) == "" || strings.TrimSpace(s.ID) == "" || s.AdmittedBytes <= 0 {
			return fmt.Errorf("%w: invalid selected artifact metadata", ErrRealityBundleMismatch)
		}
		if s.PublishedUnix <= b.CutoffUnix {
			return fmt.Errorf("%w: artifact %s/%s predates cutoff %d", ErrRealityBundleMismatch, s.Source, s.ID, b.CutoffUnix)
		}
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
	if want := ncrypto.DomainHash(DomainLayer1ExamRoot, parts...); want != b.ExamRoot {
		return fmt.Errorf("%w: exam root mismatch", ErrRealityBundleMismatch)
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
