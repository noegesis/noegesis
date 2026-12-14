package node

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Exit codes for `noegesis-node compare-nodes` (T4 cross-node consistency tool).
// When multiple issues are detected simultaneously, all issues are reported and
// the exit code follows strict priority: 3 (divergence) > 5 (unreachable/invalid) > 4 (stall/lag).
const (
	CompareExitOK                   = 0 // All nodes reachable, consistent at common height, live, and within max-lag
	CompareExitUsageOrConfig        = 2 // Invalid CLI usage/flags or genesis_hash / protocol_version mismatch
	CompareExitDivergence           = 3 // Block hash or state_root mismatch at common height
	CompareExitStallOrLag           = 4 // All reachable nodes stalled during observe window, or a node lags > max-lag
	CompareExitUnreachableOrInvalid = 5 // One or more nodes unreachable, timed out, or returned invalid/incomplete response
)

// Bounded HTTP safety caps for `compare-nodes` (GET-only, zero keys).
const (
	MaxCompareRedirects           = 3
	MaxCompareStatusResponseBytes = 128 * 1024
	MaxCompareBlockResponseBytes  = 16 * 1024
	MaxCompareTotalDurationCap    = 10 * time.Minute
	MaxCompareErrorTextBytes      = 256
)

// CompareNodesConfig configures a read-only cross-node comparison run.
type CompareNodesConfig struct {
	NodeURLs         []string
	ObserveDuration  time.Duration
	MaxLag           uint64
	RequestTimeout   time.Duration
	MaxTotalDuration time.Duration
}

// NodeStatusSample holds validated fields parsed from GET /api/status.
type NodeStatusSample struct {
	URL             string `json:"url"`
	GenesisHash     string `json:"genesis_hash"`
	ProtocolVersion uint32 `json:"protocol_version"`
	Height          uint64 `json:"height"`
	TipHash         string `json:"tip_hash"`
	StateRoot       string `json:"state_root"`
}

// NodeBlockCommitment holds validated fields parsed from GET /api/block?height=<h>.
type NodeBlockCommitment struct {
	URL         string `json:"url"`
	Height      uint64 `json:"height"`
	Hash        string `json:"hash"`
	StateRoot   string `json:"state_root"`
	GenesisHash string `json:"genesis_hash"`
}

// NodeErrorReport records a per-node reachability or response validation failure.
type NodeErrorReport struct {
	URL   string `json:"url"`
	Phase string `json:"phase"`
	Error string `json:"error"`
}

// LaggingNodeReport identifies a reachable node whose final height trails the
// highest reachable node by more than MaxLag.
type LaggingNodeReport struct {
	URL           string `json:"url"`
	Height        uint64 `json:"height"`
	MaxHeight     uint64 `json:"max_height"`
	Lag           uint64 `json:"lag"`
	MaxAllowedLag uint64 `json:"max_allowed_lag"`
}

// StalledNodeReport identifies a reachable node whose height failed to advance
// while the highest reachable node advanced by >= 2 blocks, or regressed below
// its initial height during the observation window.
type StalledNodeReport struct {
	URL           string `json:"url"`
	InitialHeight uint64 `json:"initial_height"`
	FinalHeight   uint64 `json:"final_height"`
	Reason        string `json:"reason"`
}

// CompareNodesReport is the full machine-readable output of CompareNodes.
type CompareNodesReport struct {
	ExitCode                 int                   `json:"exit_code"`
	Status                   string                `json:"status"`
	GenesisHash              string                `json:"genesis_hash,omitempty"`
	ProtocolVersion          uint32                `json:"protocol_version,omitempty"`
	ConfigMismatch           string                `json:"config_mismatch,omitempty"`
	ObserveDurationMs        int64                 `json:"observe_duration_ms"`
	MaxLag                   uint64                `json:"max_lag"`
	InitialSamples           []NodeStatusSample    `json:"initial_samples,omitempty"`
	FinalSamples             []NodeStatusSample    `json:"final_samples,omitempty"`
	CommonHeight             *uint64               `json:"common_height,omitempty"`
	CommonHeightValues       []NodeBlockCommitment `json:"common_height_values,omitempty"`
	Diverged                 bool                  `json:"diverged"`
	EarliestDivergenceExact  *bool                 `json:"earliest_divergence_exact,omitempty"`
	EarliestDivergenceHeight *uint64               `json:"earliest_divergence_height,omitempty"`
	EarliestDivergenceBound  *uint64               `json:"earliest_divergence_upper_bound,omitempty"`
	EarliestDivergenceValues []NodeBlockCommitment `json:"earliest_divergence_values,omitempty"`
	Stalled                  bool                  `json:"stalled"`
	StalledNodes             []StalledNodeReport   `json:"stalled_nodes,omitempty"`
	LaggingNodes             []LaggingNodeReport   `json:"lagging_nodes,omitempty"`
	UnreachableOrInvalid     []NodeErrorReport     `json:"unreachable_or_invalid,omitempty"`
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// sanitizeCompareText escapes ASCII/Unicode control characters (including ESC,
// CR, LF, TAB, and Unicode line/paragraph separators) and truncates the result
// to at most maxBytes UTF-8 bytes so untrusted remote error bodies cannot clear
// the terminal or forge report lines.
func sanitizeCompareText(s string, maxBytes int) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			fmt.Fprintf(&b, `\x%02x`, r)
		case r == '\u2028' || r == '\u2029':
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	out := b.String()
	if maxBytes <= 0 || len(out) <= maxBytes {
		return out
	}
	if maxBytes <= 3 {
		return out[:maxBytes]
	}
	// Truncate cleanly on a UTF-8 rune boundary leaving room for "...".
	limit := maxBytes - 3
	cut := 0
	for idx := range out {
		if idx > limit {
			break
		}
		cut = idx
	}
	return out[:cut] + "..."
}

// redactURLForError strips any embedded userinfo (user:pass@) from a raw URL
// string before formatting it in an error message so credentials are never
// leaked even when url.Parse fails.
func redactURLForError(raw string) string {
	s := strings.TrimSpace(raw)
	prefix := ""
	rest := s
	if idx := strings.Index(s, "://"); idx >= 0 {
		prefix = s[:idx+3]
		rest = s[idx+3:]
	}
	// Authority ends at the first '/', '?', or '#'.
	authEnd := len(rest)
	for _, sep := range []string{"/", "?", "#"} {
		if i := strings.Index(rest, sep); i >= 0 && i < authEnd {
			authEnd = i
		}
	}
	auth := rest[:authEnd]
	tail := rest[authEnd:]
	if at := strings.LastIndex(auth, "@"); at >= 0 {
		auth = "<redacted>@" + auth[at+1:]
	}
	return sanitizeCompareText(prefix+auth+tail, MaxCompareErrorTextBytes)
}

// EffectiveCompareTotalDuration computes the effective total timeout cap for a
// compare-nodes run, clamping to MaxCompareTotalDurationCap (10m).
func EffectiveCompareTotalDuration(observe, maxTotal time.Duration) time.Duration {
	totalTimeout := maxTotal
	if totalTimeout <= 0 {
		totalTimeout = observe + 30*time.Second
		if totalTimeout < 60*time.Second {
			totalTimeout = 60 * time.Second
		}
	}
	if totalTimeout > MaxCompareTotalDurationCap {
		totalTimeout = MaxCompareTotalDurationCap
	}
	return totalTimeout
}

// NormalizeCompareNodeURL validates and normalizes a node base URL.
// Embedded credentials (http://user:pass@host) are rejected without leaking
// the password in any error message.
func NormalizeCompareNodeURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("empty node URL")
	}
	safeRaw := redactURLForError(s)
	u, err := url.Parse(s)
	if err != nil {
		// Unwrap *url.Error so Go's stdlib never re-embeds the raw URL with credentials.
		var ue *url.Error
		if errors.As(err, &ue) && ue.Err != nil {
			return "", fmt.Errorf("invalid URL %q: %s", safeRaw, sanitizeCompareText(ue.Err.Error(), MaxCompareErrorTextBytes))
		}
		return "", fmt.Errorf("invalid URL %q: malformed URL", safeRaw)
	}
	if u.User != nil {
		return "", fmt.Errorf("invalid URL %q: embedded credentials (userinfo) are not allowed", safeRaw)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("invalid URL %q: scheme must be http or https", safeRaw)
	}
	if u.Host == "" {
		return "", fmt.Errorf("invalid URL %q: missing host", safeRaw)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("invalid URL %q: base node URL must not include query or fragment", safeRaw)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	return u.String(), nil
}

func newCompareHTTPClient() *http.Client {
	return &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= MaxCompareRedirects {
				return fmt.Errorf("exceeded maximum redirects (%d)", MaxCompareRedirects)
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("disallowed redirect scheme %q", req.URL.Scheme)
			}
			return nil
		},
	}
}

func fetchCompareJSON(ctx context.Context, client *http.Client, reqTimeout time.Duration, endpoint string, maxBytes int64) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, reqTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("response body exceeded limit (%d bytes)", maxBytes)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, sanitizeCompareText(strings.TrimSpace(string(body)), MaxCompareErrorTextBytes))
	}
	return body, nil
}

func fetchNodeStatusSample(ctx context.Context, client *http.Client, reqTimeout time.Duration, baseURL string) (NodeStatusSample, error) {
	body, err := fetchCompareJSON(ctx, client, reqTimeout, baseURL+"/api/status", MaxCompareStatusResponseBytes)
	if err != nil {
		return NodeStatusSample{}, err
	}
	var raw struct {
		GenesisHash     string  `json:"genesis_hash"`
		ProtocolVersion *uint32 `json:"protocol_version"`
		Height          *uint64 `json:"height"`
		TipHash         string  `json:"tip_hash"`
		StateRoot       string  `json:"state_root"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return NodeStatusSample{}, fmt.Errorf("invalid /api/status JSON: %w", err)
	}
	if !isHex64(raw.GenesisHash) {
		return NodeStatusSample{}, fmt.Errorf("missing or invalid genesis_hash in /api/status")
	}
	if raw.ProtocolVersion == nil || *raw.ProtocolVersion == 0 {
		return NodeStatusSample{}, fmt.Errorf("missing or invalid protocol_version in /api/status")
	}
	if raw.Height == nil {
		return NodeStatusSample{}, fmt.Errorf("missing height in /api/status")
	}
	if !isHex64(raw.TipHash) {
		return NodeStatusSample{}, fmt.Errorf("missing or invalid tip_hash in /api/status")
	}
	if !isHex64(raw.StateRoot) {
		return NodeStatusSample{}, fmt.Errorf("missing or invalid state_root in /api/status")
	}
	return NodeStatusSample{
		URL:             baseURL,
		GenesisHash:     strings.ToLower(raw.GenesisHash),
		ProtocolVersion: *raw.ProtocolVersion,
		Height:          *raw.Height,
		TipHash:         strings.ToLower(raw.TipHash),
		StateRoot:       strings.ToLower(raw.StateRoot),
	}, nil
}

func fetchNodeBlockCommitment(ctx context.Context, client *http.Client, reqTimeout time.Duration, baseURL string, height uint64) (NodeBlockCommitment, error) {
	endpoint := fmt.Sprintf("%s/api/block?height=%d", baseURL, height)
	body, err := fetchCompareJSON(ctx, client, reqTimeout, endpoint, MaxCompareBlockResponseBytes)
	if err != nil {
		return NodeBlockCommitment{}, err
	}
	var raw struct {
		Height      *uint64 `json:"height"`
		Hash        string  `json:"hash"`
		StateRoot   string  `json:"state_root"`
		GenesisHash string  `json:"genesis_hash"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return NodeBlockCommitment{}, fmt.Errorf("invalid /api/block JSON: %w", err)
	}
	if raw.Height == nil || *raw.Height != height {
		return NodeBlockCommitment{}, fmt.Errorf("missing or mismatched height in /api/block (want %d)", height)
	}
	if !isHex64(raw.Hash) {
		return NodeBlockCommitment{}, fmt.Errorf("missing or invalid hash in /api/block")
	}
	if !isHex64(raw.StateRoot) {
		return NodeBlockCommitment{}, fmt.Errorf("missing or invalid state_root in /api/block")
	}
	if !isHex64(raw.GenesisHash) {
		return NodeBlockCommitment{}, fmt.Errorf("missing or invalid genesis_hash in /api/block")
	}
	return NodeBlockCommitment{
		URL:         baseURL,
		Height:      *raw.Height,
		Hash:        strings.ToLower(raw.Hash),
		StateRoot:   strings.ToLower(raw.StateRoot),
		GenesisHash: strings.ToLower(raw.GenesisHash),
	}, nil
}

func checkConfigAgreement(samples []NodeStatusSample) (genesisHash string, protoVer uint32, mismatch string) {
	if len(samples) == 0 {
		return "", 0, ""
	}
	genesisHash = samples[0].GenesisHash
	protoVer = samples[0].ProtocolVersion
	var diffs []string
	for _, s := range samples[1:] {
		if s.GenesisHash != genesisHash {
			diffs = append(diffs, fmt.Sprintf("genesis_hash mismatch: %s has %s, %s has %s", samples[0].URL, genesisHash, s.URL, s.GenesisHash))
		}
		if s.ProtocolVersion != protoVer {
			diffs = append(diffs, fmt.Sprintf("protocol_version mismatch: %s has v%d, %s has v%d", samples[0].URL, protoVer, s.URL, s.ProtocolVersion))
		}
	}
	if len(diffs) > 0 {
		return "", 0, strings.Join(diffs, "; ")
	}
	return genesisHash, protoVer, ""
}

func commitmentsDiverge(vals []NodeBlockCommitment) bool {
	if len(vals) < 2 {
		return false
	}
	ref := vals[0]
	for _, v := range vals[1:] {
		if v.Hash != ref.Hash || v.StateRoot != ref.StateRoot {
			return true
		}
	}
	return false
}

// CompareNodes probes all configured nodes via GET-only HTTP endpoints, verifies
// genesis_hash and protocol_version agreement, observes height progress and lag
// over ObserveDuration, and compares full block hash and state_root at the
// common height (binary-searching for the earliest divergence height on mismatch).
func CompareNodes(ctx context.Context, cfg CompareNodesConfig) (*CompareNodesReport, int) {
	if len(cfg.NodeURLs) < 2 {
		rep := &CompareNodesReport{
			ExitCode:       CompareExitUsageOrConfig,
			Status:         "usage_or_config_error",
			ConfigMismatch: "at least 2 node URLs are required",
		}
		return rep, CompareExitUsageOrConfig
	}
	urls := make([]string, 0, len(cfg.NodeURLs))
	seenURLs := make(map[string]struct{}, len(cfg.NodeURLs))
	for _, raw := range cfg.NodeURLs {
		norm, err := NormalizeCompareNodeURL(raw)
		if err != nil {
			rep := &CompareNodesReport{
				ExitCode:       CompareExitUsageOrConfig,
				Status:         "usage_or_config_error",
				ConfigMismatch: err.Error(),
			}
			return rep, CompareExitUsageOrConfig
		}
		if _, dup := seenURLs[norm]; dup {
			rep := &CompareNodesReport{
				ExitCode:       CompareExitUsageOrConfig,
				Status:         "usage_or_config_error",
				ConfigMismatch: fmt.Sprintf("duplicate node URL %q", norm),
			}
			return rep, CompareExitUsageOrConfig
		}
		seenURLs[norm] = struct{}{}
		urls = append(urls, norm)
	}
	if cfg.ObserveDuration <= 0 {
		rep := &CompareNodesReport{
			ExitCode:       CompareExitUsageOrConfig,
			Status:         "usage_or_config_error",
			ConfigMismatch: "observe duration must be > 0",
		}
		return rep, CompareExitUsageOrConfig
	}
	if cfg.RequestTimeout <= 0 {
		rep := &CompareNodesReport{
			ExitCode:       CompareExitUsageOrConfig,
			Status:         "usage_or_config_error",
			ConfigMismatch: "request timeout must be > 0",
		}
		return rep, CompareExitUsageOrConfig
	}
	if cfg.MaxTotalDuration < 0 {
		rep := &CompareNodesReport{
			ExitCode:       CompareExitUsageOrConfig,
			Status:         "usage_or_config_error",
			ConfigMismatch: "max-total duration must be >= 0",
		}
		return rep, CompareExitUsageOrConfig
	}
	totalTimeout := EffectiveCompareTotalDuration(cfg.ObserveDuration, cfg.MaxTotalDuration)
	if cfg.ObserveDuration >= totalTimeout {
		rep := &CompareNodesReport{
			ExitCode: CompareExitUsageOrConfig,
			Status:   "usage_or_config_error",
			ConfigMismatch: fmt.Sprintf("observe duration (%s) must be strictly less than effective max-total duration (%s; cap %s)",
				cfg.ObserveDuration, totalTimeout, MaxCompareTotalDurationCap),
		}
		return rep, CompareExitUsageOrConfig
	}

	totalCtx, cancel := context.WithTimeout(ctx, totalTimeout)
	defer cancel()

	client := newCompareHTTPClient()
	defer client.CloseIdleConnections()
	report := &CompareNodesReport{
		ObserveDurationMs: cfg.ObserveDuration.Milliseconds(),
		MaxLag:            cfg.MaxLag,
	}

	probeAllStatuses := func(phase string) ([]NodeStatusSample, map[string]NodeStatusSample, []NodeErrorReport) {
		samples := make([]NodeStatusSample, len(urls))
		okFlags := make([]bool, len(urls))
		errs := make([]error, len(urls))
		var wg sync.WaitGroup
		for i, u := range urls {
			wg.Add(1)
			go func(idx int, target string) {
				defer wg.Done()
				s, err := fetchNodeStatusSample(totalCtx, client, cfg.RequestTimeout, target)
				if err != nil {
					errs[idx] = err
					return
				}
				samples[idx] = s
				okFlags[idx] = true
			}(i, u)
		}
		wg.Wait()

		var valid []NodeStatusSample
		byURL := make(map[string]NodeStatusSample, len(urls))
		var errReports []NodeErrorReport
		for i, u := range urls {
			if okFlags[i] {
				valid = append(valid, samples[i])
				byURL[u] = samples[i]
			} else {
				errReports = append(errReports, NodeErrorReport{
					URL:   u,
					Phase: phase,
					Error: errs[i].Error(),
				})
			}
		}
		return valid, byURL, errReports
	}

	// Step 1: Initial /api/status probe + strict genesis_hash / protocol_version gate.
	initSamples, initByURL, initErrs := probeAllStatuses("initial_status")
	report.InitialSamples = initSamples
	report.UnreachableOrInvalid = append(report.UnreachableOrInvalid, initErrs...)

	genHash, protoVer, cfgMismatch := checkConfigAgreement(initSamples)
	if cfgMismatch != "" {
		report.ConfigMismatch = cfgMismatch
		report.ExitCode = CompareExitUsageOrConfig
		report.Status = "usage_or_config_error"
		return report, CompareExitUsageOrConfig
	}
	report.GenesisHash = genHash
	report.ProtocolVersion = protoVer

	if len(initSamples) == 0 {
		report.ExitCode = CompareExitUnreachableOrInvalid
		report.Status = "unreachable_or_invalid"
		return report, CompareExitUnreachableOrInvalid
	}

	// Step 2: Observe height progress and lag over ObserveDuration.
	timer := time.NewTimer(cfg.ObserveDuration)
	select {
	case <-timer.C:
	case <-totalCtx.Done():
		timer.Stop()
		report.UnreachableOrInvalid = append(report.UnreachableOrInvalid, NodeErrorReport{
			URL:   "*",
			Phase: "observe",
			Error: fmt.Sprintf("total comparison timeout exceeded: %v", totalCtx.Err()),
		})
	}

	finalSamples, _, finalErrs := probeAllStatuses("final_status")
	report.FinalSamples = finalSamples
	report.UnreachableOrInvalid = append(report.UnreachableOrInvalid, finalErrs...)

	// Re-check config agreement on final samples (catches a node restarting onto another chain mid-observe).
	if len(finalSamples) > 0 {
		fGen, fProto, fMismatch := checkConfigAgreement(finalSamples)
		if fMismatch != "" {
			report.ConfigMismatch = fMismatch
			report.ExitCode = CompareExitUsageOrConfig
			report.Status = "usage_or_config_error"
			return report, CompareExitUsageOrConfig
		}
		if report.GenesisHash != "" && (fGen != report.GenesisHash || fProto != report.ProtocolVersion) {
			report.ConfigMismatch = fmt.Sprintf("node configuration changed during observation: genesis %s->%s, protocol v%d->v%d",
				report.GenesisHash, fGen, report.ProtocolVersion, fProto)
			report.ExitCode = CompareExitUsageOrConfig
			report.Status = "usage_or_config_error"
			return report, CompareExitUsageOrConfig
		}
		if report.GenesisHash == "" {
			report.GenesisHash = fGen
			report.ProtocolVersion = fProto
		}
	}

	// Check stall (chain-wide and per-node) & height regression across observed nodes.
	var maxInitH uint64
	if len(initSamples) > 0 {
		maxInitH = initSamples[0].Height
		for _, is := range initSamples[1:] {
			if is.Height > maxInitH {
				maxInitH = is.Height
			}
		}
	}
	var maxFinalH uint64
	if len(finalSamples) > 0 {
		maxFinalH = finalSamples[0].Height
		for _, fs := range finalSamples[1:] {
			if fs.Height > maxFinalH {
				maxFinalH = fs.Height
			}
		}
	}
	var maxHeightDelta uint64
	if len(initSamples) > 0 && len(finalSamples) > 0 && maxFinalH > maxInitH {
		maxHeightDelta = maxFinalH - maxInitH
	}

	bothCount := 0
	anyAdvanced := false
	for _, fs := range finalSamples {
		if is, ok := initByURL[fs.URL]; ok {
			bothCount++
			if fs.Height > is.Height {
				anyAdvanced = true
			} else if fs.Height < is.Height {
				report.StalledNodes = append(report.StalledNodes, StalledNodeReport{
					URL:           fs.URL,
					InitialHeight: is.Height,
					FinalHeight:   fs.Height,
					Reason:        fmt.Sprintf("height regressed from %d to %d during observation", is.Height, fs.Height),
				})
			} else if maxHeightDelta >= 2 {
				report.StalledNodes = append(report.StalledNodes, StalledNodeReport{
					URL:           fs.URL,
					InitialHeight: is.Height,
					FinalHeight:   fs.Height,
					Reason: fmt.Sprintf("height unchanged at %d while highest reachable node advanced by %d blocks (%d -> %d)",
						fs.Height, maxHeightDelta, maxInitH, maxFinalH),
				})
			}
		}
	}
	if bothCount > 0 && !anyAdvanced {
		report.Stalled = true
	}

	// Check lag across final reachable nodes.
	if len(finalSamples) >= 2 {
		for _, fs := range finalSamples {
			lag := maxFinalH - fs.Height
			if lag > cfg.MaxLag {
				report.LaggingNodes = append(report.LaggingNodes, LaggingNodeReport{
					URL:           fs.URL,
					Height:        fs.Height,
					MaxHeight:     maxFinalH,
					Lag:           lag,
					MaxAllowedLag: cfg.MaxLag,
				})
			}
		}
	}

	// Step 3: Compare full block hash & state_root at common height across reachable nodes.
	comparePool := finalSamples
	if len(comparePool) < 2 {
		comparePool = initSamples
	}
	if len(comparePool) >= 2 {
		commonH := comparePool[0].Height
		for _, s := range comparePool[1:] {
			if s.Height < commonH {
				commonH = s.Height
			}
		}
		hCopy := commonH
		report.CommonHeight = &hCopy

		fetchAtHeight := func(targetURLs []string, h uint64, phase string) ([]NodeBlockCommitment, []NodeErrorReport) {
			vals := make([]NodeBlockCommitment, len(targetURLs))
			okFlags := make([]bool, len(targetURLs))
			errs := make([]error, len(targetURLs))
			var wg sync.WaitGroup
			for i, u := range targetURLs {
				wg.Add(1)
				go func(idx int, target string) {
					defer wg.Done()
					c, err := fetchNodeBlockCommitment(totalCtx, client, cfg.RequestTimeout, target, h)
					if err != nil {
						errs[idx] = err
						return
					}
					if report.GenesisHash != "" && c.GenesisHash != report.GenesisHash {
						errs[idx] = fmt.Errorf("block genesis_hash %s != status genesis_hash %s", c.GenesisHash, report.GenesisHash)
						return
					}
					vals[idx] = c
					okFlags[idx] = true
				}(i, u)
			}
			wg.Wait()

			var valid []NodeBlockCommitment
			var errReports []NodeErrorReport
			for i, u := range targetURLs {
				if okFlags[i] {
					valid = append(valid, vals[i])
				} else {
					errReports = append(errReports, NodeErrorReport{
						URL:   u,
						Phase: phase,
						Error: errs[i].Error(),
					})
				}
			}
			return valid, errReports
		}

		poolURLs := make([]string, len(comparePool))
		for i, s := range comparePool {
			poolURLs[i] = s.URL
		}

		commonVals, commonErrs := fetchAtHeight(poolURLs, commonH, fmt.Sprintf("block_height_%d", commonH))
		report.CommonHeightValues = commonVals
		report.UnreachableOrInvalid = append(report.UnreachableOrInvalid, commonErrs...)

		if commitmentsDiverge(commonVals) {
			report.Diverged = true
			boundH := commonH
			boundVals := commonVals
			exact := true

			// Binary-search [0, commonH] for the earliest height where reachable nodes diverge.
			divURLs := make([]string, len(commonVals))
			for i, v := range commonVals {
				divURLs[i] = v.URL
			}
			lo, hi := uint64(0), commonH
			for lo < hi {
				mid := lo + (hi-lo)/2
				midVals, midErrs := fetchAtHeight(divURLs, mid, fmt.Sprintf("bisect_height_%d", mid))
				report.UnreachableOrInvalid = append(report.UnreachableOrInvalid, midErrs...)
				if len(midErrs) > 0 || len(midVals) < len(divURLs) {
					// One or more participating nodes failed at mid; stop bisecting
					// so a missing diverging node cannot falsely advance lo past its fork.
					exact = false
					break
				}
				if commitmentsDiverge(midVals) {
					boundH = mid
					boundVals = midVals
					hi = mid
				} else {
					lo = mid + 1
				}
			}
			exactCopy := exact
			report.EarliestDivergenceExact = &exactCopy
			report.EarliestDivergenceValues = boundVals
			if exact {
				ehCopy := boundH
				report.EarliestDivergenceHeight = &ehCopy
			} else {
				ubCopy := boundH
				report.EarliestDivergenceBound = &ubCopy
			}
		}
	}

	// Step 4: Exit code priority: 3 (divergence) > 5 (unreachable/invalid) > 4 (stall/lag) > 0 (ok).
	switch {
	case report.Diverged:
		report.ExitCode = CompareExitDivergence
		report.Status = "diverged"
	case len(report.UnreachableOrInvalid) > 0:
		report.ExitCode = CompareExitUnreachableOrInvalid
		report.Status = "unreachable_or_invalid"
	case report.Stalled || len(report.StalledNodes) > 0 || len(report.LaggingNodes) > 0:
		report.ExitCode = CompareExitStallOrLag
		report.Status = "stalled_or_lagging"
	default:
		report.ExitCode = CompareExitOK
		report.Status = "ok"
	}
	return report, report.ExitCode
}

// FormatCompareReport formats a human-readable summary listing ALL detected
// issues (even when multiple failure classes occur simultaneously). All
// untrusted text fields are escaped and length-bounded before printing.
func FormatCompareReport(r *CompareNodesReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Compare Status : %s (exit=%d)\n", r.Status, r.ExitCode)
	if r.GenesisHash != "" {
		fmt.Fprintf(&b, "Genesis / Proto: %s (protocol v%d)\n", r.GenesisHash, r.ProtocolVersion)
	}
	if r.ConfigMismatch != "" {
		fmt.Fprintf(&b, "CONFIG ERROR   : %s\n", sanitizeCompareText(r.ConfigMismatch, MaxCompareErrorTextBytes))
	}
	if r.CommonHeight != nil {
		fmt.Fprintf(&b, "Common Height  : %d\n", *r.CommonHeight)
	}
	if r.Diverged {
		if r.EarliestDivergenceHeight != nil {
			fmt.Fprintf(&b, "DIVERGENCE     : earliest divergence at height %d\n", *r.EarliestDivergenceHeight)
			for _, v := range r.EarliestDivergenceValues {
				fmt.Fprintf(&b, "  - %s | height=%d hash=%s state_root=%s\n",
					sanitizeCompareText(v.URL, MaxCompareErrorTextBytes), v.Height, v.Hash, v.StateRoot)
			}
		} else if r.EarliestDivergenceBound != nil {
			fmt.Fprintf(&b, "DIVERGENCE     : earliest divergence height undetermined (at most height %d)\n", *r.EarliestDivergenceBound)
			for _, v := range r.EarliestDivergenceValues {
				fmt.Fprintf(&b, "  - %s | height=%d hash=%s state_root=%s\n",
					sanitizeCompareText(v.URL, MaxCompareErrorTextBytes), v.Height, v.Hash, v.StateRoot)
			}
		} else {
			fmt.Fprintf(&b, "DIVERGENCE     : mismatch at common height\n")
		}
	} else if len(r.CommonHeightValues) >= 2 {
		ref := r.CommonHeightValues[0]
		fmt.Fprintf(&b, "Agreement      : %d nodes match at height %d (hash=%s state_root=%s)\n",
			len(r.CommonHeightValues), ref.Height, ref.Hash, ref.StateRoot)
	}
	if len(r.UnreachableOrInvalid) > 0 {
		fmt.Fprintf(&b, "UNREACHABLE/INVALID (%d):\n", len(r.UnreachableOrInvalid))
		for _, e := range r.UnreachableOrInvalid {
			fmt.Fprintf(&b, "  - %s [%s]: %s\n",
				sanitizeCompareText(e.URL, MaxCompareErrorTextBytes),
				sanitizeCompareText(e.Phase, 64),
				sanitizeCompareText(e.Error, MaxCompareErrorTextBytes))
		}
	}
	if r.Stalled {
		fmt.Fprintf(&b, "STALLED        : no reachable node advanced in height during %dms observation window\n", r.ObserveDurationMs)
	}
	if len(r.StalledNodes) > 0 {
		fmt.Fprintf(&b, "STALLED NODES (%d):\n", len(r.StalledNodes))
		for _, sn := range r.StalledNodes {
			fmt.Fprintf(&b, "  - %s: initial_height=%d final_height=%d (%s)\n",
				sanitizeCompareText(sn.URL, MaxCompareErrorTextBytes),
				sn.InitialHeight, sn.FinalHeight,
				sanitizeCompareText(sn.Reason, MaxCompareErrorTextBytes))
		}
	}
	if len(r.LaggingNodes) > 0 {
		fmt.Fprintf(&b, "LAGGING (%d):\n", len(r.LaggingNodes))
		for _, l := range r.LaggingNodes {
			fmt.Fprintf(&b, "  - %s: height=%d (max=%d, lag=%d > allowed=%d)\n",
				sanitizeCompareText(l.URL, MaxCompareErrorTextBytes), l.Height, l.MaxHeight, l.Lag, l.MaxAllowedLag)
		}
	}
	return b.String()
}
