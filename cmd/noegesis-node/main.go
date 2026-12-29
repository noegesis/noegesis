package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/node"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
)

func isLikelyRawHexSeed(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func loadKeyFromFlagOrStdin(keyPath string, stdin io.Reader, envVarHint string) (*ncrypto.KeyPair, error) {
	keyPath = strings.TrimSpace(keyPath)
	if keyPath == "-" {
		raw, err := io.ReadAll(io.LimitReader(stdin, 64*1024))
		if err != nil {
			return nil, fmt.Errorf("read key from stdin: %w", err)
		}
		return node.ValidatorKeyFromBytes(raw, "stdin")
	}
	if isLikelyRawHexSeed(keyPath) {
		if _, err := os.Stat(keyPath); os.IsNotExist(err) {
			return nil, fmt.Errorf("refusing inline 64-hex private seed on the command line (leaks into shell history and ps); pass a 0600 wallet.json path, '-' to read from stdin, or set %s", envVarHint)
		}
	}
	return node.ValidatorKeyFromFile(keyPath)
}

func runCheckUpdate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check-update", flag.ContinueOnError)
	fs.SetOutput(stderr)
	manifestSrc := fs.String("manifest", "", "Path or https:// URL to ML-DSA-65 signed release manifest JSON")
	trustedCSV := fs.String("trusted-signer", "", "Comma-separated Bech32m checksummed noe1... trusted maintainer address(es)")
	verifyFile := fs.String("verify-file", "", "Optional local downloaded binary path to verify against signed sha256sums")
	artifactName := fs.String("artifact", "", "Artifact key inside sha256sums (defaults to basename of -verify-file)")
	jsonOut := fs.Bool("json", false, "Emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *manifestSrc == "" || *trustedCSV == "" {
		fmt.Fprintln(stderr, "usage: noegesis-node check-update -manifest <path-or-url> -trusted-signer <noe1...> [-verify-file <binary>]")
		return 2
	}

	var trusted []ncrypto.Address
	for _, raw := range strings.Split(*trustedCSV, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		addr, err := ncrypto.ParseAddress(raw)
		if err != nil {
			fmt.Fprintf(stderr, "invalid trusted-signer address %q (expected Bech32m checksummed noe1...): %v\n", raw, err)
			return 2
		}
		trusted = append(trusted, addr)
	}

	manifest, err := node.LoadReleaseManifest(*manifestSrc)
	if err != nil {
		fmt.Fprintf(stderr, "check-update error: %v\n", err)
		return 1
	}
	report, err := node.CheckUpdate(p2p.CurrentProtocolVersion, p2p.CurrentClientVersion, manifest, trusted)
	if err != nil {
		fmt.Fprintf(stderr, "SECURITY VERIFICATION FAILED: %v\n", err)
		return 1
	}

	if *verifyFile != "" {
		key := *artifactName
		if key == "" {
			key = filepath.Base(*verifyFile)
		}
		expected, ok := manifest.SHA256Sums[key]
		if !ok {
			fmt.Fprintf(stderr, "SECURITY VERIFICATION FAILED: artifact %q not listed in signed sha256sums\n", key)
			return 1
		}
		if err := node.VerifyBinarySHA256(*verifyFile, expected); err != nil {
			fmt.Fprintf(stderr, "SECURITY VERIFICATION FAILED: %v\n", err)
			return 1
		}
	}

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
		return 0
	}

	fmt.Fprintf(stdout, "Signature : VERIFIED (FIPS 204 ML-DSA-65 | signer=%s)\n", report.SignerAddress)
	fmt.Fprintf(stdout, "Status    : %s\n", report.Status)
	fmt.Fprintf(stdout, "Local     : %s (protocol v%d)\n", report.LocalClient, report.LocalProtocol)
	fmt.Fprintf(stdout, "Latest    : v%s (protocol v%d, min_peer=v%d, network=%s)\n",
		report.LatestVersion, report.LatestProtocol, report.MinPeerVersion, report.NetworkID)
	if report.ReleaseURL != "" {
		fmt.Fprintf(stdout, "Release   : %s\n", report.ReleaseURL)
	}
	if *verifyFile != "" {
		fmt.Fprintf(stdout, "Binary    : SHA-256 VERIFIED (%s)\n", *verifyFile)
	}
	fmt.Fprintln(stdout, "Note      : Read-only verification complete. Noegesis never auto-executes remote code.")
	return 0
}

func runValidatorPubKey(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validator-pubkey", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyFile := fs.String("validator-key", "", "Path to local validator key JSON (wallet.json/seed file), or '-' to read from stdin (env: NOEGESIS_VALIDATOR_KEY_FILE)")
	seed := fs.String("validator-seed", "", "Insecure demo seed label (avoid for real keys — leaks to shell history/ps; prefer -validator-key or NOEGESIS_VALIDATOR_SEED)")
	powerNOE := fs.Uint64("power-noe", 100, "Validator voting power in whole NOE (default 100)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	resolvedKeyFile := strings.TrimSpace(*keyFile)
	if resolvedKeyFile == "" && strings.TrimSpace(*seed) == "" {
		resolvedKeyFile = strings.TrimSpace(os.Getenv("NOEGESIS_VALIDATOR_KEY_FILE"))
	}
	resolvedSeed := strings.TrimSpace(*seed)
	if resolvedSeed != "" {
		fmt.Fprintln(stderr, "[SECURITY WARNING] Passing -validator-seed on the command line exposes secrets in shell history and process lists (ps). Use -validator-key <wallet.json>, -validator-key - (stdin), or NOEGESIS_VALIDATOR_SEED instead.")
	} else if resolvedKeyFile == "" {
		resolvedSeed = strings.TrimSpace(os.Getenv("NOEGESIS_VALIDATOR_SEED"))
	}

	var kp *ncrypto.KeyPair
	var err error
	if resolvedKeyFile != "" {
		kp, err = loadKeyFromFlagOrStdin(resolvedKeyFile, stdin, "NOEGESIS_VALIDATOR_KEY_FILE")
	} else if resolvedSeed != "" {
		kp, err = node.ValidatorKeyFromSeed(resolvedSeed)
	} else {
		fmt.Fprintln(stderr, "usage: noegesis-node validator-pubkey (-validator-key <wallet.json|-> | NOEGESIS_VALIDATOR_KEY_FILE) [-power-noe 100]")
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "validator-pubkey error: %v\n", err)
		return 1
	}
	entry := node.FormatValidatorPubEntry(kp, (*powerNOE)*protocol.NoetsPerNOE)
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(entry)
	fmt.Fprintln(stderr, "# Next steps for this public-only validator descriptor:")
	fmt.Fprintln(stderr, "# For Wire v11 use gentx to sign an entry. A public descriptor alone cannot join the genesis committee.")
	fmt.Fprintln(stderr, "#   - Joining an existing network permissionlessly: you do NOT need bft-committee.json — acquire >=100 NOE and run 'noegesis-wallet stake -wallet <your-wallet.json> -amount 100 -node http://127.0.0.1:8090'.")
	return 0
}

func runSignRelease(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sign-release", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyFile := fs.String("key", "", "Path to maintainer ML-DSA-65 wallet.json/key file, or '-' to read from stdin (env: NOEGESIS_SIGNING_KEY_FILE; inline hex seeds are rejected)")
	version := fs.String("version", "", "Release semver string without leading 'v' (e.g. 0.9.1)")
	protoVer := fs.Uint("protocol", uint(p2p.CurrentProtocolVersion), "P2P wire protocol version")
	minPeer := fs.Uint("min-peer", uint(p2p.DefaultMinPeerVersion), "Minimum compatible peer protocol version")
	networkID := fs.String("network-id", "noegesis-testnet-1", "Target network ID")
	releaseURL := fs.String("release-url", "", "Public release URL (e.g. https://github.com/noegesis/noegesis/releases/tag/v0.9.1)")
	sumsFile := fs.String("sha256sums", "", "Path to SHA256SUMS.txt listing '<64-hex>  <filename>' entries")
	notes := fs.String("notes", "", "Short release summary")
	outPath := fs.String("out", "", "Output path for signed JSON manifest (defaults to stdout)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	resolvedKey := strings.TrimSpace(*keyFile)
	if resolvedKey == "" {
		resolvedKey = strings.TrimSpace(os.Getenv("NOEGESIS_SIGNING_KEY_FILE"))
	}
	if resolvedKey == "" || *version == "" || *sumsFile == "" {
		fmt.Fprintln(stderr, "usage: noegesis-node sign-release -key <wallet.json|-> -version 0.9.1 -sha256sums SHA256SUMS.txt [-release-url <url>] [-out release-manifest.json]")
		return 2
	}
	kp, err := loadKeyFromFlagOrStdin(resolvedKey, stdin, "NOEGESIS_SIGNING_KEY_FILE")
	if err != nil {
		fmt.Fprintf(stderr, "sign-release key error: %v\n", err)
		return 1
	}
	rawSums, err := os.ReadFile(*sumsFile)
	if err != nil {
		fmt.Fprintf(stderr, "sign-release read %s: %v\n", *sumsFile, err)
		return 1
	}
	sums := make(map[string]string)
	for _, line := range strings.Split(string(rawSums), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && len(fields[0]) == 64 {
			sums[filepath.Base(fields[1])] = strings.ToLower(fields[0])
		}
	}
	if uint32(*minPeer) < p2p.DefaultMinPeerVersion {
		fmt.Fprintf(stderr, "sign-release error: -min-peer %d must be >= %d (Wire v%d hard cutover)\n",
			*minPeer, p2p.DefaultMinPeerVersion, p2p.DefaultMinPeerVersion)
		return 2
	}
	if len(sums) == 0 {
		fmt.Fprintf(stderr, "sign-release error: no valid sha256 entries found in %s\n", *sumsFile)
		return 1
	}
	manifest := &node.ReleaseManifest{
		Version:         strings.TrimPrefix(strings.TrimSpace(*version), "v"),
		ProtocolVersion: uint32(*protoVer),
		MinPeerVersion:  uint32(*minPeer),
		NetworkID:       strings.TrimSpace(*networkID),
		PublishedUnix:   time.Now().Unix(),
		ReleaseURL:      strings.TrimSpace(*releaseURL),
		SHA256Sums:      sums,
		Notes:           strings.TrimSpace(*notes),
	}
	if err := node.SignReleaseManifest(kp, manifest); err != nil {
		fmt.Fprintf(stderr, "sign-release error: %v\n", err)
		return 1
	}
	raw, _ := json.MarshalIndent(manifest, "", "  ")
	raw = append(raw, '\n')
	if *outPath != "" {
		if err := os.WriteFile(*outPath, raw, 0o644); err != nil {
			fmt.Fprintf(stderr, "write %s: %v\n", *outPath, err)
			return 1
		}
		fmt.Fprintf(stdout, "Signed ReleaseManifest written -> %s\n", *outPath)
		fmt.Fprintf(stdout, "  Version       : v%s (proto v%d, artifacts=%d)\n", manifest.Version, manifest.ProtocolVersion, len(sums))
		fmt.Fprintf(stdout, "  TrustedSigner : %s\n", kp.Address.String())
		return 0
	}
	_, _ = stdout.Write(raw)
	return 0
}

func runVersion(stdout io.Writer) int {
	fmt.Fprintf(stdout, "client_version : %s\n", p2p.CurrentClientVersion)
	fmt.Fprintf(stdout, "build_version  : %s\n", p2p.BuildVersion)
	fmt.Fprintf(stdout, "build_commit   : %s\n", p2p.ShortCommit())
	fmt.Fprintf(stdout, "protocol_ver   : v%d\n", p2p.CurrentProtocolVersion)
	return 0
}

func runHealthcheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOutput := fs.Bool("json", false, "Print the checked status document")
	targetURL := fs.String("url", "http://127.0.0.1:8090/api/status", "Node /api/status URL to probe")
	timeout := fs.Duration("timeout", 3*time.Second, "HTTP probe timeout")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	client := &http.Client{Timeout: *timeout}
	resp, err := client.Get(*targetURL)
	if err != nil {
		fmt.Fprintf(stderr, "healthcheck failed: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		fmt.Fprintf(stderr, "healthcheck read failed: %v\n", err)
		return 1
	}
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(stderr, "healthcheck unhealthy: HTTP %d (%s)\n", resp.StatusCode, strings.TrimSpace(string(body)))
		return 1
	}
	var st struct {
		GenesisHash   string `json:"genesis_hash"`
		Network       string `json:"network"`
		Height        uint64 `json:"height"`
		ClientVersion string `json:"client_version"`
	}
	if err := json.Unmarshal(body, &st); err != nil || st.GenesisHash == "" {
		fmt.Fprintf(stderr, "healthcheck invalid /api/status payload\n")
		return 1
	}
	if *jsonOutput {
		_, err := stdout.Write(body)
		if err != nil {
			return 1
		}
		return 0
	}
	fmt.Fprintf(stdout, "ok network=%s height=%d genesis=%s client=%s\n", st.Network, st.Height, st.GenesisHash[:min(16, len(st.GenesisHash))], st.ClientVersion)
	return 0
}

func printCompareNodesUsage(w io.Writer, fs *flag.FlagSet) {
	fmt.Fprintln(w, `Usage:
  noegesis-node compare-nodes [flags] <node_url_1> <node_url_2> [<node_url_3> ...]
  noegesis-node compare-nodes -nodes <url1,url2,...> [flags]

Read-only cross-node consistency & liveness comparator (GET-only, zero keys).
Checks genesis_hash & protocol_version agreement, observes height progress and
lag across the observation window, and verifies full block hash and state_root
agreement at the lowest common height (bisecting to the earliest divergence).
Recommended -observe duration: at least 6x the target block interval (default 60s).

Exit Codes (when multiple issues coexist, all are printed; priority 3 > 5 > 4):
  0  Consistent (all nodes reachable, live, within -max-lag, matching hash & state_root)
  2  Usage or configuration error (bad flags, <2 URLs, invalid URL or URL containing '@', -observe >= -max-total, genesis_hash or protocol_version mismatch)
  3  Consensus divergence (block hash or state_root mismatch; earliest height or upper bound reported)
  4  Chain stalled, single node stalled/regressed during -observe, or a node lags > -max-lag
  5  Node unreachable, request/total timeout, or invalid/incomplete HTTP/JSON response

Flags:`)
	fs.SetOutput(w)
	fs.PrintDefaults()
}

func runCompareNodes(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("compare-nodes", flag.ContinueOnError)
	fs.SetOutput(stderr)
	nodesCSV := fs.String("nodes", "", "Comma-separated node base URLs (e.g. http://127.0.0.1:8090,http://127.0.0.1:8091); positional URLs are also accepted")
	observe := fs.Duration("observe", 60*time.Second, "Observation window to verify height progress and lag recovery (must be > 0; at least 6x target block interval)")
	maxLag := fs.Int("max-lag", 2, "Maximum allowed blocks a reachable node may trail the highest node after observation (>= 0)")
	reqTimeout := fs.Duration("timeout", 3*time.Second, "Per-request HTTP timeout (must be > 0)")
	maxTotal := fs.Duration("max-total", 0, "Optional total duration cap for the entire command (0 = auto, capped at 10m)")
	jsonOut := fs.Bool("json", false, "Emit machine-readable JSON report to stdout")
	fs.Usage = func() {}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printCompareNodesUsage(stdout, fs)
			return 0
		}
		printCompareNodesUsage(stderr, fs)
		return node.CompareExitUsageOrConfig
	}

	emitUsageConfigErr := func(msg string) int {
		if *jsonOut {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(&node.CompareNodesReport{
				ExitCode:       node.CompareExitUsageOrConfig,
				Status:         "usage_or_config_error",
				ConfigMismatch: msg,
			})
			return node.CompareExitUsageOrConfig
		}
		fmt.Fprintf(stderr, "compare-nodes error: %s\n", msg)
		return node.CompareExitUsageOrConfig
	}

	// Reject '@' anywhere in the raw -nodes flag BEFORE splitting on commas, and
	// reject '@' anywhere in positional URLs, without echoing any part of the input.
	if strings.Contains(*nodesCSV, "@") {
		return emitUsageConfigErr("-nodes is invalid: must not contain '@' (embedded credentials are not supported)")
	}

	var urls []string
	if strings.TrimSpace(*nodesCSV) != "" {
		for _, part := range strings.Split(*nodesCSV, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				urls = append(urls, trimmed)
			}
		}
	}
	for i, pos := range fs.Args() {
		if strings.Contains(pos, "@") {
			return emitUsageConfigErr(fmt.Sprintf("node URL #%d is invalid: must not contain '@' (embedded credentials are not supported)", len(urls)+i+1))
		}
	}
	for _, pos := range fs.Args() {
		if trimmed := strings.TrimSpace(pos); trimmed != "" {
			urls = append(urls, trimmed)
		}
	}

	if len(urls) < 2 {
		if *jsonOut {
			return emitUsageConfigErr("at least 2 node URLs are required")
		}
		fmt.Fprintln(stderr, "compare-nodes error: at least 2 node URLs are required")
		printCompareNodesUsage(stderr, fs)
		return node.CompareExitUsageOrConfig
	}
	if *observe <= 0 {
		fmt.Fprintln(stderr, "compare-nodes error: -observe must be > 0")
		return node.CompareExitUsageOrConfig
	}
	if *maxLag < 0 {
		fmt.Fprintln(stderr, "compare-nodes error: -max-lag must be >= 0")
		return node.CompareExitUsageOrConfig
	}
	if *reqTimeout <= 0 {
		fmt.Fprintln(stderr, "compare-nodes error: -timeout must be > 0")
		return node.CompareExitUsageOrConfig
	}
	if *maxTotal < 0 {
		fmt.Fprintln(stderr, "compare-nodes error: -max-total must be >= 0")
		return node.CompareExitUsageOrConfig
	}

	report, code := node.CompareNodes(context.Background(), node.CompareNodesConfig{
		NodeURLs:         urls,
		ObserveDuration:  *observe,
		MaxLag:           uint64(*maxLag),
		RequestTimeout:   *reqTimeout,
		MaxTotalDuration: *maxTotal,
	})
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
		return code
	}
	out := stdout
	if code != node.CompareExitOK {
		out = stderr
	}
	_, _ = io.WriteString(out, node.FormatCompareReport(report))
	return code
}

func printNodeUsage(w io.Writer) {
	fmt.Fprintln(w, `Noegesis Wire v11
Usage: noegesis-node <command> [flags]
  gentx                 Sign a genesis validator entry locally
  genesis               Build canonical genesis from signed entries
  verify-genesis        Recompute the genesis hash offline
  init-validator-state  Initialize signing state at fresh genesis
  run                   Start an observer or validator with a pinned genesis
  export                Export a winner and its provenance offline
  validator-pubkey      Print a validator descriptor
  healthcheck           Probe /api/status
  compare-nodes         Compare network identity and progress
  check-update          Verify a signed release manifest
  sign-release          Sign a release manifest
  version               Show build and protocol versions
Use noegesis-node <command> -h for flags. Never reuse a pre-v11 data directory.`)
}

func runCLI(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printNodeUsage(stderr)
		return 2
	}

	switch args[0] {
	case "-h", "--help", "help":
		printNodeUsage(stdout)
		return 0
	case "version", "--version", "-version":
		return runVersion(stdout)
	case "healthcheck":
		return runHealthcheck(args[1:], stdout, stderr)
	case "compare-nodes":
		return runCompareNodes(args[1:], stdout, stderr)
	case "check-update":
		return runCheckUpdate(args[1:], stdout, stderr)
	case "sign-release":
		return runSignRelease(args[1:], stdin, stdout, stderr)
	case "validator-pubkey":
		return runValidatorPubKey(args[1:], stdin, stdout, stderr)
	case "gentx", "genesis", "verify-genesis", "init-validator-state", "run", "export":
		ctx, stop := signal.NotifyContext(context.Background(), shutdownSignals...)
		defer stop()
		if err := run(ctx, args, stdout, stderr); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n", args[0])
		printNodeUsage(stderr)
		return 2
	}
}

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
