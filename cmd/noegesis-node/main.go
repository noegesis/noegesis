package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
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

func runGenesisCeremony(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("genesis", flag.ContinueOnError)
	fs.SetOutput(stderr)
	network := fs.String("network", node.NetworkTestnet, "Zero-premine network: testnet or mainnet")
	anchor := fs.String("anchor", "", "Public external anchor proving zero pre-mining (e.g. latest Bitcoin block hash + headline)")
	committeeFile := fs.String("committee", "", "Required public-key-only bft-committee.json to embed in genesis.json and commit into GenesisHash (SPEC-003 §3.8)")
	ts := fs.Int64("unix", time.Now().Unix(), "Agreed launch Unix timestamp")
	outPath := fs.String("out", "", "Optional file path to write genesis.json (prints to stdout if empty)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	var committee []node.ValidatorPubEntry
	if *committeeFile != "" {
		entries, err := node.LoadBFTCommitteeEntries(*committeeFile)
		if err != nil {
			fmt.Fprintf(stderr, "genesis ceremony committee error: %v\n", err)
			return 2
		}
		committee = entries
	}
	spec, err := node.BuildFairLaunchGenesisWithCommittee(*network, *anchor, *ts, committee)
	if err != nil {
		fmt.Fprintf(stderr, "genesis ceremony error: %v\n", err)
		fmt.Fprintln(stderr, "usage: noegesis-node genesis -network testnet|mainnet -anchor \"btc:<blockhash> | <public headline>\" -committee bft-committee.json [-out genesis.json]")
		return 2
	}
	raw, _ := json.MarshalIndent(spec, "", "  ")
	raw = append(raw, '\n')
	if *outPath != "" {
		if err := os.WriteFile(*outPath, raw, 0o644); err != nil {
			fmt.Fprintf(stderr, "write %s error: %v\n", *outPath, err)
			return 1
		}
		fmt.Fprintf(stdout, "Fair-Launch Genesis written -> %s\n", *outPath)
		fmt.Fprintf(stdout, "  Network     : %s (%s) | TotalGenesis = 0 NOE\n", spec.Network, spec.NetworkID)
		fmt.Fprintf(stdout, "  Anchor      : %s\n", spec.ExternalAnchor)
		if len(spec.GenesisCommittee) > 0 {
			fmt.Fprintf(stdout, "  Committee   : %d validators | hash=%s\n", len(spec.GenesisCommittee), spec.GenesisCommitteeHash)
		}
		fmt.Fprintf(stdout, "  GenesisHash : %s\n", spec.GenesisHash)
		fmt.Fprintf(stdout, "  CorpusRoot  : %s\n", spec.CorpusRoot)
		return 0
	}
	_, _ = stdout.Write(raw)
	return 0
}

func runVerifyGenesis(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-genesis", flag.ContinueOnError)
	fs.SetOutput(stderr)
	filePath := fs.String("file", "", "Path to genesis.json to verify")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *filePath == "" {
		fmt.Fprintln(stderr, "usage: noegesis-node verify-genesis -file genesis.json")
		return 2
	}
	spec, err := node.LoadGenesisFile(*filePath)
	if err != nil {
		fmt.Fprintf(stderr, "GENESIS VERIFICATION FAILED: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "GENESIS VERIFIED (file integrity only): %s (%s) | zero_premine=%v | genesis=%s | anchor=%q\n",
		spec.Network, spec.NetworkID, spec.ZeroPremine, spec.GenesisHash[:16]+"...", spec.ExternalAnchor)
	fmt.Fprintln(stdout, "Note: verify-genesis checks internal file hash consistency ONLY (zero network I/O). Independently verify the external anchor (e.g. Bitcoin block height, hash, and timestamp > public announcement time) before trusting a fair-launch claim.")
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
	fmt.Fprintln(stderr, "#   - Genesis ceremony (new cluster): share this JSON with peer operators, combine into bft-committee.json, embed it via 'noegesis-node genesis -network testnet|mainnet -anchor ... -committee bft-committee.json -out genesis.json', and boot with '-genesis-file genesis.json -validator-key <your-wallet.json>'.")
	fmt.Fprintln(stderr, "#   - Joining an existing network permissionlessly: you do NOT need bft-committee.json — acquire >=100 NOE and run 'noegesis-wallet stake -wallet <your-wallet.json> -amount 100 -node http://127.0.0.1:8090'.")
	return 0
}

func splitCSVArg(csv string) []string {
	var out []string
	for _, item := range strings.Split(csv, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

const defaultDevSoloValidatorSeed = "devnet-solo-validator"

func runInitValidatorState(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init-validator-state", flag.ContinueOnError)
	fs.SetOutput(stderr)
	network := fs.String("network", "testnet", "Network mode: devnet | testnet | mainnet")
	dataDir := fs.String("data-dir", "", "Required validator data directory where priv_validator_state.json will be created")
	genesisFile := fs.String("genesis-file", "", "Optional genesis.json path to anchor GenesisHash")
	genesisAnchor := fs.String("genesis-anchor", "", "Optional genesis anchor string (used when -genesis-file is omitted)")
	bftCommitteeFile := fs.String("bft-committee", "", "Devnet-only path to public-key-only BFT committee JSON file (must match node startup flags)")
	bftCommitteeSeedsCSV := fs.String("bft-committee-seeds", "", "Optional comma-separated deterministic BFT committee seed labels (must match node startup flags)")
	allowInsecureDemoSeeds := fs.Bool("allow-insecure-demo-seeds", false, "Allow publicly derivable label validator seeds on testnet for local single-machine demos")
	devSoloValidator := fs.Bool("dev-solo-validator", false, "Devnet-only shorthand matching `noegesis-node -network devnet -dev-solo-validator`")
	skipHeight := fs.Uint64("skip-height", 0, "Explicit height through which to skip signing (default: current chain tip + 1)")
	freshGenesis := fs.Bool("genesis", false, "Allow initializing at LastHeight=0 on a brand-new height-0 chain (skip nothing)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if strings.TrimSpace(*dataDir) == "" {
		fmt.Fprintln(stderr, "usage: noegesis-node init-validator-state -data-dir <dir> [-network testnet|mainnet|devnet] [-genesis-file genesis.json] [-bft-committee <file> | -bft-committee-seeds <csv> | -dev-solo-validator] [-skip-height <H> | -genesis]")
		return 2
	}
	committeeSeeds := splitCSVArg(*bftCommitteeSeedsCSV)
	if *devSoloValidator {
		if *network != node.NetworkDevnet {
			fmt.Fprintln(stderr, "init-validator-state error: -dev-solo-validator is restricted to -network devnet")
			return 2
		}
		if *bftCommitteeFile == "" && len(committeeSeeds) == 0 {
			committeeSeeds = []string{defaultDevSoloValidatorSeed}
		}
	}
	dn, err := node.NewDevnetNodeWithConfig(node.Config{
		Network:                       *network,
		DataDir:                       *dataDir,
		GenesisFile:                   *genesisFile,
		GenesisAnchor:                 *genesisAnchor,
		BFTCommitteeFile:              *bftCommitteeFile,
		BFTCommitteeSeeds:             committeeSeeds,
		AllowInsecureDemoSeeds:        *allowInsecureDemoSeeds,
		DisallowTornBlocksLogRecovery: true,
		Stderr:                        stderr,
	})
	if err != nil {
		if errors.Is(err, node.ErrTornBlocksLog) {
			fmt.Fprintf(stderr, "init-validator-state error: %v\n", err)
			fmt.Fprintln(stderr, "hint: start the node once as a plain full node (without -validator-key) on this -data-dir to complete automatic torn blocks.log recovery, stop it, and re-run init-validator-state.")
			return 1
		}
		fmt.Fprintf(stderr, "init-validator-state load chain error: %v\n", err)
		return 1
	}
	defer dn.Close()
	genHash := dn.Chain.GenesisHash()
	tipH := dn.Chain.Height()

	skip := *skipHeight
	if skip == 0 {
		if *freshGenesis && tipH == 0 {
			skip = 0
		} else {
			// P0 #2: skip the current in-progress height (tip + 1) by default.
			skip = tipH + 1
		}
	}
	walPath := filepath.Join(*dataDir, "priv_validator_state.json")
	st, err := p2p.InitSignStateStore(walPath, genHash, skip)
	if err != nil {
		fmt.Fprintf(stderr, "init-validator-state error: %v\n", err)
		return 1
	}
	snap := st.State()
	fmt.Fprintf(stdout, "Initialized validator WAL: %s\n", walPath)
	fmt.Fprintf(stdout, "  GenesisHash : %s\n", snap.GenesisHashHex)
	fmt.Fprintf(stdout, "  ChainTip    : %d\n", tipH)
	if snap.SkippedHeight {
		fmt.Fprintf(stdout, "  SkipThrough : %d (validator will refuse height <= %d and resume at height %d)\n",
			snap.LastHeight, snap.LastHeight, snap.LastHeight+1)
	} else {
		fmt.Fprintf(stdout, "  LastHeight  : 0 (brand-new genesis; ready to sign from height 1)\n")
	}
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

type nodeRuntimeFlags struct {
	network                *string
	genesisAnchor          *string
	genesisFile            *string
	addr                   *string
	dataDir                *string
	p2pAddr                *string
	p2pAdvertise           *string
	p2pAllowPrivateAddrs   *bool
	peersCSV               *string
	dnsSeedsCSV            *string
	noDefaultSeeds         *bool
	realityFeedsCSV        *string
	realityCutoffHours     *int
	validatorKeyFile       *string
	validatorSeed          *string
	initValidatorSignState *bool
	devSoloValidator       *bool
	bftCommitteeFile       *string
	bftCommitteeSeedsCSV   *string
	allowInsecureDemoSeeds *bool
	bftInterval            *time.Duration
	dynamicBFT             *bool
	synapseRelay           *string
	corsOriginsCSV         *string
	allowedHostsCSV        *string
	nodeID                 *string
}

func newNodeFlagSet(out io.Writer) (*flag.FlagSet, *nodeRuntimeFlags) {
	fs := flag.NewFlagSet("noegesis-node", flag.ContinueOnError)
	fs.SetOutput(out)
	nf := &nodeRuntimeFlags{
		network:                fs.String("network", node.NetworkDevnet, "Network mode: devnet (local demo accounts), testnet (zero-premine, 10-block epoch), or mainnet (zero-premine, 7-day epoch)"),
		genesisAnchor:          fs.String("genesis-anchor", "", "Optional public fair-launch anchor string (e.g. Bitcoin block hash + headline)"),
		genesisFile:            fs.String("genesis-file", "", "Optional verified genesis.json path produced by 'noegesis-node genesis'"),
		addr:                   fs.String("addr", "127.0.0.1:8090", "HTTP listen address for the Noegesis node API and local dashboard"),
		dataDir:                fs.String("data-dir", "", "Optional directory for persistent blocks.log WAL, node-identity.json, and open-source brains/*.noe exports"),
		p2pAddr:                fs.String("p2p-addr", "", "Optional TCP P2P listen address (127.0.0.1:9090 local-only, or 0.0.0.0:9090 for LAN/public inbound peers; omitting dials outbound-only)"),
		p2pAdvertise:           fs.String("p2p-advertise", "", "Optional dialable host:port advertised to peers for PEX behind 0.0.0.0/NAT (e.g. seed1.noegesis.com:9090)"),
		p2pAllowPrivateAddrs:   fs.Bool("p2p-allow-private-addrs", false, "Allow RFC1918/ULA private IP addresses in PEX addrman (strictly for private LAN / Docker bridge clusters; disabled by default)"),
		peersCSV:               fs.String("peers", "", "Optional comma-separated remote P2P peer addresses (e.g. 127.0.0.1:9090)"),
		dnsSeedsCSV:            fs.String("dns-seeds", "", "Optional comma-separated DNS seed hostnames (defaults to built-in network seeds on testnet/mainnet when -peers is empty)"),
		noDefaultSeeds:         fs.Bool("no-default-seeds", false, "Disable built-in default DNS seeds on testnet/mainnet"),
		realityFeedsCSV:        fs.String("reality-feeds", "", "Optional comma-separated Layer 1 Atom feeds for H_exam assembly (source=https://...,source=https://...)"),
		realityCutoffHours:     fs.Int("reality-cutoff-hours", 168, "Lookback cutoff window in hours when fetching -reality-feeds"),
		validatorKeyFile:       fs.String("validator-key", "", "Optional local ML-DSA-65 validator key file (noegesis-wallet wallet.json; env: NOEGESIS_VALIDATOR_KEY_FILE; required for testnet/mainnet validators)"),
		validatorSeed:          fs.String("validator-seed", "", "Optional deterministic demo validator seed label (devnet or -allow-insecure-demo-seeds ONLY; prefer NOEGESIS_VALIDATOR_SEED env var to avoid shell history/ps exposure)"),
		initValidatorSignState: fs.Bool("init-validator-state", false, "Explicitly initialize a missing priv_validator_state.json WAL (skips current in-progress height tip+1 when tip>0; never auto-initialized without opt-in)"),
		devSoloValidator:       fs.Bool("dev-solo-validator", false, "Devnet-only shorthand: runs a local single-validator BFT devnet producing blocks every -bft-interval (default 2s) and initializes WAL in -data-dir"),
		bftCommitteeFile:       fs.String("bft-committee", "", "Devnet-only path to public-key-only BFT committee JSON file (on testnet/mainnet embed in genesis.json via 'noegesis-node genesis -committee ...')"),
		bftCommitteeSeedsCSV:   fs.String("bft-committee-seeds", "", "Optional comma-separated deterministic BFT committee seed labels (devnet or -allow-insecure-demo-seeds ONLY)"),
		allowInsecureDemoSeeds: fs.Bool("allow-insecure-demo-seeds", false, "Allow publicly derivable label validator seeds on testnet/mainnet strictly for local single-machine demos (NEVER use in production)"),
		bftInterval:            fs.Duration("bft-interval", 0, "Optional autonomous cross-process BFT proposer interval (e.g. 2s, 10s, 60s)"),
		dynamicBFT:             fs.Bool("dynamic-bft", false, "Enable permissionless TxValidatorStake dynamic BFT committee activation"),
		synapseRelay:           fs.String("synapse-relay", "", "Optional outbound Synapse Pulse edge relay URL (e.g. https://noegesis.com/synapse/ingest)"),
		corsOriginsCSV:         fs.String("cors-origin", "", "Optional comma-separated explicit allowed CORS origins (default disabled; wildcard '*' is rejected)"),
		allowedHostsCSV:        fs.String("allowed-hosts", "", "Optional comma-separated extra allowed HTTP Host hostnames (loopback localhost/127.0.0.1/::1 always allowed)"),
		nodeID:                 fs.String("node-id", "noegesis-node", "Human-readable P2P peer identifier"),
	}
	return fs, nf
}

func printNodeUsage(w io.Writer) {
	fmt.Fprintln(w, `Noegesis (NOE) Full Node, BFT Validator, and Operator CLI

Usage:
  noegesis-node run [flags]              Start a node explicitly (devnet default if -network omitted)
  noegesis-node <flags>                  Start a node with explicit runtime flags (e.g. -network devnet -data-dir ./data)
  noegesis-node <subcommand> [flags]     Run an operator/verification subcommand

Subcommands:
  run                  Start a Noegesis node (HTTP Studio API, P2P gossip, optional BFT validator)
  init-validator-state Explicitly initialize priv_validator_state.json WAL (skips current in-progress height)
  check-update         Verify an ML-DSA-65 signed release manifest and optional binary SHA-256 (read-only)
  sign-release       Sign a release manifest using a maintainer wallet.json/key file or stdin (-key -)
  genesis            Create a zero-premine fair-launch genesis.json (requires -committee)
  verify-genesis     Verify internal hash consistency of a genesis.json file (offline)
  validator-pubkey   Export a public-only validator descriptor JSON from a wallet/key file
  healthcheck        Probe a running node's /api/status endpoint
  compare-nodes      Compare multiple nodes for consensus consistency, liveness, and lag (T4)
  version            Print client version, build commit, and P2P protocol version
  help               Show this help message

Quick Examples:
  noegesis-node -network devnet -dev-solo-validator -addr 127.0.0.1:8090 -data-dir ./data-devnet
  noegesis-node run -network devnet -dev-solo-validator -data-dir ./data-devnet
  noegesis-node check-update -manifest release-manifest.json -trusted-signer <noe1...> -verify-file ./noegesis-node

Node Runtime Flags (for 'run' or flag-first startup):`)
	fs, _ := newNodeFlagSet(w)
	fs.PrintDefaults()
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
	case "genesis":
		return runGenesisCeremony(args[1:], stdout, stderr)
	case "verify-genesis":
		return runVerifyGenesis(args[1:], stdout, stderr)
	case "init-validator-state":
		return runInitValidatorState(args[1:], stdout, stderr)
	case "validator-pubkey":
		return runValidatorPubKey(args[1:], stdin, stdout, stderr)
	case "run":
		return runNodeServer(args[1:], stdout, stderr)
	default:
		if !strings.HasPrefix(args[0], "-") {
			fmt.Fprintf(stderr, "unknown subcommand %q\n\n", args[0])
			printNodeUsage(stderr)
			return 2
		}
		return runNodeServer(args, stdout, stderr)
	}
}

const defaultGracefulShutdownTimeout = 8 * time.Second

// nodeServerRunOptions carries optional in-process test overrides for
// runNodeServerWithOptions. Production runNodeServer always passes nil;
// zero CLI flags or environment variables expose any field here.
type nodeServerRunOptions struct {
	sigCh           <-chan os.Signal
	shutdownTimeout time.Duration
	onReady         func(dn *node.DevnetNode, httpAddr string)
	closeHook       func(dn *node.DevnetNode) error
}

func runNodeServer(args []string, stdout, stderr io.Writer) int {
	return runNodeServerWithOptions(args, stdout, stderr, nil)
}

func runNodeServerWithOptions(args []string, stdout, stderr io.Writer, opts *nodeServerRunOptions) int {
	fs, nf := newNodeFlagSet(stderr)
	fs.Usage = func() {
		printNodeUsage(stderr)
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected positional arguments: %s\n\n", strings.Join(fs.Args(), " "))
		printNodeUsage(stderr)
		return 2
	}

	splitCSV := splitCSVArg

	var realityFeeds map[string]string
	for _, entry := range splitCSV(*nf.realityFeedsCSV) {
		if eq := strings.IndexByte(entry, '='); eq > 0 && eq < len(entry)-1 {
			if realityFeeds == nil {
				realityFeeds = make(map[string]string)
			}
			realityFeeds[strings.TrimSpace(entry[:eq])] = strings.TrimSpace(entry[eq+1:])
		}
	}

	valKeyFile := strings.TrimSpace(*nf.validatorKeyFile)
	valSeed := strings.TrimSpace(*nf.validatorSeed)
	if valKeyFile == "" && valSeed == "" {
		valKeyFile = strings.TrimSpace(os.Getenv("NOEGESIS_VALIDATOR_KEY_FILE"))
	}
	if valSeed != "" {
		fmt.Fprintln(stderr, "[SECURITY WARNING] Passing -validator-seed on the command line exposes it in shell history and process lists (ps). Use -validator-key <wallet.json> or NOEGESIS_VALIDATOR_SEED env var instead.")
	} else if valKeyFile == "" {
		valSeed = strings.TrimSpace(os.Getenv("NOEGESIS_VALIDATOR_SEED"))
	}

	committeeSeeds := splitCSV(*nf.bftCommitteeSeedsCSV)
	bftInterval := *nf.bftInterval
	initSignState := *nf.initValidatorSignState
	if *nf.devSoloValidator {
		if *nf.network != node.NetworkDevnet {
			fmt.Fprintln(stderr, "noegesis-node init error: -dev-solo-validator is restricted to -network devnet")
			return 2
		}
		if strings.TrimSpace(*nf.dataDir) == "" {
			fmt.Fprintln(stderr, "noegesis-node init error: -dev-solo-validator requires -data-dir <dir> for priv_validator_state.json WAL (e.g. -data-dir ./data-devnet)")
			return 2
		}
		if valKeyFile == "" && valSeed == "" {
			valSeed = defaultDevSoloValidatorSeed
		}
		if *nf.bftCommitteeFile == "" && len(committeeSeeds) == 0 && valSeed != "" {
			committeeSeeds = []string{valSeed}
		}
		if bftInterval <= 0 {
			bftInterval = 2 * time.Second
		}
		initSignState = true
	}

	peers := splitCSV(*nf.peersCSV)
	dnsSeeds := splitCSV(*nf.dnsSeedsCSV)
	usedDefaultSeeds := false
	if netSpec, nerr := node.ResolveNetwork(*nf.network); nerr == nil && netSpec.Mode != node.NetworkDevnet {
		if len(peers) == 0 && len(dnsSeeds) == 0 && !*nf.noDefaultSeeds && *nf.genesisAnchor == "" && *nf.genesisFile == "" && len(netSpec.DefaultDNSSeeds) > 0 {
			dnsSeeds = append([]string(nil), netSpec.DefaultDNSSeeds...)
			usedDefaultSeeds = true
		}
	}

	allowedHosts := splitCSV(*nf.allowedHostsCSV)
	if *nf.addr != "" {
		allowedHosts = append(allowedHosts, *nf.addr)
	}

	dn, err := node.NewDevnetNodeWithConfig(node.Config{
		Network:                *nf.network,
		GenesisAnchor:          *nf.genesisAnchor,
		GenesisFile:            *nf.genesisFile,
		NodeID:                 *nf.nodeID,
		DataDir:                *nf.dataDir,
		P2PAddr:                *nf.p2pAddr,
		P2PAdvertise:           *nf.p2pAdvertise,
		P2PAllowPrivateAddrs:   *nf.p2pAllowPrivateAddrs,
		Peers:                  peers,
		DNSSeeds:               dnsSeeds,
		RealityFeeds:           realityFeeds,
		RealityCutoffHours:     *nf.realityCutoffHours,
		ValidatorKeyFile:       valKeyFile,
		ValidatorSeed:          valSeed,
		InitValidatorSignState: initSignState,
		BFTCommitteeFile:       *nf.bftCommitteeFile,
		BFTCommitteeSeeds:      committeeSeeds,
		AllowInsecureDemoSeeds: *nf.allowInsecureDemoSeeds,
		BFTInterval:            bftInterval,
		DynamicStakedBFT:       *nf.dynamicBFT,
		SynapseRelayURL:        strings.TrimSpace(*nf.synapseRelay),
		SynapseToken:           strings.TrimSpace(os.Getenv("NOEGESIS_SYNAPSE_TOKEN")),
		CORSOrigins:            splitCSV(*nf.corsOriginsCSV),
		AllowedHosts:           allowedHosts,
	})
	if err != nil {
		fmt.Fprintf(stderr, "noegesis-node init error: %v\n", err)
		return 1
	}

	closeFn := func() error {
		if opts != nil && opts.closeHook != nil {
			return opts.closeHook(dn)
		}
		return dn.Close()
	}

	// Register OS signal handling strictly AFTER NewDevnetNodeWithConfig returns
	// so signals received during startup blocks.log replay use default OS
	// termination (protected by automatic torn-tail recovery on next boot).
	var sigCh <-chan os.Signal
	if opts != nil && opts.sigCh != nil {
		sigCh = opts.sigCh
	} else {
		osSigCh := make(chan os.Signal, 2)
		signal.Notify(osSigCh, shutdownSignals...)
		defer signal.Stop(osSigCh)
		sigCh = osSigCh
	}

	shutdownTimeout := defaultGracefulShutdownTimeout
	if opts != nil && opts.shutdownTimeout > 0 {
		shutdownTimeout = opts.shutdownTimeout
	}

	ln, err := net.Listen("tcp", *nf.addr)
	if err != nil {
		fmt.Fprintf(stderr, "server error: %v\n", err)
		if cerr := closeFn(); cerr != nil {
			fmt.Fprintf(stderr, "close error: %v\n", cerr)
		}
		return 1
	}
	boundAddr := ln.Addr().String()

	if dn.Network.Mode == node.NetworkDevnet && dn.IdentityPath == "" {
		fmt.Fprintln(stderr, "=========================================================================")
		fmt.Fprintln(stderr, "[WARNING] Running local DEVNET with an EPHEMERAL in-memory wallet & chain.")
		fmt.Fprintln(stderr, "          All keys, balances, and blocks will be LOST on exit (0 value).")
		fmt.Fprintln(stderr, "          Pass -data-dir <dir> to persist node-identity.json and WAL.")
		fmt.Fprintln(stderr, "=========================================================================")
	}

	fmt.Fprintf(stdout, "Noegesis node HTTP API & dashboard listening on http://%s\n", boundAddr)
	fmt.Fprintf(stdout, "Network   : %s (%s) | zero_premine=%v | genesis=%s | proto=v%d (%s, commit=%s)\n",
		dn.Network.Mode, dn.Network.NetworkID, dn.Network.ZeroPremine,
		dn.Chain.GenesisHash().Hex()[:16], p2p.CurrentProtocolVersion, p2p.CurrentClientVersion, p2p.ShortCommit())
	if dn.Identity != nil && dn.Identity.LatticeKey != nil {
		if dn.IdentityPath != "" {
			fmt.Fprintf(stdout, "Node ID   : %s | P2P node wallet=%s (0600)\n",
				dn.Identity.LatticeKey.Address.String(), dn.IdentityPath)
		} else {
			fmt.Fprintf(stdout, "Node ID   : %s | EPHEMERAL in-memory wallet (lost on exit; pass -data-dir to persist 0600 wallet)\n",
				dn.Identity.LatticeKey.Address.String())
		}
	}
	if *nf.dataDir != "" {
		fmt.Fprintf(stdout, "Data Dir  : %s (replayed height #%d, Gen #%d)\n", *nf.dataDir, dn.Chain.Height(), len(dn.Lineage)-1)
	}
	if dn.P2PAddr() != "" {
		seedNote := ""
		if usedDefaultSeeds {
			seedNote = fmt.Sprintf(", default DNS seeds=%s", strings.Join(dnsSeeds, ","))
		}
		fmt.Fprintf(stdout, "P2P TCP   : %s (peers connected: %d%s)\n", dn.P2PAddr(), dn.PeerCount(), seedNote)
		if strings.HasPrefix(*nf.p2pAddr, "0.0.0.0:") || strings.HasPrefix(*nf.p2pAddr, ":") {
			fmt.Fprintln(stdout, "P2P Notice: Listening on 0.0.0.0 exposes P2P to LAN/WAN (macOS may prompt for incoming connections). Omit -p2p-addr or bind 127.0.0.1:9090 for local-only use.")
		}
	}
	if dn.ValidatorKey != nil {
		valCount := 0
		if dn.Chain.Validators() != nil {
			valCount = len(dn.Chain.Validators().Validators)
		}
		fmt.Fprintf(stdout, "Validator : %s | BFT consensus signer (committee=%d, interval=%s, dynamic_bft=%v)\n",
			dn.ValidatorKey.Address.String(), valCount, bftInterval.String(), *nf.dynamicBFT)
		if dn.Identity != nil && dn.Identity.LatticeKey != nil && dn.Identity.LatticeKey.Address != dn.ValidatorKey.Address {
			fmt.Fprintln(stdout, "Identity  : Validator key (BFT blocks/votes) is separate from Node ID / Miner wallets; mining rewards accrue to the client wallet used with noegesis-wallet.")
		}
	} else if dn.Network.Mode != node.NetworkDevnet {
		fmt.Fprintf(stderr, "[WARNING] No BFT committee configured on %s — plain full nodes do NOT produce blocks; height stays at #%d until syncing with active BFT validators.\n",
			dn.Network.Mode, dn.ChainHeight())
	}
	fmt.Fprintln(stdout, "Studio UI : http://"+*nf.addr+"/")
	fmt.Fprintln(stdout, "OpenAI API: GET /v1/models         | POST /v1/chat/completions")
	fmt.Fprintln(stdout, "Brain API : GET /api/brain/lineage | GET /api/brain/download | POST /api/brain/infer")
	fmt.Fprintln(stdout, "Signed TX : POST /api/tx/submit    | GET /api/tx?id=<hex> (client-signed via noegesis-wallet)")
	fmt.Fprintln(stdout, "Exam API  : GET /api/exam/current  | GET /api/exam/bundle | GET /api/exam/formal")
	fmt.Fprintln(stdout, "Next Steps:")
	fmt.Fprintln(stdout, "  1. Check sync/peers : curl -s http://"+*nf.addr+"/api/status")
	if dn.IdentityPath != "" {
		fmt.Fprintln(stdout, "  2. Check NOE balance: noegesis-wallet balance -node http://"+*nf.addr+" -wallet "+dn.IdentityPath)
	} else {
		fmt.Fprintln(stdout, "  2. Create wallet    : noegesis-wallet keygen -out ~/.noegesis/wallet.json")
	}
	if dn.Network.Mode == node.NetworkDevnet {
		fmt.Fprintln(stdout, "  3. Local devnet demo: noegesis-wallet devnet-key -name Alice -out /tmp/alice.json && noegesis-wallet balance -node http://"+*nf.addr+" -wallet /tmp/alice.json")
	} else {
		walletHint := "~/.noegesis/wallet.json"
		if dn.IdentityPath != "" {
			walletHint = dn.IdentityPath
		}
		fmt.Fprintln(stdout, "  3. Challenge & mint : python3 sdk/python/train_ssm_miner.py --node http://"+*nf.addr+" --wallet "+walletHint+" --train WHITEPAPER.md,README.md")
	}

	// Startup isolated-node watchdog on testnet/mainnet: warn clearly if 0 peers connect within 10s.
	watchdogStop := make(chan struct{})
	defer close(watchdogStop)
	if dn.Network.Mode != node.NetworkDevnet {
		go func() {
			timer := time.NewTimer(10 * time.Second)
			defer timer.Stop()
			select {
			case <-watchdogStop:
				return
			case <-timer.C:
			}
			if dn.PeerCount() == 0 {
				fmt.Fprintf(stderr, "\n[WARNING] 0 peers connected after 10s on %s — you are running an ISOLATED local chain.\n", dn.Network.Mode)
				fmt.Fprintf(stderr, "          Height will remain at #%d by design (a non-validator node only syncs blocks from peers and never self-produces blocks).\n", dn.ChainHeight())
				fmt.Fprintf(stderr, "          -> To join a peer        : restart with -peers <host:port>\n")
				fmt.Fprintf(stderr, "          -> For local sandbox demo: restart with -network devnet\n")
				fmt.Fprintf(stderr, "          -> For local 3-node BFT  : docker compose -f docker-compose.bft.yml up\n\n")
			}
		}()
	}

	httpCtx, httpCancel := context.WithCancel(context.Background())
	defer httpCancel()

	srv := newNodeHTTPServer(boundAddr, dn.Handler())
	srv.BaseContext = func(net.Listener) context.Context { return httpCtx }

	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- srv.Serve(ln)
	}()

	if opts != nil && opts.onReady != nil {
		opts.onReady(dn, boundAddr)
	}

	fatalCh := dn.FatalCh()
	select {
	case sig := <-sigCh:
		return gracefulShutdown(dn, srv, httpCancel, serveErrCh, sigCh, sig, shutdownTimeout, closeFn, stderr)
	case <-fatalCh:
		httpCancel()
		_ = srv.Close()
		<-serveErrCh
		if cerr := closeWithTimeout(closeFn, dn, shutdownTimeout, stderr); cerr != nil {
			fmt.Fprintf(stderr, "close error after fatal stop: %v\n", cerr)
		}
		if ferr := dn.FatalError(); ferr != nil {
			fmt.Fprintf(stderr, "fatal consensus stop: %v\n", ferr)
		} else {
			fmt.Fprintln(stderr, "fatal consensus stop")
		}
		return 1
	case serveErr := <-serveErrCh:
		httpCancel()
		closeErr := closeFn()
		if ferr := dn.FatalError(); ferr != nil {
			fmt.Fprintf(stderr, "fatal consensus stop: %v\n", ferr)
			return 1
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			fmt.Fprintf(stderr, "server error: %v\n", serveErr)
			if closeErr != nil {
				fmt.Fprintf(stderr, "close error: %v\n", closeErr)
			}
			return 1
		}
		if closeErr != nil {
			fmt.Fprintf(stderr, "close error: %v\n", closeErr)
			return 1
		}
		return 0
	}
}

func describeShutdownStep(step *atomic.Value, dn *node.DevnetNode) string {
	s, _ := step.Load().(string)
	if dn != nil {
		if ds := dn.CloseStep(); ds != "" && ds != "done" {
			if s != "" {
				return fmt.Sprintf("%s (%s)", s, ds)
			}
			return ds
		}
	}
	if s == "" {
		return "unknown step"
	}
	return s
}

func closeWithTimeout(closeFn func() error, dn *node.DevnetNode, timeout time.Duration, stderr io.Writer) error {
	done := make(chan error, 1)
	go func() {
		done <- closeFn()
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		stalled := dn.CloseStep()
		if stalled == "" {
			stalled = "closing node"
		}
		fmt.Fprintf(stderr, "[NOEGESIS SHUTDOWN] close timed out after %s while %s\n", timeout, stalled)
		return fmt.Errorf("close timed out after %s while %s", timeout, stalled)
	}
}

func gracefulShutdown(
	dn *node.DevnetNode,
	srv *http.Server,
	httpCancel context.CancelFunc,
	serveErrCh <-chan error,
	sigCh <-chan os.Signal,
	firstSig os.Signal,
	timeout time.Duration,
	closeFn func() error,
	stderr io.Writer,
) int {
	if timeout <= 0 {
		timeout = defaultGracefulShutdownTimeout
	}
	fmt.Fprintf(stderr, "[NOEGESIS SHUTDOWN] received %v; starting graceful shutdown (timeout=%s)\n", firstSig, timeout)

	var step atomic.Value
	step.Store("stopping HTTP server and canceling SSE streams")

	doneCh := make(chan error, 1)
	go func() {
		// Cancel HTTP BaseContext and signal node shutdown first so open SSE
		// streams (/synapse/stream) and blocking BFT proposal waits exit
		// immediately instead of holding up shutdown.
		httpCancel()
		dn.BeginShutdown()

		httpBudget := timeout / 2
		if httpBudget > 2*time.Second {
			httpBudget = 2 * time.Second
		}
		if httpBudget < 200*time.Millisecond {
			httpBudget = timeout
		}
		hCtx, hCancel := context.WithTimeout(context.Background(), httpBudget)
		sErr := srv.Shutdown(hCtx)
		hCancel()
		if sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			_ = srv.Close()
		}

		step.Store("closing node (BFT/P2P, disk writes, peers.dat, data-dir lock)")
		closeErr := closeFn()

		step.Store("waiting for HTTP server loop exit")
		serveErr := <-serveErrCh
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			closeErr = errors.Join(closeErr, serveErr)
		}
		doneCh <- closeErr
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case closeErr := <-doneCh:
		if ferr := dn.FatalError(); ferr != nil {
			fmt.Fprintf(stderr, "fatal consensus stop: %v\n", ferr)
			return 1
		}
		if closeErr != nil {
			fmt.Fprintf(stderr, "[NOEGESIS SHUTDOWN] graceful shutdown failed during close: %v\n", closeErr)
			return 1
		}
		fmt.Fprintln(stderr, "[NOEGESIS SHUTDOWN] graceful shutdown complete")
		return 0
	case sig2 := <-sigCh:
		stalled := describeShutdownStep(&step, dn)
		fmt.Fprintf(stderr, "[NOEGESIS SHUTDOWN] received second signal (%v) during shutdown while %s; exiting immediately\n", sig2, stalled)
		return 1
	case <-timer.C:
		stalled := describeShutdownStep(&step, dn)
		fmt.Fprintf(stderr, "[NOEGESIS SHUTDOWN] graceful shutdown timed out after %s while %s; forcing exit\n", timeout, stalled)
		return 1
	}
}

// newNodeHTTPServer constructs the node HTTP server with explicit header, body
// read, write, and idle timeouts to defend against Slowloris header/body stalls
// and stalled-reader DoS (Round-5 #10).
func newNodeHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
