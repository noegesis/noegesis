package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/node"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
)

func runCheckUpdate(args []string) int {
	fs := flag.NewFlagSet("check-update", flag.ContinueOnError)
	manifestSrc := fs.String("manifest", "", "Path or https:// URL to ML-DSA-65 signed release manifest JSON")
	trustedCSV := fs.String("trusted-signer", "", "Comma-separated 64-char hex trusted maintainer address(es)")
	verifyFile := fs.String("verify-file", "", "Optional local downloaded binary path to verify against signed sha256sums")
	artifactName := fs.String("artifact", "", "Artifact key inside sha256sums (defaults to basename of -verify-file)")
	jsonOut := fs.Bool("json", false, "Emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *manifestSrc == "" || *trustedCSV == "" {
		fmt.Fprintln(os.Stderr, "usage: noegesis-node check-update -manifest <path-or-url> -trusted-signer <64-hex-addr> [-verify-file <binary>]")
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
			fmt.Fprintf(os.Stderr, "invalid trusted-signer address %q (expected noe1_<64-hex> or 64-char hex)\n", raw)
			return 2
		}
		trusted = append(trusted, addr)
	}

	manifest, err := node.LoadReleaseManifest(*manifestSrc)
	if err != nil {
		fmt.Fprintf(os.Stderr, "check-update error: %v\n", err)
		return 1
	}
	report, err := node.CheckUpdate(p2p.CurrentProtocolVersion, p2p.CurrentClientVersion, manifest, trusted)
	if err != nil {
		fmt.Fprintf(os.Stderr, "SECURITY VERIFICATION FAILED: %v\n", err)
		return 1
	}

	if *verifyFile != "" {
		key := *artifactName
		if key == "" {
			key = filepath.Base(*verifyFile)
		}
		expected, ok := manifest.SHA256Sums[key]
		if !ok {
			fmt.Fprintf(os.Stderr, "SECURITY VERIFICATION FAILED: artifact %q not listed in signed sha256sums\n", key)
			return 1
		}
		if err := node.VerifyBinarySHA256(*verifyFile, expected); err != nil {
			fmt.Fprintf(os.Stderr, "SECURITY VERIFICATION FAILED: %v\n", err)
			return 1
		}
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
		return 0
	}

	fmt.Printf("Signature : VERIFIED (FIPS 204 ML-DSA-65 | signer=%s)\n", report.SignerAddress)
	fmt.Printf("Status    : %s\n", report.Status)
	fmt.Printf("Local     : %s (protocol v%d)\n", report.LocalClient, report.LocalProtocol)
	fmt.Printf("Latest    : v%s (protocol v%d, min_peer=v%d, network=%s)\n",
		report.LatestVersion, report.LatestProtocol, report.MinPeerVersion, report.NetworkID)
	if report.ReleaseURL != "" {
		fmt.Printf("Release   : %s\n", report.ReleaseURL)
	}
	if *verifyFile != "" {
		fmt.Printf("Binary    : SHA-256 VERIFIED (%s)\n", *verifyFile)
	}
	fmt.Println("Note      : Read-only verification complete. Noegesis never auto-executes remote code.")
	return 0
}

func runGenesisCeremony(args []string) int {
	fs := flag.NewFlagSet("genesis", flag.ContinueOnError)
	network := fs.String("network", node.NetworkTestnet, "Zero-premine network: testnet or mainnet")
	anchor := fs.String("anchor", "", "Public external anchor proving zero pre-mining (e.g. latest Bitcoin block hash + headline)")
	committeeFile := fs.String("committee", "", "Optional public-key-only bft-committee.json to embed in genesis.json and commit into GenesisHash (SPEC-003 §3.8)")
	ts := fs.Int64("unix", time.Now().Unix(), "Agreed launch Unix timestamp")
	outPath := fs.String("out", "", "Optional file path to write genesis.json (prints to stdout if empty)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	var committee []node.ValidatorPubEntry
	if *committeeFile != "" {
		entries, err := node.LoadBFTCommitteeEntries(*committeeFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "genesis ceremony committee error: %v\n", err)
			return 2
		}
		committee = entries
	}
	spec, err := node.BuildFairLaunchGenesisWithCommittee(*network, *anchor, *ts, committee)
	if err != nil {
		fmt.Fprintf(os.Stderr, "genesis ceremony error: %v\n", err)
		fmt.Fprintln(os.Stderr, "usage: noegesis-node genesis -network testnet|mainnet -anchor \"btc:<blockhash> | <public headline>\" [-committee bft-committee.json] [-out genesis.json]")
		return 2
	}
	raw, _ := json.MarshalIndent(spec, "", "  ")
	raw = append(raw, '\n')
	if *outPath != "" {
		if err := os.WriteFile(*outPath, raw, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write %s error: %v\n", *outPath, err)
			return 1
		}
		fmt.Printf("Fair-Launch Genesis written -> %s\n", *outPath)
		fmt.Printf("  Network     : %s (%s) | TotalGenesis = 0 NOE\n", spec.Network, spec.NetworkID)
		fmt.Printf("  Anchor      : %s\n", spec.ExternalAnchor)
		if len(spec.GenesisCommittee) > 0 {
			fmt.Printf("  Committee   : %d validators | hash=%s\n", len(spec.GenesisCommittee), spec.GenesisCommitteeHash)
		}
		fmt.Printf("  GenesisHash : %s\n", spec.GenesisHash)
		fmt.Printf("  CorpusRoot  : %s\n", spec.CorpusRoot)
		return 0
	}
	_, _ = os.Stdout.Write(raw)
	return 0
}

func runVerifyGenesis(args []string) int {
	fs := flag.NewFlagSet("verify-genesis", flag.ContinueOnError)
	filePath := fs.String("file", "", "Path to genesis.json to verify")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *filePath == "" {
		fmt.Fprintln(os.Stderr, "usage: noegesis-node verify-genesis -file genesis.json")
		return 2
	}
	spec, err := node.LoadGenesisFile(*filePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "GENESIS VERIFICATION FAILED: %v\n", err)
		return 1
	}
	fmt.Printf("GENESIS VERIFIED (file integrity only): %s (%s) | zero_premine=%v | genesis=%s | anchor=%q\n",
		spec.Network, spec.NetworkID, spec.ZeroPremine, spec.GenesisHash[:16]+"...", spec.ExternalAnchor)
	fmt.Println("Note: verify-genesis checks internal file hash consistency ONLY (zero network I/O). Independently verify the external anchor (e.g. Bitcoin block height, hash, and timestamp > public announcement time) before trusting a fair-launch claim.")
	return 0
}

func runValidatorPubKey(args []string) int {
	fs := flag.NewFlagSet("validator-pubkey", flag.ContinueOnError)
	keyFile := fs.String("validator-key", "", "Path to local validator key JSON (noegesis-wallet wallet.json or seed file)")
	seed := fs.String("validator-seed", "", "Deterministic validator seed label or 64-char hex seed")
	powerNOE := fs.Uint64("power-noe", 100, "Validator voting power in whole NOE (default 100)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	var kp *ncrypto.KeyPair
	var err error
	if *keyFile != "" {
		kp, err = node.ValidatorKeyFromFile(*keyFile)
	} else if *seed != "" {
		kp, err = node.ValidatorKeyFromSeed(*seed)
	} else {
		fmt.Fprintln(os.Stderr, "usage: noegesis-node validator-pubkey (-validator-key <wallet.json> | -validator-seed <seed>) [-power-noe 100]")
		return 2
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "validator-pubkey error: %v\n", err)
		return 1
	}
	entry := node.FormatValidatorPubEntry(kp, (*powerNOE)*protocol.NoetsPerNOE)
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(entry)
	fmt.Fprintln(os.Stderr, "# Next steps for this public-only validator descriptor:")
	fmt.Fprintln(os.Stderr, "#   - Genesis ceremony (new cluster): share this JSON with peer operators, combine into `bft-committee.json`, embed it via `noegesis-node genesis -network testnet|mainnet -anchor ... -committee bft-committee.json -out genesis.json`, and boot with `-genesis-file genesis.json -validator-key <your-wallet.json>`.")
	fmt.Fprintln(os.Stderr, "#   - Joining an existing network permissionlessly: you do NOT need bft-committee.json — acquire >=100 NOE and run `noegesis-wallet stake -wallet <your-wallet.json> -amount 100 -node http://127.0.0.1:8090`.")
	return 0
}

func runSignRelease(args []string) int {
	fs := flag.NewFlagSet("sign-release", flag.ContinueOnError)
	keyFile := fs.String("key", "", "Path to maintainer ML-DSA-65 key file (noegesis-wallet wallet.json or 64-hex seed)")
	version := fs.String("version", "", "Release semver string without leading 'v' (e.g. 0.8.1)")
	protoVer := fs.Uint("protocol", uint(p2p.CurrentProtocolVersion), "P2P wire protocol version")
	minPeer := fs.Uint("min-peer", uint(p2p.DefaultMinPeerVersion), "Minimum compatible peer protocol version")
	networkID := fs.String("network-id", "noegesis-testnet-1", "Target network ID")
	releaseURL := fs.String("release-url", "", "Public release URL (e.g. https://github.com/noegesis/noegesis/releases/tag/v0.8.1)")
	sumsFile := fs.String("sha256sums", "", "Path to SHA256SUMS.txt listing `<64-hex>  <filename>` entries")
	notes := fs.String("notes", "", "Short release summary")
	outPath := fs.String("out", "", "Output path for signed JSON manifest (defaults to stdout)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *keyFile == "" || *version == "" || *sumsFile == "" {
		fmt.Fprintln(os.Stderr, "usage: noegesis-node sign-release -key <wallet.json> -version 0.8.1 -sha256sums SHA256SUMS.txt [-release-url <url>] [-out release-manifest.json]")
		return 2
	}
	kp, err := node.ValidatorKeyFromFile(*keyFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sign-release key error: %v\n", err)
		return 1
	}
	rawSums, err := os.ReadFile(*sumsFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sign-release read %s: %v\n", *sumsFile, err)
		return 1
	}
	sums := make(map[string]string)
	for _, line := range strings.Split(string(rawSums), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && len(fields[0]) == 64 {
			sums[filepath.Base(fields[1])] = strings.ToLower(fields[0])
		}
	}
	if len(sums) == 0 {
		fmt.Fprintf(os.Stderr, "sign-release error: no valid sha256 entries found in %s\n", *sumsFile)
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
		fmt.Fprintf(os.Stderr, "sign-release error: %v\n", err)
		return 1
	}
	raw, _ := json.MarshalIndent(manifest, "", "  ")
	raw = append(raw, '\n')
	if *outPath != "" {
		if err := os.WriteFile(*outPath, raw, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write %s: %v\n", *outPath, err)
			return 1
		}
		fmt.Printf("Signed ReleaseManifest written -> %s\n", *outPath)
		fmt.Printf("  Version       : v%s (proto v%d, artifacts=%d)\n", manifest.Version, manifest.ProtocolVersion, len(sums))
		fmt.Printf("  TrustedSigner : %s\n", kp.Address.Hex())
		return 0
	}
	_, _ = os.Stdout.Write(raw)
	return 0
}

func runVersion() int {
	fmt.Printf("client_version : %s\n", p2p.CurrentClientVersion)
	fmt.Printf("build_version  : %s\n", p2p.BuildVersion)
	fmt.Printf("build_commit   : %s\n", p2p.ShortCommit())
	fmt.Printf("protocol_ver   : v%d\n", p2p.CurrentProtocolVersion)
	return 0
}

func runHealthcheck(args []string) int {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	targetURL := fs.String("url", "http://127.0.0.1:8090/api/status", "Node /api/status URL to probe")
	timeout := fs.Duration("timeout", 3*time.Second, "HTTP probe timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	client := &http.Client{Timeout: *timeout}
	resp, err := client.Get(*targetURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "healthcheck failed: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		fmt.Fprintf(os.Stderr, "healthcheck read failed: %v\n", err)
		return 1
	}
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "healthcheck unhealthy: HTTP %d (%s)\n", resp.StatusCode, strings.TrimSpace(string(body)))
		return 1
	}
	var st struct {
		GenesisHash   string `json:"genesis_hash"`
		Network       string `json:"network"`
		Height        uint64 `json:"height"`
		ClientVersion string `json:"client_version"`
	}
	if err := json.Unmarshal(body, &st); err != nil || st.GenesisHash == "" {
		fmt.Fprintf(os.Stderr, "healthcheck invalid /api/status payload\n")
		return 1
	}
	fmt.Printf("ok network=%s height=%d genesis=%s client=%s\n", st.Network, st.Height, st.GenesisHash[:min(16, len(st.GenesisHash))], st.ClientVersion)
	return 0
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "--version", "-version":
			os.Exit(runVersion())
		case "healthcheck":
			os.Exit(runHealthcheck(os.Args[2:]))
		case "check-update":
			os.Exit(runCheckUpdate(os.Args[2:]))
		case "sign-release":
			os.Exit(runSignRelease(os.Args[2:]))
		case "genesis":
			os.Exit(runGenesisCeremony(os.Args[2:]))
		case "verify-genesis":
			os.Exit(runVerifyGenesis(os.Args[2:]))
		case "validator-pubkey":
			os.Exit(runValidatorPubKey(os.Args[2:]))
		}
	}

	network := flag.String("network", node.NetworkDevnet, "Network mode: devnet (local demo accounts), testnet (zero-premine, 10-block epoch), or mainnet (zero-premine, 7-day epoch)")
	genesisAnchor := flag.String("genesis-anchor", "", "Optional public fair-launch anchor string (e.g. Bitcoin block hash + headline)")
	genesisFile := flag.String("genesis-file", "", "Optional verified genesis.json path produced by `noegesis-node genesis`")
	addr := flag.String("addr", "127.0.0.1:8090", "HTTP listen address for Noegesis Superintelligence Studio")
	dataDir := flag.String("data-dir", "", "Optional directory for persistent blocks.log WAL and open-source brains/*.noe exports")
	p2pAddr := flag.String("p2p-addr", "", "Optional TCP P2P listen address (127.0.0.1:9090 local-only, or 0.0.0.0:9090 for LAN/public inbound peers; omitting dials outbound-only)")
	p2pAdvertise := flag.String("p2p-advertise", "", "Optional dialable host:port advertised to peers for PEX behind 0.0.0.0/NAT (e.g. seed1.noegesis.com:9090)")
	peersCSV := flag.String("peers", "", "Optional comma-separated remote P2P peer addresses (e.g. 127.0.0.1:9090)")
	dnsSeedsCSV := flag.String("dns-seeds", "", "Optional comma-separated DNS seed hostnames (defaults to built-in network seeds on testnet/mainnet when -peers is empty)")
	noDefaultSeeds := flag.Bool("no-default-seeds", false, "Disable built-in default DNS seeds on testnet/mainnet")
	realityFeedsCSV := flag.String("reality-feeds", "", "Optional comma-separated Layer 1 Atom feeds for H_exam assembly (source=https://...,source=https://...)")
	realityCutoffHours := flag.Int("reality-cutoff-hours", 168, "Lookback cutoff window in hours when fetching -reality-feeds")
	validatorKeyFile := flag.String("validator-key", "", "Optional local ML-DSA-65 validator key file (noegesis-wallet wallet.json; required for testnet/mainnet validators)")
	validatorSeed := flag.String("validator-seed", "", "Optional deterministic validator seed label (devnet or -allow-insecure-demo-seeds ONLY)")
	bftCommitteeFile := flag.String("bft-committee", "", "Devnet-only path to public-key-only BFT committee JSON file (on testnet/mainnet embed in genesis.json via `noegesis-node genesis -committee ...`)")
	bftCommitteeSeedsCSV := flag.String("bft-committee-seeds", "", "Optional comma-separated deterministic BFT committee seed labels (devnet or -allow-insecure-demo-seeds ONLY)")
	allowInsecureDemoSeeds := flag.Bool("allow-insecure-demo-seeds", false, "Allow publicly derivable label validator seeds on testnet/mainnet strictly for local single-machine demos (NEVER use in production)")
	bftInterval := flag.Duration("bft-interval", 0, "Optional autonomous cross-process BFT proposer interval (e.g. 2s, 10s, 60s)")
	dynamicBFT := flag.Bool("dynamic-bft", false, "Enable permissionless TxValidatorStake dynamic BFT committee activation")
	synapseRelay := flag.String("synapse-relay", "", "Optional outbound Synapse Pulse edge relay URL (e.g. https://noegesis.com/synapse/ingest)")
	corsOriginsCSV := flag.String("cors-origin", "", "Optional comma-separated explicit allowed CORS origins (default disabled; wildcard '*' is rejected)")
	allowedHostsCSV := flag.String("allowed-hosts", "", "Optional comma-separated extra allowed HTTP Host hostnames (loopback localhost/127.0.0.1/::1 always allowed)")
	nodeID := flag.String("node-id", "noegesis-node", "Human-readable P2P peer identifier")
	flag.Parse()

	splitCSV := func(csv string) []string {
		var out []string
		for _, item := range strings.Split(csv, ",") {
			if item = strings.TrimSpace(item); item != "" {
				out = append(out, item)
			}
		}
		return out
	}

	var realityFeeds map[string]string
	for _, entry := range splitCSV(*realityFeedsCSV) {
		if eq := strings.IndexByte(entry, '='); eq > 0 && eq < len(entry)-1 {
			if realityFeeds == nil {
				realityFeeds = make(map[string]string)
			}
			realityFeeds[strings.TrimSpace(entry[:eq])] = strings.TrimSpace(entry[eq+1:])
		}
	}

	valSeed := strings.TrimSpace(*validatorSeed)
	if valSeed == "" && *validatorKeyFile == "" {
		valSeed = strings.TrimSpace(os.Getenv("NOEGESIS_VALIDATOR_SEED"))
	}

	peers := splitCSV(*peersCSV)
	dnsSeeds := splitCSV(*dnsSeedsCSV)
	usedDefaultSeeds := false
	if netSpec, nerr := node.ResolveNetwork(*network); nerr == nil && netSpec.Mode != node.NetworkDevnet {
		if len(peers) == 0 && len(dnsSeeds) == 0 && !*noDefaultSeeds && *genesisAnchor == "" && *genesisFile == "" && len(netSpec.DefaultDNSSeeds) > 0 {
			dnsSeeds = append([]string(nil), netSpec.DefaultDNSSeeds...)
			usedDefaultSeeds = true
		}
	}

	allowedHosts := splitCSV(*allowedHostsCSV)
	if *addr != "" {
		allowedHosts = append(allowedHosts, *addr)
	}

	dn, err := node.NewDevnetNodeWithConfig(node.Config{
		Network:            *network,
		GenesisAnchor:      *genesisAnchor,
		GenesisFile:        *genesisFile,
		NodeID:             *nodeID,
		DataDir:            *dataDir,
		P2PAddr:            *p2pAddr,
		P2PAdvertise:       *p2pAdvertise,
		Peers:              peers,
		DNSSeeds:           dnsSeeds,
		RealityFeeds:       realityFeeds,
		RealityCutoffHours: *realityCutoffHours,
		ValidatorKeyFile:       *validatorKeyFile,
		ValidatorSeed:          valSeed,
		BFTCommitteeFile:       *bftCommitteeFile,
		BFTCommitteeSeeds:      splitCSV(*bftCommitteeSeedsCSV),
		AllowInsecureDemoSeeds: *allowInsecureDemoSeeds,
		BFTInterval:            *bftInterval,
		DynamicStakedBFT:       *dynamicBFT,
		SynapseRelayURL:    strings.TrimSpace(*synapseRelay),
		SynapseToken:       strings.TrimSpace(os.Getenv("NOEGESIS_SYNAPSE_TOKEN")),
		CORSOrigins:        splitCSV(*corsOriginsCSV),
		AllowedHosts:       allowedHosts,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "noegesis-node init error: %v\n", err)
		os.Exit(1)
	}
	defer dn.Close()

	fmt.Printf("Noegesis Living Open Superintelligence Studio listening on http://%s\n", *addr)
	fmt.Printf("Network   : %s (%s) | zero_premine=%v | genesis=%s | proto=v%d (%s, commit=%s)\n",
		dn.Network.Mode, dn.Network.NetworkID, dn.Network.ZeroPremine,
		dn.Chain.Blocks[0].Hash().Hex()[:16], p2p.CurrentProtocolVersion, p2p.CurrentClientVersion, p2p.ShortCommit())
	if dn.Identity != nil && dn.Identity.LatticeKey != nil {
		if dn.IdentityPath != "" {
			fmt.Printf("Node ID   : %s | P2P node wallet=%s (0600)\n",
				dn.Identity.LatticeKey.Address.String(), dn.IdentityPath)
		} else {
			fmt.Printf("Node ID   : %s | ephemeral P2P identity (pass -data-dir to persist 0600 wallet)\n",
				dn.Identity.LatticeKey.Address.String())
		}
	}
	if *dataDir != "" {
		fmt.Printf("Data Dir  : %s (replayed height #%d, Gen #%d)\n", *dataDir, dn.Chain.Height(), len(dn.Lineage)-1)
	}
	if dn.P2PAddr() != "" {
		seedNote := ""
		if usedDefaultSeeds {
			seedNote = fmt.Sprintf(", default DNS seeds=%s", strings.Join(dnsSeeds, ","))
		}
		fmt.Printf("P2P TCP   : %s (peers connected: %d%s)\n", dn.P2PAddr(), dn.PeerCount(), seedNote)
		if strings.HasPrefix(*p2pAddr, "0.0.0.0:") || strings.HasPrefix(*p2pAddr, ":") {
			fmt.Println("P2P Notice: Listening on 0.0.0.0 exposes P2P to LAN/WAN (macOS may prompt for incoming connections). Omit -p2p-addr or bind 127.0.0.1:9090 for local-only use.")
		}
	}
	if dn.ValidatorKey != nil {
		valCount := 0
		if dn.Chain.Validators != nil {
			valCount = len(dn.Chain.Validators.Validators)
		}
		fmt.Printf("Validator : %s | BFT consensus signer (committee=%d, interval=%s, dynamic_bft=%v)\n",
			dn.ValidatorKey.Address.String(), valCount, bftInterval.String(), *dynamicBFT)
		if dn.Identity != nil && dn.Identity.LatticeKey != nil && dn.Identity.LatticeKey.Address != dn.ValidatorKey.Address {
			fmt.Println("Identity  : Validator key (BFT blocks/votes) is separate from Node ID / Miner wallets; mining rewards accrue to the client wallet used with noegesis-wallet.")
		}
	} else if dn.Network.Mode != node.NetworkDevnet {
		fmt.Fprintf(os.Stderr, "[WARNING] No BFT committee configured on %s — plain full nodes do NOT produce blocks; height stays at #%d until syncing with active BFT validators.\n",
			dn.Network.Mode, dn.ChainHeight())
	}
	fmt.Println("Studio UI : http://" + *addr + "/")
	fmt.Println("OpenAI API: GET /v1/models         | POST /v1/chat/completions")
	fmt.Println("Brain API : GET /api/brain/lineage | GET /api/brain/download | POST /api/brain/infer")
	fmt.Println("Signed TX : POST /api/tx/submit    | GET /api/tx?id=<hex> (client-signed via noegesis-wallet)")
	fmt.Println("Exam API  : GET /api/exam/current  | GET /api/exam/bundle | GET /api/exam/formal")
	fmt.Println("Next Steps:")
	fmt.Println("  1. Check sync/peers : curl -s http://" + *addr + "/api/status")
	if dn.IdentityPath != "" {
		fmt.Println("  2. Check NOE balance: noegesis-wallet balance -node http://" + *addr + " -wallet " + dn.IdentityPath)
	} else {
		fmt.Println("  2. Create wallet    : noegesis-wallet keygen -out ~/.noegesis/wallet.json")
	}
	if dn.Network.Mode == node.NetworkDevnet {
		fmt.Println("  3. Local sandbox    : open http://" + *addr + "/ and click Train Gen 1, or run: python3 sdk/python/rsi_agent.py --node http://" + *addr + " --rounds 3 --auto-advance")
	} else {
		walletHint := "~/.noegesis/wallet.json"
		if dn.IdentityPath != "" {
			walletHint = dn.IdentityPath
		}
		fmt.Println("  3. Challenge & mint : python3 sdk/python/train_ssm_miner.py --node http://" + *addr + " --wallet " + walletHint + " --train WHITEPAPER.md,README.md")
	}

	// Startup isolated-node watchdog on testnet/mainnet: warn clearly if 0 peers connect within 10s.
	if dn.Network.Mode != node.NetworkDevnet {
		go func() {
			time.Sleep(10 * time.Second)
			if dn.PeerCount() == 0 {
				fmt.Fprintf(os.Stderr, "\n[WARNING] 0 peers connected after 10s on %s — you are running an ISOLATED local chain.\n", dn.Network.Mode)
				fmt.Fprintf(os.Stderr, "          Height will remain at #%d by design (a non-validator node only syncs blocks from peers and never self-produces blocks).\n", dn.ChainHeight())
				fmt.Fprintf(os.Stderr, "          -> To join a peer        : restart with -peers <host:port>\n")
				fmt.Fprintf(os.Stderr, "          -> For local sandbox demo: restart with -network devnet\n")
				fmt.Fprintf(os.Stderr, "          -> For local 3-node BFT  : docker compose -f docker-compose.bft.yml up\n\n")
			}
		}()
	}

	if err := http.ListenAndServe(*addr, dn.Handler()); err != nil {
		fmt.Fprintf(os.Stderr, "server error: %v\n", err)
		os.Exit(1)
	}
}
