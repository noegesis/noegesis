package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/node"
	"github.com/noegesis/noegesis/p2p"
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
		b, err := hex.DecodeString(raw)
		var addr ncrypto.Address
		if err != nil || len(b) != len(addr) {
			fmt.Fprintf(os.Stderr, "invalid trusted-signer hex address %q (expected 64 hex chars)\n", raw)
			return 2
		}
		copy(addr[:], b)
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

	fmt.Printf("Signature : VERIFIED (FIPS 204 ML-DSA-65 | signer=%s)\n", report.SignerAddress[:16]+"...")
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

func main() {
	if len(os.Args) > 1 && os.Args[1] == "check-update" {
		os.Exit(runCheckUpdate(os.Args[2:]))
	}

	network := flag.String("network", node.NetworkDevnet, "Network mode: devnet (local demo accounts), testnet (zero-premine, 10-block epoch), or mainnet (zero-premine, 7-day epoch)")
	addr := flag.String("addr", "127.0.0.1:8090", "HTTP listen address for Noegesis Superintelligence Studio")
	dataDir := flag.String("data-dir", "", "Optional directory for persistent blocks.log WAL and open-source brains/*.noe exports")
	p2pAddr := flag.String("p2p-addr", "", "Optional TCP P2P listen address for multi-node sync (e.g. 0.0.0.0:9090)")
	peersCSV := flag.String("peers", "", "Optional comma-separated remote P2P peer addresses (e.g. 127.0.0.1:9090)")
	dnsSeedsCSV := flag.String("dns-seeds", "", "Optional comma-separated DNS seed hostnames for automatic peer discovery (e.g. seed1.noegesis.com)")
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

	dn, err := node.NewDevnetNodeWithConfig(node.Config{
		Network:  *network,
		NodeID:   *nodeID,
		DataDir:  *dataDir,
		P2PAddr:  *p2pAddr,
		Peers:    splitCSV(*peersCSV),
		DNSSeeds: splitCSV(*dnsSeedsCSV),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "noegesis-node init error: %v\n", err)
		os.Exit(1)
	}
	defer dn.Close()

	fmt.Printf("Noegesis Living Open Superintelligence Studio listening on http://%s\n", *addr)
	fmt.Printf("Network   : %s (%s) | zero_premine=%v | genesis=%s | proto=v%d (%s)\n",
		dn.Network.Mode, dn.Network.NetworkID, dn.Network.ZeroPremine,
		dn.Chain.Blocks[0].Hash().Hex()[:16], p2p.CurrentProtocolVersion, p2p.CurrentClientVersion)
	if *dataDir != "" {
		fmt.Printf("Data Dir  : %s (replayed height #%d, Gen #%d)\n", *dataDir, dn.Chain.Height(), len(dn.Lineage)-1)
	}
	if dn.P2PAddr() != "" {
		fmt.Printf("P2P TCP   : %s (peers connected: %d)\n", dn.P2PAddr(), dn.PeerCount())
	}
	fmt.Println("Studio UI : GET /")
	fmt.Println("OpenAI API: GET /v1/models         | POST /v1/chat/completions")
	fmt.Println("Brain API : GET /api/brain/lineage | GET /api/brain/download | POST /api/brain/infer")
	fmt.Println("Miner API : GET /api/exam/current  | POST /api/miner/commit  | POST /api/miner/bootstrap_commit | POST /api/miner/reveal")
	fmt.Println("Bounty API: GET /api/bounties      | POST /api/bounties/create | POST /api/bounties/settle")
	fmt.Println("RSI Agent : python3 sdk/python/rsi_agent.py --node http://" + *addr + " --rounds 3 --auto-advance")

	if err := http.ListenAndServe(*addr, dn.Handler()); err != nil {
		fmt.Fprintf(os.Stderr, "server error: %v\n", err)
		os.Exit(1)
	}
}
