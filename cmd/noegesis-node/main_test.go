package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/node"
	"github.com/noegesis/noegesis/p2p"
)

func TestNodeCLIConventionsAndHelp(t *testing.T) {
	var out, errBuf bytes.Buffer

	// No args -> usage on stderr, exit 2 (never auto-starts devnet)
	code := runCLI(nil, strings.NewReader(""), &out, &errBuf)
	if code != 2 {
		t.Fatalf("no-args exit code = %d, want 2", code)
	}
	usage := errBuf.String()
	for _, sub := range []string{"run", "check-update", "sign-release", "genesis", "verify-genesis", "validator-pubkey", "healthcheck", "version"} {
		if !strings.Contains(usage, sub) {
			t.Fatalf("expected subcommand %q in no-args usage:\n%s", sub, usage)
		}
	}

	// -h -> usage on stdout, exit 0, and -genesis-file / -bft-committee must NOT have garbled backtick metavars
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"-h"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("-h exit code = %d, want 0 (stderr=%s)", code, errBuf.String())
	}
	help := out.String()
	if strings.Contains(help, "-genesis-file noegesis-node genesis") {
		t.Fatalf("garbled backtick metavar still present for -genesis-file:\n%s", help)
	}
	if strings.Contains(help, "-bft-committee noegesis-node genesis") {
		t.Fatalf("garbled backtick metavar still present for -bft-committee:\n%s", help)
	}

	// Subcommand -h must exit 0
	for _, sub := range []string{"run", "check-update", "sign-release", "genesis", "verify-genesis", "validator-pubkey", "healthcheck"} {
		out.Reset()
		errBuf.Reset()
		code = runCLI([]string{sub, "-h"}, strings.NewReader(""), &out, &errBuf)
		if code != 0 {
			t.Fatalf("%s -h exit code = %d, want 0 (stderr=%s)", sub, code, errBuf.String())
		}
	}
}

func TestNodeCLISecureKeyHandlingAndOperatorFlows(t *testing.T) {
	dir := t.TempDir()

	// Create a test wallet.json (same format as noegesis-wallet keygen)
	seed := ncrypto.DomainHash("node-cli-test-seed", []byte("maintainer-1"))
	acc, err := ncrypto.NewP2MRAccount(seed, 4)
	if err != nil {
		t.Fatal(err)
	}
	walletPath := filepath.Join(dir, "maintainer.json")
	walletJSON, _ := json.Marshal(map[string]any{
		"version":          1,
		"master_seed_hex":  hex.EncodeToString(seed[:]),
		"hash_tree_height": 4,
		"mldsa_address":    acc.LatticeKey.Address.String(),
	})
	if err := os.WriteFile(walletPath, walletJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. validator-pubkey with -validator-key <wallet.json>
	var out, errBuf bytes.Buffer
	code := runCLI([]string{"validator-pubkey", "-validator-key", walletPath}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("validator-pubkey failed (code=%d): %s", code, errBuf.String())
	}
	var pubEntry map[string]any
	if err := json.Unmarshal(out.Bytes(), &pubEntry); err != nil {
		t.Fatalf("unmarshal validator-pubkey output: %v (%s)", err, out.String())
	}
	if pubEntry["address"] != acc.LatticeKey.Address.String() {
		t.Fatalf("validator-pubkey address=%v, want %s", pubEntry["address"], acc.LatticeKey.Address.String())
	}

	// 2. validator-pubkey with -validator-seed emits explicit security warning
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"validator-pubkey", "-validator-seed", "demo-val-1"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("validator-pubkey -validator-seed failed: %d (%s)", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "SECURITY WARNING") {
		t.Fatalf("expected SECURITY WARNING when passing -validator-seed, got: %s", errBuf.String())
	}

	// 3. genesis rejects missing -committee, then succeeds with embedded committee + canonical anchor
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{
		"genesis",
		"-network", "testnet",
		"-anchor", "btc:950000:0000000000000000000000000000000000000000000000000000000000000001 | test-headline",
		"-out", filepath.Join(dir, "genesis-nocomm.json"),
	}, strings.NewReader(""), &out, &errBuf)
	if code == 0 {
		t.Fatalf("expected committee-less genesis to fail, got code=0")
	}

	committeePath := filepath.Join(dir, "bft-committee.json")
	commRaw, _ := json.Marshal([]any{pubEntry})
	if err := os.WriteFile(committeePath, commRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	genesisPath := filepath.Join(dir, "genesis.json")
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{
		"genesis",
		"-network", "testnet",
		"-anchor", "btc:950000:0000000000000000000000000000000000000000000000000000000000000001 | test-headline",
		"-committee", committeePath,
		"-out", genesisPath,
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("genesis failed (code=%d): %s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"verify-genesis", "-file", genesisPath}, strings.NewReader(""), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "GENESIS VERIFIED") {
		t.Fatalf("verify-genesis failed (code=%d): stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}

	// 4. sign-release rejects inline 64-hex seed on CLI
	dummyBin := filepath.Join(dir, "noegesis-node-test-bin")
	if err := os.WriteFile(dummyBin, []byte("noegesis-test-artifact"), 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("noegesis-test-artifact"))
	sumsPath := filepath.Join(dir, "SHA256SUMS.txt")
	if err := os.WriteFile(sumsPath, []byte(hex.EncodeToString(sum[:])+"  noegesis-node-test-bin\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{
		"sign-release",
		"-key", hex.EncodeToString(seed[:]),
		"-version", "0.9.1",
		"-sha256sums", sumsPath,
	}, strings.NewReader(""), &out, &errBuf)
	if code == 0 || !strings.Contains(errBuf.String(), "refusing inline 64-hex private seed") {
		t.Fatalf("expected sign-release to reject inline 64-hex seed, got code=%d stderr=%s", code, errBuf.String())
	}

	// 5. sign-release succeeds via stdin (-key -) and check-update verifies manifest + binary SHA-256
	manifestPath := filepath.Join(dir, "release-manifest.json")
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{
		"sign-release",
		"-key", "-",
		"-version", "0.9.1",
		"-sha256sums", sumsPath,
		"-out", manifestPath,
	}, bytes.NewReader(walletJSON), &out, &errBuf)
	if code != 0 {
		t.Fatalf("sign-release -key - failed (code=%d): %s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{
		"check-update",
		"-manifest", manifestPath,
		"-trusted-signer", acc.LatticeKey.Address.String(),
		"-verify-file", dummyBin,
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "Signature : VERIFIED") || !strings.Contains(out.String(), "SHA-256 VERIFIED") {
		t.Fatalf("check-update failed (code=%d): stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
}

func TestInitValidatorStateCommitteeParityAndDevSolo(t *testing.T) {
	dir := t.TempDir()
	var out, errBuf bytes.Buffer

	// init-validator-state with -bft-committee-seeds v1 MUST match node startup GenesisHash.
	code := runCLI([]string{
		"init-validator-state",
		"-network", "devnet",
		"-bft-committee-seeds", "v1",
		"-data-dir", dir,
		"-genesis",
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("init-validator-state failed (code=%d): %s", code, errBuf.String())
	}
	dn, err := node.NewDevnetNodeWithConfig(node.Config{
		Network:           node.NetworkDevnet,
		DataDir:           dir,
		ValidatorSeed:     "v1",
		BFTCommitteeSeeds: []string{"v1"},
		P2PAddr:           "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("node startup with WAL initialized by init-validator-state failed: %v", err)
	}
	dn.Close()

	// -dev-solo-validator MUST be rejected on non-devnet networks.
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"run", "-network", "testnet", "-dev-solo-validator", "-data-dir", t.TempDir()}, strings.NewReader(""), &out, &errBuf)
	if code == 0 || !strings.Contains(errBuf.String(), "restricted to -network devnet") {
		t.Fatalf("expected -dev-solo-validator on testnet to fail, got code=%d stderr=%s", code, errBuf.String())
	}

	// -dev-solo-validator without -data-dir MUST be rejected.
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"run", "-network", "devnet", "-dev-solo-validator"}, strings.NewReader(""), &out, &errBuf)
	if code == 0 || !strings.Contains(errBuf.String(), "requires -data-dir") {
		t.Fatalf("expected -dev-solo-validator without -data-dir to fail, got code=%d stderr=%s", code, errBuf.String())
	}
}

// TestP1_9_HTTPServerConfiguresTimeouts verifies Architect Round-5 #10:
// noegesis-node MUST configure explicit ReadHeaderTimeout, ReadTimeout,
// WriteTimeout, and IdleTimeout on its http.Server and terminate Slowloris
// request-body stalls promptly.
func TestP1_9_HTTPServerConfiguresTimeouts(t *testing.T) {
	srv := newNodeHTTPServer("127.0.0.1:0", nil)
	if srv.ReadHeaderTimeout <= 0 {
		t.Fatalf("http.Server ReadHeaderTimeout must be > 0, got %v", srv.ReadHeaderTimeout)
	}
	if srv.ReadTimeout <= 0 {
		t.Fatalf("http.Server ReadTimeout must be > 0, got %v", srv.ReadTimeout)
	}
	if srv.WriteTimeout <= 0 {
		t.Fatalf("http.Server WriteTimeout must be > 0, got %v", srv.WriteTimeout)
	}
	if srv.IdleTimeout <= 0 {
		t.Fatalf("http.Server IdleTimeout must be > 0, got %v", srv.IdleTimeout)
	}

	// Adversarial Slowloris body-stall test against real TCP http.Server
	dn, err := node.NewDevnetNode()
	if err != nil {
		t.Fatal(err)
	}
	defer dn.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	liveSrv := newNodeHTTPServer(ln.Addr().String(), dn.Handler())
	liveSrv.ReadTimeout = 250 * time.Millisecond
	liveSrv.WriteTimeout = 2 * time.Second
	go func() { _ = liveSrv.Serve(ln) }()
	defer liveSrv.Close()

	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Send complete HTTP headers declaring a 1024-byte JSON body, then send 1 byte and stall!
	req := "POST /api/tx/submit HTTP/1.1\r\n" +
		"Host: " + ln.Addr().String() + "\r\n" +
		"Content-Type: application/json\r\n" +
		"Content-Length: 1024\r\n" +
		"\r\n{"
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	start := time.Now()
	respBytes, readErr := io.ReadAll(conn)
	elapsed := time.Since(start)
	if readErr != nil && elapsed >= 1800*time.Millisecond {
		t.Fatalf("Slowloris POST body stalled past ReadTimeout (elapsed=%v, err=%v)", elapsed, readErr)
	}
	if len(respBytes) > 0 && !strings.Contains(string(respBytes), "400 Bad Request") && !strings.Contains(string(respBytes), "408 Request Timeout") {
		t.Fatalf("unexpected response to Slowloris body stall: %q", string(respBytes))
	}
}

// TestP1_6_MinPeerFloorEnforcedAtWireV9 verifies Round-7 Architect P1 #6:
// -min-peer < 9 MUST be rejected in sign-release, node startup config, and
// p2p.Peer.SetProtocolIdentity (hard Wire v9 floor).
func TestP1_6_MinPeerFloorEnforcedAtWireV9(t *testing.T) {
	dir := t.TempDir()
	seed := ncrypto.DomainHash("p1-6-min-peer-seed", []byte("release-signer"))
	acc, err := ncrypto.NewP2MRAccount(seed, 4)
	if err != nil {
		t.Fatal(err)
	}
	walletJSON, _ := json.Marshal(map[string]any{
		"version":          1,
		"master_seed_hex":  hex.EncodeToString(seed[:]),
		"hash_tree_height": 4,
		"mldsa_address":    acc.LatticeKey.Address.String(),
	})
	dummyBin := filepath.Join(dir, "dummy-bin")
	if err := os.WriteFile(dummyBin, []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("payload"))
	sumsPath := filepath.Join(dir, "SHA256SUMS.txt")
	if err := os.WriteFile(sumsPath, []byte(hex.EncodeToString(sum[:])+"  dummy-bin\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. sign-release -min-peer 9 MUST fail (Wire v10 floor).
	var out, errBuf bytes.Buffer
	code := runCLI([]string{
		"sign-release",
		"-key", "-",
		"-version", "0.9.1",
		"-min-peer", "9",
		"-sha256sums", sumsPath,
	}, bytes.NewReader(walletJSON), &out, &errBuf)
	if code == 0 || !strings.Contains(errBuf.String(), "must be >= 10") {
		t.Fatalf("expected sign-release -min-peer 9 to fail with >= 10 error, got code=%d stderr=%s", code, errBuf.String())
	}

	// 2. node.NewDevnetNodeWithConfig with MinPeerVersion=9 MUST fail.
	if _, err := node.NewDevnetNodeWithConfig(node.Config{
		Network:        node.NetworkDevnet,
		MinPeerVersion: 9,
		P2PAddr:        "127.0.0.1:0",
	}); err == nil || !strings.Contains(err.Error(), "must be >= 10") {
		t.Fatalf("expected NewDevnetNodeWithConfig(MinPeerVersion=9) to fail, got err=%v", err)
	}

	// 3. p2p.PeerNode.SetProtocolIdentity refuses lowering MinPeerVersion below 10.
	if p2p.DefaultMinPeerVersion != 10 {
		t.Fatalf("DefaultMinPeerVersion = %d, want 10", p2p.DefaultMinPeerVersion)
	}
	dn, err := node.NewDevnetNode()
	if err != nil {
		t.Fatal(err)
	}
	defer dn.Close()
	peer := p2p.NewPeerNode("test-peer", dn.Chain)
	peer.SetProtocolIdentity("noegesis-devnet-0", p2p.CurrentProtocolVersion, 9, "test/0.9.1")
	if peer.MinPeerVersion < p2p.DefaultMinPeerVersion {
		t.Fatalf("SetProtocolIdentity lowered MinPeerVersion to %d (< %d)", peer.MinPeerVersion, p2p.DefaultMinPeerVersion)
	}
}
