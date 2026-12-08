package main

import (
	"bytes"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/noegesis/noegesis/node"
)

func TestWalletCLIKeygenBalanceSendAndP2MRTripwire(t *testing.T) {
	dir := t.TempDir()
	wPath := filepath.Join(dir, "wallet.json")
	sigLat := filepath.Join(dir, "sig-lat.json")
	sigHash := filepath.Join(dir, "sig-hash.json")

	// 1. Keygen P2MR wallet
	var out, errBuf bytes.Buffer
	if err := run([]string{"keygen", "-out", wPath, "-hash-height", "3"}, &out, &errBuf); err != nil {
		t.Fatalf("keygen failed: %v", err)
	}
	if !strings.Contains(out.String(), "P2MR Address") {
		t.Fatalf("unexpected keygen output: %s", out.String())
	}

	wf, _, err := loadWallet(wPath)
	if err != nil {
		t.Fatal(err)
	}

	// 2. Sign with Lattice leaf & Pure SHA-256 Hash leaf, then verify normal vs -tripwire!
	const msg = "Noegesis P2MR wallet test"
	out.Reset()
	if err := run([]string{"sign-p2mr", "-wallet", wPath, "-leaf", "lattice", "-msg", msg, "-out", sigLat}, &out, &errBuf); err != nil {
		t.Fatalf("sign-p2mr lattice failed: %v", err)
	}
	out.Reset()
	if err := run([]string{"sign-p2mr", "-wallet", wPath, "-leaf", "hash", "-msg", msg, "-out", sigHash}, &out, &errBuf); err != nil {
		t.Fatalf("sign-p2mr hash failed: %v", err)
	}

	// Normal mode: lattice verifies
	out.Reset()
	if err := run([]string{"verify-p2mr", "-address", wf.P2MRAddressHex, "-msg", msg, "-sig", sigLat}, &out, &errBuf); err != nil {
		t.Fatalf("verify-p2mr lattice failed: %v", err)
	}
	// Tripwire mode: lattice MUST fail, pure SHA-256 hash MUST succeed!
	if err := run([]string{"verify-p2mr", "-address", wf.P2MRAddressHex, "-msg", msg, "-sig", sigLat, "-tripwire"}, &out, &errBuf); err == nil {
		t.Fatalf("expected lattice leaf to fail under -tripwire")
	}
	out.Reset()
	if err := run([]string{"verify-p2mr", "-address", wf.P2MRAddressHex, "-msg", msg, "-sig", sigHash, "-tripwire"}, &out, &errBuf); err != nil {
		t.Fatalf("expected pure SHA-256 hash leaf to pass under -tripwire: %v", err)
	}

	// 3. Query live node balance & send NOE transfer via CLI
	dn, err := node.NewDevnetNode()
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(dn.Handler())
	defer srv.Close()

	out.Reset()
	if err := run([]string{"balance", "-node", srv.URL, "-name", "Alice"}, &out, &errBuf); err != nil {
		t.Fatalf("balance query failed: %v", err)
	}
	if !strings.Contains(out.String(), "1000.0000 NOE") {
		t.Fatalf("unexpected Alice balance output: %s", out.String())
	}

	out.Reset()
	if err := run([]string{"send", "-node", srv.URL, "-from", "Alice", "-to", "VerifierBob", "-amount", "25"}, &out, &errBuf); err != nil {
		t.Fatalf("send failed: %v", err)
	}
	if !strings.Contains(out.String(), "TxID:") {
		t.Fatalf("unexpected send output: %s", out.String())
	}
}
