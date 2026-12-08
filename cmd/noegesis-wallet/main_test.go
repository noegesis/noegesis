package main

import (
	"bytes"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/node"
	"github.com/noegesis/noegesis/protocol"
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

	if !strings.Contains(out.String(), "BACKUP WARNING") || !strings.Contains(out.String(), "DEFAULT") {
		t.Fatalf("expected keygen default-address guidance and backup warning, got: %s", out.String())
	}

	wf, acc, err := loadWallet(wPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(wf.MLDSAAddress) != 69 || !strings.HasPrefix(wf.MLDSAAddress, "noe1_") {
		t.Fatalf("expected full canonical noe1_<64-hex> MLDSAAddress, got %q", wf.MLDSAAddress)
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

	// Normal mode: lattice verifies (accepts canonical noe1_<64-hex> address!)
	out.Reset()
	if err := run([]string{"verify-p2mr", "-address", wf.P2MRAddress, "-msg", msg, "-sig", sigLat}, &out, &errBuf); err != nil {
		t.Fatalf("verify-p2mr lattice failed: %v", err)
	}
	// Tripwire mode: lattice MUST fail, pure SHA-256 hash MUST succeed!
	if err := run([]string{"verify-p2mr", "-address", wf.P2MRAddressHex, "-msg", msg, "-sig", sigLat, "-tripwire"}, &out, &errBuf); err == nil {
		t.Fatalf("expected lattice leaf to fail under -tripwire")
	}
	out.Reset()
	if err := run([]string{"verify-p2mr", "-address", wf.P2MRAddress, "-msg", msg, "-sig", sigHash, "-tripwire"}, &out, &errBuf); err != nil {
		t.Fatalf("expected pure SHA-256 hash leaf to pass under -tripwire: %v", err)
	}

	// 3. Query live node balance, client-signed send (-wallet), and client-signed stake (-wallet) via POST /api/tx/submit!
	dn, err := node.NewDevnetNodeWithConfig(node.Config{
		Network:          node.NetworkDevnet,
		DynamicStakedBFT: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dn.Close()
	// Fund our newly generated local wallet with 250 NOE via a real signed transfer from devnet Alice (preserving strict conservation).
	fundTx, err := ledger.NewTransferTx(dn.Accounts["Alice"], acc.LatticeKey.Address, 250*protocol.NoetsPerNOE, node.DefaultBaseFee, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dn.SubmitSignedTx(fundTx); err != nil {
		t.Fatalf("submit funding tx: %v", err)
	}
	if _, err := dn.ProduceBlocks(1); err != nil {
		t.Fatalf("produce funding block: %v", err)
	}
	srv := httptest.NewServer(dn.Handler())
	defer srv.Close()

	out.Reset()
	if err := run([]string{"balance", "-node", srv.URL, "-wallet", wPath}, &out, &errBuf); err != nil {
		t.Fatalf("balance -wallet query failed: %v", err)
	}
	if !strings.Contains(out.String(), "250.0000 NOE") || !strings.Contains(out.String(), wf.MLDSAAddress) {
		t.Fatalf("unexpected wallet balance output: %s", out.String())
	}

	// Client-signed transfer (-wallet) to Alice
	out.Reset()
	if err := run([]string{"send", "-node", srv.URL, "-wallet", wPath, "-to", dn.Accounts["Alice"].Address.String(), "-amount", "10"}, &out, &errBuf); err != nil {
		t.Fatalf("client-signed send -wallet failed: %v", err)
	}
	if !strings.Contains(out.String(), "Client-Signed ML-DSA-65 Transfer") {
		t.Fatalf("unexpected client-signed send output: %s", out.String())
	}
	if _, err := dn.ProduceBlocks(1); err != nil {
		t.Fatalf("produce block after client-signed send: %v", err)
	}

	// Client-signed permissionless validator stake (-wallet, 100 NOE)
	out.Reset()
	if err := run([]string{"stake", "-node", srv.URL, "-wallet", wPath, "-amount", "100"}, &out, &errBuf); err != nil {
		t.Fatalf("client-signed stake -wallet failed: %v", err)
	}
	if !strings.Contains(out.String(), "Client-Signed ML-DSA-65 TxValidatorStake") {
		t.Fatalf("unexpected stake output: %s", out.String())
	}
	if _, err := dn.ProduceBlocks(1); err != nil {
		t.Fatalf("produce block after client-signed stake: %v", err)
	}
	if dn.Chain.Validators == nil || len(dn.Chain.Validators.Validators) != 1 || dn.Chain.Validators.Validators[0].Address != acc.LatticeKey.Address {
		t.Fatalf("expected local wallet to activate in dynamic BFT committee after stake")
	}
}
