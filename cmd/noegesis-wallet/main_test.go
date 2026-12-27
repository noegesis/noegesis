package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	_ "github.com/noegesis/noegesis/internal/legacytest/fixture" // historical HTTP testnet fixture
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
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
	if len(wf.MLDSAAddress) != 62 || !strings.HasPrefix(wf.MLDSAAddress, "noe1") {
		t.Fatalf("expected canonical 62-char Bech32m noe1... MLDSAAddress, got %q (len=%d)", wf.MLDSAAddress, len(wf.MLDSAAddress))
	}
	if _, err := ncrypto.ParseAddress(wf.MLDSAAddress); err != nil {
		t.Fatalf("MLDSAAddress failed ParseAddress: %v", err)
	}
	// Legacy raw hex address must be rejected by verify-p2mr and send!
	if err := run([]string{"verify-p2mr", "-address", wf.P2MRAddressHex, "-msg", "x", "-sig", sigLat}, &out, &errBuf); err == nil {
		t.Fatalf("expected unchecksummed hex address to be rejected by verify-p2mr")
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

	// Normal mode: lattice verifies (accepts canonical Bech32m noe1... address!)
	out.Reset()
	if err := run([]string{"verify-p2mr", "-address", wf.P2MRAddress, "-msg", msg, "-sig", sigLat}, &out, &errBuf); err != nil {
		t.Fatalf("verify-p2mr lattice failed: %v", err)
	}
	// Tripwire mode: lattice MUST fail, pure SHA-256 hash MUST succeed!
	if err := run([]string{"verify-p2mr", "-address", wf.P2MRAddress, "-msg", msg, "-sig", sigLat, "-tripwire"}, &out, &errBuf); err == nil {
		t.Fatalf("expected lattice leaf to fail under -tripwire")
	}
	// Mismatched default height (4) must reject height-3 signature (SPEC-003 §1.2).
	if err := run([]string{"verify-p2mr", "-address", wf.P2MRAddress, "-msg", msg, "-sig", sigHash, "-tripwire"}, &out, &errBuf); err == nil {
		t.Fatalf("expected height-3 hash leaf to fail under default height-4 policy")
	}
	out.Reset()
	if err := run([]string{"verify-p2mr", "-address", wf.P2MRAddress, "-msg", msg, "-sig", sigHash, "-tripwire", "-hash-height", "3"}, &out, &errBuf); err != nil {
		t.Fatalf("expected pure SHA-256 hash leaf to pass under -tripwire -hash-height 3: %v", err)
	}

	// 3. Query live node balance, client-signed send (-wallet), and client-signed stake (-wallet) via POST /api/tx/submit!
	dn, err := node.NewDevnetNodeWithConfig(node.Config{
		Network:                node.NetworkDevnet,
		DataDir:                t.TempDir(),
		ValidatorSeed:          "wallet-test-solo-val",
		BFTCommitteeSeeds:      []string{"wallet-test-solo-val"},
		InitValidatorSignState: true,
		DynamicStakedBFT:       true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dn.Close()
	// Export client-side devnet demo wallet for Alice via `noegesis-wallet devnet-key` and sign locally!
	aliceWallet := filepath.Join(dir, "alice-devnet.json")
	out.Reset()
	if err := run([]string{"devnet-key", "-name", "Alice", "-out", aliceWallet}, &out, &errBuf); err != nil {
		t.Fatalf("devnet-key Alice failed: %v", err)
	}
	_, aliceAcc, err := loadWallet(aliceWallet)
	if err != nil {
		t.Fatalf("loadWallet alice: %v", err)
	}
	if aliceAcc.LatticeKey.Address != dn.AccountAddrs["Alice"] {
		t.Fatalf("devnet-key Alice address %s != devnet genesis Alice %s", aliceAcc.LatticeKey.Address, dn.AccountAddrs["Alice"])
	}
	// Fund our newly generated local wallet with 250 NOE via a real client-signed transfer from Alice (preserving strict conservation).
	fundTx, err := ledger.NewTransferTx(aliceAcc.LatticeKey, acc.LatticeKey.Address, 250*protocol.NoetsPerNOE, node.DefaultBaseFee, 0)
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
	if err := run([]string{"send", "-node", srv.URL, "-wallet", wPath, "-to", aliceAcc.LatticeKey.Address.String(), "-amount", "10"}, &out, &errBuf); err != nil {
		t.Fatalf("client-signed send -wallet failed: %v", err)
	}
	if !strings.Contains(out.String(), "Client-Signed ML-DSA-65 Transfer") {
		t.Fatalf("unexpected client-signed send output: %s", out.String())
	}
	if _, err := dn.ProduceBlocks(1); err != nil {
		t.Fatalf("produce block after client-signed send: %v", err)
	}

	// A failed request must not tell the user how to start a signer.
	out.Reset()
	err = run([]string{"stake", "-node", srv.URL, "-wallet", wPath, "-amount", "999"}, &out, &errBuf)
	if err == nil || !strings.Contains(err.Error(), "insufficient liquid") || strings.Contains(err.Error(), "micro-PoW") || strings.Contains(out.String(), "Next Step") {
		t.Fatalf("unexpected insufficient stake guidance: %v %s", err, out.String())
	}

	// Client-signed permissionless validator stake (-wallet, 100 NOE)
	out.Reset()
	if err := run([]string{"stake", "-node", srv.URL, "-wallet", wPath, "-amount", "100"}, &out, &errBuf); err != nil {
		t.Fatalf("client-signed stake -wallet failed: %v", err)
	}
	if !strings.Contains(out.String(), "Client-Signed ML-DSA-65 TxValidatorStake") {
		t.Fatalf("unexpected stake output: %s", out.String())
	}
	for _, want := range []string{"/api/tx?id=", "validator_signing", "noegesis-node run", "-validator-key", "Never reinitialize"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in stake guidance: %s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "-dynamic-bft") || strings.Contains(out.String(), wPath) {
		t.Fatalf("obsolete flag or wallet path in stake guidance: %s", out.String())
	}
	if _, err := dn.ProduceBlocks(1); err != nil {
		t.Fatalf("produce block after client-signed stake: %v", err)
	}
	// Under CometBFT H+2 delay, stake in block H is queued in NextValidators (V_{H+2})
	// alongside the genesis bootstrap validator, and activates in Validators() after
	// one additional transition block (H+1).
	if dn.Chain.NextValidators() == nil || len(dn.Chain.NextValidators().Validators) != 2 || !dn.Chain.NextValidators().HasValidator(acc.LatticeKey.Address) {
		t.Fatalf("expected local wallet queued in NextValidators (H+2) immediately after stake block")
	}
	if _, err := dn.ProduceBlocks(1); err != nil {
		t.Fatalf("produce H+2 transition block after client-signed stake: %v", err)
	}
	if dn.Chain.Validators() == nil || len(dn.Chain.Validators().Validators) != 2 || !dn.Chain.Validators().HasValidator(acc.LatticeKey.Address) {
		t.Fatalf("expected local wallet to activate in dynamic BFT committee at H+2 after stake")
	}
}

func TestWalletCLIZeroPremineMiningEndToEnd(t *testing.T) {
	dir := t.TempDir()
	wPath := filepath.Join(dir, "miner-wallet.json")
	brainPath := filepath.Join(dir, "gen1.noe")

	var out, errBuf bytes.Buffer
	if err := run([]string{"keygen", "-out", wPath, "-hash-height", "2"}, &out, &errBuf); err != nil {
		t.Fatalf("keygen: %v", err)
	}
	_, acc, err := loadWallet(wPath)
	if err != nil {
		t.Fatal(err)
	}

	feedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var entries strings.Builder
		entries.WriteString(`<?xml version="1.0" encoding="UTF-8"?><feed xmlns="http://www.w3.org/2005/Atom">`)
		for i := 0; i < 8; i++ {
			fmt.Fprintf(&entries,
				`<entry><id>wallet-test-%s-%02d</id><published>2026-03-01T00:00:00Z</published><title>Deterministic AI Eval %s %02d</title><summary>Deterministic pure-integer compression of unfolding scientific text and open-source software commits proves information-entropy reduction on testnet epoch %d.</summary></entry>`,
				r.URL.Path, i, r.URL.Path, i, i+1)
		}
		entries.WriteString(`</feed>`)
		w.Header().Set("Content-Type", "application/atom+xml")
		_, _ = w.Write([]byte(entries.String()))
	}))
	defer feedSrv.Close()

	valKP, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("wallet-cli-e2e-val", []byte("1")))
	if err != nil {
		t.Fatal(err)
	}
	valKeyPath := filepath.Join(dir, "val.key")
	if err := os.WriteFile(valKeyPath, []byte(fmt.Sprintf("%x\n", valKP.Seed())), 0o600); err != nil {
		t.Fatal(err)
	}
	tn, err := node.NewDevnetNodeWithConfig(node.Config{
		Network:                node.NetworkTestnet,
		GenesisCommittee:       []node.ValidatorPubEntry{node.FormatValidatorPubEntry(valKP, 100*protocol.NoetsPerNOE)},
		ValidatorKeyFile:       valKeyPath,
		InitValidatorSignState: true,
		DataDir:                filepath.Join(dir, "node-data"),
		RealityFeeds: map[string]string{
			"arxiv":  feedSrv.URL + "/arxiv",
			"github": feedSrv.URL + "/github",
		},
	})
	if err != nil {
		t.Fatalf("init testnet: %v", err)
	}
	defer tn.Close()
	tn.BaseTime = 1770000000

	srv := httptest.NewServer(tn.Handler())
	defer srv.Close()

	brain := miner.TrainByteUnigram("WalletCLI-Gen1", tn.TrainCorpus, 1.0)
	brainNOE, err := miner.EncodeBrain(brain)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(brainPath, brainNOE, 0o600); err != nil {
		t.Fatal(err)
	}
	nonce := ncrypto.DomainHash("wallet-cli-nonce", []byte("ep1"))

	// 1. Client-signed 0-NOE bootstrap-commit via POST /api/tx/submit
	out.Reset()
	if err := run([]string{
		"bootstrap-commit",
		"-node", srv.URL,
		"-wallet", wPath,
		"-arch-hash", brain.ArchHash().Hex(),
		"-weight-root", brain.WeightRoot().Hex(),
		"-nonce", nonce.Hex(),
		"-json",
	}, &out, &errBuf); err != nil {
		t.Fatalf("bootstrap-commit failed: %v", err)
	}
	var bootRes map[string]any
	if err := json.Unmarshal(out.Bytes(), &bootRes); err != nil {
		t.Fatalf("unmarshal bootstrap-commit JSON: %v (%s)", err, out.String())
	}
	if bootRes["miner_address"] != acc.LatticeKey.Address.Hex() {
		t.Fatalf("unexpected miner_address: %+v", bootRes)
	}

	// 2. Advance to H_exam+1 (6 blocks)
	if _, err := tn.ProduceBlocks(6); err != nil {
		t.Fatalf("produce blocks 1..6: %v", err)
	}

	// 3. Client-signed local SPEC-001 eval + reveal via POST /api/tx/submit
	out.Reset()
	if err := run([]string{
		"reveal",
		"-node", srv.URL,
		"-wallet", wPath,
		"-brain", brainPath,
		"-nonce", nonce.Hex(),
		"-json",
	}, &out, &errBuf); err != nil {
		t.Fatalf("reveal failed: %v", err)
	}
	var revRes map[string]any
	if err := json.Unmarshal(out.Bytes(), &revRes); err != nil {
		t.Fatalf("unmarshal reveal JSON: %v (%s)", err, out.String())
	}
	if revRes["bits_per_byte"].(float64) >= 8.0 {
		t.Fatalf("expected improved bpb < 8.0, got %+v", revRes)
	}

	// 4. Finalize Epoch 1 (blocks 7..10) -> NOE minted to local client wallet!
	if _, err := tn.ProduceBlocks(4); err != nil {
		t.Fatalf("produce blocks 7..10: %v", err)
	}
	bal := tn.Chain.BalanceOf(acc.LatticeKey.Address)
	if bal == 0 {
		t.Fatalf("expected wallet to receive minted NOE after Epoch 1, got 0")
	}

	// 5. Epoch 2: Client-signed NOE-bonded `commit` via POST /api/tx/submit
	nonce2 := ncrypto.DomainHash("wallet-cli-nonce", []byte("ep2"))
	out.Reset()
	if err := run([]string{
		"commit",
		"-node", srv.URL,
		"-wallet", wPath,
		"-arch-hash", brain.ArchHash().Hex(),
		"-weight-root", brain.WeightRoot().Hex(),
		"-nonce", nonce2.Hex(),
		"-json",
	}, &out, &errBuf); err != nil {
		t.Fatalf("epoch 2 commit failed: %v", err)
	}
}

func TestWalletCLIConventionsAndUsageExamples(t *testing.T) {
	var out, errBuf bytes.Buffer

	// No args -> usage error (exits 2 in main)
	if err := run(nil, &out, &errBuf); err == nil {
		t.Fatalf("expected error when called with no args")
	}
	usage := errBuf.String()
	if strings.Contains(usage, "Alice") || strings.Contains(usage, "VerifierBob") {
		t.Fatalf("wallet usage should not use devnet named demo accounts:\n%s", usage)
	}
	if !strings.Contains(usage, "noe1...") {
		t.Fatalf("expected canonical Bech32m noe1... example in usage:\n%s", usage)
	}

	// Top-level -h and subcommand -h -> nil error (exit 0)
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"-h"}, &out, &errBuf); err != nil {
		t.Fatalf("-h returned error: %v", err)
	}
	for _, sub := range []string{"keygen", "address", "balance", "send", "stake", "unstake", "commit", "reveal"} {
		out.Reset()
		errBuf.Reset()
		if err := run([]string{sub, "-h"}, &out, &errBuf); err != nil {
			t.Fatalf("%s -h returned error: %v", sub, err)
		}
	}
}

func TestSignP2MRConcurrentNoWOTSSlotReuse(t *testing.T) {
	dir := t.TempDir()
	wPath := filepath.Join(dir, "concurrent-wallet.json")
	var out, errBuf bytes.Buffer
	if err := run([]string{"keygen", "-out", wPath, "-hash-height", "4"}, &out, &errBuf); err != nil {
		t.Fatalf("keygen failed: %v", err)
	}

	const workers = 8
	sigPaths := make([]string, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		sigPaths[i] = filepath.Join(dir, fmt.Sprintf("sig-%d.json", i))
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			var lo, le bytes.Buffer
			errs[idx] = run([]string{
				"sign-p2mr",
				"-wallet", wPath,
				"-leaf", "hash",
				"-msg", fmt.Sprintf("concurrent-msg-%d", idx),
				"-out", sigPaths[idx],
			}, &lo, &le)
		}(i)
	}
	wg.Wait()

	seenSlots := make(map[uint32]bool, workers)
	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d sign-p2mr failed: %v", i, errs[i])
		}
		raw, err := os.ReadFile(sigPaths[i])
		if err != nil {
			t.Fatalf("read sig %d: %v", i, err)
		}
		var sig ncrypto.P2MRSignature
		if err := json.Unmarshal(raw, &sig); err != nil {
			t.Fatalf("unmarshal sig %d: %v", i, err)
		}
		if sig.HashSig == nil {
			t.Fatalf("worker %d missing HashSig", i)
		}
		if seenSlots[sig.HashSig.LeafIndex] {
			t.Fatalf("CRITICAL WOTS+ SLOT REUSE under concurrency: leaf index %d signed twice!", sig.HashSig.LeafIndex)
		}
		seenSlots[sig.HashSig.LeafIndex] = true
	}

	wf, _, err := loadWallet(wPath)
	if err != nil {
		t.Fatalf("wallet corrupted after concurrent sign-p2mr: %v", err)
	}
	if wf.HashNextIndex != workers {
		t.Fatalf("HashNextIndex = %d, want %d", wf.HashNextIndex, workers)
	}
}
