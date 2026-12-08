// Command noegesis-wallet is a zero-dependency post-quantum CLI wallet for
// Noegesis (NOE). It supports generating P2MR dual-leaf accounts (ML-DSA-65 +
// pure SHA-256 WOTS+ Merkle fallback), querying live NOE balances from any
// node, submitting fast-layer transfers, and signing/verifying P2MR proofs.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

type walletFile struct {
	Version        int    `json:"version"`
	MasterSeedHex  string `json:"master_seed_hex"`
	HashTreeHeight uint8  `json:"hash_tree_height"`
	HashNextIndex  uint32 `json:"hash_next_index"`
	P2MRAddress    string `json:"p2mr_address"`
	P2MRAddressHex string `json:"p2mr_address_hex"`
	MLDSAAddress   string `json:"mldsa_address"`
	MLDSAAddressHex string `json:"mldsa_address_hex"`
}

func defaultWalletPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "wallet.json"
	}
	return filepath.Join(home, ".noegesis", "wallet.json")
}

func loadWallet(path string) (*walletFile, *ncrypto.P2MRAccount, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var wf walletFile
	if err := json.Unmarshal(raw, &wf); err != nil {
		return nil, nil, err
	}
	seedBytes, err := hex.DecodeString(wf.MasterSeedHex)
	if err != nil || len(seedBytes) != 32 {
		return nil, nil, errors.New("wallet: invalid 32-byte master_seed_hex")
	}
	var seed [32]byte
	copy(seed[:], seedBytes)
	acc, err := ncrypto.NewP2MRAccount(seed, wf.HashTreeHeight)
	if err != nil {
		return nil, nil, err
	}
	acc.HashKey.NextIndex = wf.HashNextIndex
	return &wf, acc, nil
}

func saveWallet(path string, wf *walletFile) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(wf, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		printUsage(stderr)
		return errors.New("missing subcommand")
	}

	switch args[0] {
	case "keygen":
		return cmdKeygen(args[1:], stdout)
	case "address":
		return cmdAddress(args[1:], stdout)
	case "balance":
		return cmdBalance(args[1:], stdout)
	case "send":
		return cmdSend(args[1:], stdout)
	case "sign-p2mr":
		return cmdSignP2MR(args[1:], stdout)
	case "verify-p2mr":
		return cmdVerifyP2MR(args[1:], stdout)
	case "-h", "--help", "help":
		printUsage(stdout)
		return nil
	default:
		printUsage(stderr)
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `Noegesis (NOE) Zero-Dependency Post-Quantum CLI Wallet

Usage:
  noegesis-wallet keygen      [-out wallet.json] [-hash-height 4]
  noegesis-wallet address     [-wallet wallet.json]
  noegesis-wallet balance     [-node http://127.0.0.1:8090] [-name Alice | -address noe1_... | -wallet wallet.json]
  noegesis-wallet send        [-node http://127.0.0.1:8090] -from Alice -to VerifierBob -amount 10
  noegesis-wallet sign-p2mr   [-wallet wallet.json] [-leaf lattice|hash|hybrid] -msg "text" [-out sig.json]
  noegesis-wallet verify-p2mr -address <64-hex> -msg "text" -sig sig.json [-tripwire]`)
}

func cmdKeygen(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", defaultWalletPath(), "Output wallet JSON file path (mode 0600)")
	height := fs.Uint("hash-height", 4, "Pure SHA-256 WOTS+ backup Merkle tree height [1..10] (2^H slots)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return err
	}
	acc, err := ncrypto.NewP2MRAccount(seed, uint8(*height))
	if err != nil {
		return err
	}

	wf := &walletFile{
		Version:         1,
		MasterSeedHex:   hex.EncodeToString(seed[:]),
		HashTreeHeight:  uint8(*height),
		HashNextIndex:   0,
		P2MRAddress:     acc.Address.String(),
		P2MRAddressHex:  acc.Address.Hex(),
		MLDSAAddress:    acc.LatticeKey.Address.String(),
		MLDSAAddressHex: acc.LatticeKey.Address.Hex(),
	}
	if err := saveWallet(*out, wf); err != nil {
		return err
	}

	fmt.Fprintf(stdout, "Generated Post-Quantum P2MR Wallet -> %s (0600)\n", *out)
	fmt.Fprintf(stdout, "  P2MR Address (Merkle Root) : %s\n", wf.P2MRAddress)
	fmt.Fprintf(stdout, "  P2MR Hex                   : %s\n", wf.P2MRAddressHex)
	fmt.Fprintf(stdout, "  ML-DSA-65 Fast Address     : %s\n", wf.MLDSAAddress)
	fmt.Fprintf(stdout, "  SHA-256 WOTS+ Backup Slots : %d (height=%d)\n", 1<<wf.HashTreeHeight, wf.HashTreeHeight)
	return nil
}

func cmdAddress(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("address", flag.ContinueOnError)
	walletPath := fs.String("wallet", defaultWalletPath(), "Wallet JSON file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	wf, acc, err := loadWallet(*walletPath)
	if err != nil {
		return err
	}
	totalSlots := uint32(1) << wf.HashTreeHeight
	remSlots := uint32(0)
	if wf.HashNextIndex < totalSlots {
		remSlots = totalSlots - wf.HashNextIndex
	}
	fmt.Fprintf(stdout, "P2MR Address       : %s (%s)\n", acc.Address.String(), acc.Address.Hex())
	fmt.Fprintf(stdout, "ML-DSA-65 Address  : %s (%s)\n", acc.LatticeKey.Address.String(), acc.LatticeKey.Address.Hex())
	fmt.Fprintf(stdout, "SHA-256 Hash Root  : %s\n", acc.HashKey.Root.Hex())
	fmt.Fprintf(stdout, "WOTS+ Backup Slots : %d / %d remaining\n", remSlots, totalSlots)
	return nil
}

func cmdBalance(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("balance", flag.ContinueOnError)
	nodeURL := fs.String("node", "http://127.0.0.1:8090", "Noegesis node HTTP URL")
	name := fs.String("name", "", "Account name (e.g. PyTorchMiner, Alice)")
	addr := fs.String("address", "", "Account address (noe1_... or 64-hex)")
	walletPath := fs.String("wallet", "", "Optional wallet JSON file to query its ML-DSA address")
	if err := fs.Parse(args); err != nil {
		return err
	}

	q := url.Values{}
	if *name != "" {
		q.Set("name", *name)
	} else if *addr != "" {
		q.Set("address", *addr)
	} else if *walletPath != "" {
		wf, _, err := loadWallet(*walletPath)
		if err != nil {
			return err
		}
		q.Set("address", wf.MLDSAAddressHex)
	} else {
		return errors.New("specify -name, -address, or -wallet")
	}

	endpoint := fmt.Sprintf("%s/api/balance?%s", *nodeURL, q.Encode())
	resp, err := http.Get(endpoint)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("node error (%d): %s", resp.StatusCode, string(body))
	}

	var res struct {
		Name          string  `json:"name"`
		Address       string  `json:"address"`
		LiquidNOE     float64 `json:"liquid_noe"`
		LockedNOE     float64 `json:"locked_noe"`
		TotalNOE      float64 `json:"total_noe"`
		Nonce         uint64  `json:"nonce"`
		Height        uint64  `json:"height"`
		TipHash       string  `json:"tip_hash"`
		ChainVerified bool    `json:"chain_verified"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		return err
	}

	fmt.Fprintf(stdout, "Account        : %s (%s)\n", res.Name, res.Address)
	fmt.Fprintf(stdout, "Liquid NOE     : %.4f NOE\n", res.LiquidNOE)
	fmt.Fprintf(stdout, "Locked Bond    : %.4f NOE\n", res.LockedNOE)
	fmt.Fprintf(stdout, "Total NOE      : %.4f NOE\n", res.TotalNOE)
	fmt.Fprintf(stdout, "Nonce          : %d\n", res.Nonce)
	fmt.Fprintf(stdout, "Chain State    : Height #%d | Tip %s | Verified=%v\n", res.Height, res.TipHash[:16], res.ChainVerified)
	return nil
}

func cmdSend(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("send", flag.ContinueOnError)
	nodeURL := fs.String("node", "http://127.0.0.1:8090", "Noegesis node HTTP URL")
	from := fs.String("from", "", "Sender account name")
	to := fs.String("to", "", "Recipient account name")
	amount := fs.Float64("amount", 0, "Amount in NOE")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *from == "" || *to == "" || *amount <= 0 {
		return errors.New("specify -from, -to, and positive -amount")
	}

	payload, _ := json.Marshal(map[string]any{
		"from":       *from,
		"to":         *to,
		"amount_noe": *amount,
	})
	resp, err := http.Post(*nodeURL+"/api/tx/transfer", "application/json", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("transfer failed (%d): %s", resp.StatusCode, string(body))
	}
	var out struct {
		TxID string `json:"tx_id"`
	}
	_ = json.Unmarshal(body, &out)
	fmt.Fprintf(stdout, "Broadcast ML-DSA-65 Transfer: %.4f NOE (%s -> %s)\n", *amount, *from, *to)
	fmt.Fprintf(stdout, "TxID: %s\n", out.TxID)
	return nil
}

func cmdSignP2MR(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("sign-p2mr", flag.ContinueOnError)
	walletPath := fs.String("wallet", defaultWalletPath(), "Wallet JSON file path")
	leafStr := fs.String("leaf", "lattice", "Signing leaf: lattice | hash | hybrid")
	msg := fs.String("msg", "", "Message string to sign")
	outPath := fs.String("out", "", "Optional output file for JSON P2MR signature")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *msg == "" {
		return errors.New("specify -msg")
	}

	var leaf ncrypto.P2MRLeafVersion
	switch *leafStr {
	case "lattice":
		leaf = ncrypto.P2MRLeafLattice
	case "hash":
		leaf = ncrypto.P2MRLeafHashOnly
	case "hybrid":
		leaf = ncrypto.P2MRLeafHybrid
	default:
		return fmt.Errorf("invalid -leaf %q (want lattice|hash|hybrid)", *leafStr)
	}

	wf, acc, err := loadWallet(*walletPath)
	if err != nil {
		return err
	}
	sig, err := acc.Sign(leaf, []byte(*msg))
	if err != nil {
		return err
	}
	// Persist updated stateful WOTS+ slot index if hash or hybrid leaf was used
	if leaf == ncrypto.P2MRLeafHashOnly || leaf == ncrypto.P2MRLeafHybrid {
		wf.HashNextIndex = acc.HashKey.NextIndex
		if err := saveWallet(*walletPath, wf); err != nil {
			return err
		}
	}

	raw, err := json.MarshalIndent(sig, "", "  ")
	if err != nil {
		return err
	}
	if *outPath != "" {
		if err := os.WriteFile(*outPath, raw, 0o644); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Signed P2MR (%s leaf) -> %s (Account %s)\n", *leafStr, *outPath, acc.Address.String())
		return nil
	}
	_, err = stdout.Write(raw)
	return err
}

func cmdVerifyP2MR(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("verify-p2mr", flag.ContinueOnError)
	addrHex := fs.String("address", "", "64-hex P2MR account address")
	msg := fs.String("msg", "", "Original message string")
	sigPath := fs.String("sig", "", "Path to JSON P2MR signature file")
	tripwire := fs.Bool("tripwire", false, "Simulate Lattice Tripwire active (disables ML-DSA-65 leaf)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	addrBytes, err := hex.DecodeString(*addrHex)
	if err != nil || len(addrBytes) != 32 {
		return errors.New("specify 64-hex -address")
	}
	var addr ncrypto.Address
	copy(addr[:], addrBytes)

	raw, err := os.ReadFile(*sigPath)
	if err != nil {
		return err
	}
	var sig ncrypto.P2MRSignature
	if err := json.Unmarshal(raw, &sig); err != nil {
		return err
	}

	policy := ncrypto.P2MRPolicy{LatticeTripwireTripped: *tripwire}
	if err := ncrypto.VerifyP2MRSignature(addr, []byte(*msg), &sig, policy); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "VERIFIED OK: P2MR leaf=%d | Account=%s | LatticeTripwire=%v\n", sig.LeafVersion, addr.String(), *tripwire)
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
