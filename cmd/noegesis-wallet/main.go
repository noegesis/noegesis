// Command noegesis-wallet is a zero-dependency post-quantum CLI wallet for
// Noegesis (NOE). It supports generating P2MR dual-leaf accounts (ML-DSA-65 +
// pure SHA-256 WOTS+ Merkle fallback), querying live NOE balances from any
// node, submitting fast-layer transfers, and signing/verifying P2MR proofs.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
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
	"strings"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
)

type walletFile struct {
	Version         int    `json:"version"`
	MasterSeedHex   string `json:"master_seed_hex"`
	HashTreeHeight  uint8  `json:"hash_tree_height"`
	HashNextIndex   uint32 `json:"hash_next_index"`
	P2MRAddress     string `json:"p2mr_address"`
	P2MRAddressHex  string `json:"p2mr_address_hex"`
	MLDSAAddress    string `json:"mldsa_address"`
	MLDSAAddressHex string `json:"mldsa_address_hex"`
}

func defaultWalletPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		// In minimal scratch containers where HOME is unset and WORKDIR is /data,
		// relative "wallet.json" resolves directly to /data/wallet.json inside VOLUME ["/data"].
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
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(wf, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".noegesis-wallet-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	if d, derr := os.Open(dir); derr == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

var errUsage = errors.New("usage error")

func parseSubcommandFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return flag.ErrHelp
		}
		return errUsage
	}
	return nil
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		printUsage(stderr)
		return errUsage
	}

	var err error
	switch args[0] {
	case "keygen":
		err = cmdKeygen(args[1:], stdout)
	case "devnet-key":
		err = cmdDevnetKey(args[1:], stdout)
	case "address":
		err = cmdAddress(args[1:], stdout)
	case "balance":
		err = cmdBalance(args[1:], stdout)
	case "send":
		err = cmdSend(args[1:], stdout)
	case "stake":
		err = cmdStake(args[1:], stdout, false)
	case "unstake":
		err = cmdStake(args[1:], stdout, true)
	case "bootstrap-commit":
		err = cmdBootstrapCommit(args[1:], stdout)
	case "commit":
		err = cmdCommit(args[1:], stdout)
	case "reveal":
		err = cmdReveal(args[1:], stdout)
	case "sign-p2mr":
		err = cmdSignP2MR(args[1:], stdout)
	case "verify-p2mr":
		err = cmdVerifyP2MR(args[1:], stdout)
	case "version", "--version", "-version":
		fmt.Fprintf(stdout, "noegesis-wallet/%s (commit=%s, proto=v%d)\n",
			strings.TrimPrefix(p2p.BuildVersion, "v"), p2p.ShortCommit(), p2p.CurrentProtocolVersion)
		return nil
	case "-h", "--help", "help":
		printUsage(stdout)
		return nil
	default:
		printUsage(stderr)
		return fmt.Errorf("%w: unknown subcommand %q", errUsage, args[0])
	}
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	return err
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `Noegesis (NOE) Zero-Dependency Post-Quantum CLI Wallet

Usage:
  noegesis-wallet keygen           [-out ~/.noegesis/wallet.json] [-hash-height 4]
  noegesis-wallet address          [-wallet ~/.noegesis/wallet.json]
  noegesis-wallet balance          [-node http://127.0.0.1:8090] (-wallet ~/.noegesis/wallet.json | -address noe1...)
  noegesis-wallet send             [-node http://127.0.0.1:8090] -wallet ~/.noegesis/wallet.json -to noe1... -amount 10
  noegesis-wallet stake            [-node http://127.0.0.1:8090] -wallet ~/.noegesis/wallet.json -amount 100
  noegesis-wallet unstake          [-node http://127.0.0.1:8090] -wallet ~/.noegesis/wallet.json -amount 100
  noegesis-wallet devnet-key       -name <label> -out <demo-wallet.json>
  noegesis-wallet bootstrap-commit [-node http://127.0.0.1:8090] -wallet ~/.noegesis/wallet.json -arch-hash <64hex> -weight-root <64hex> -nonce <64hex> [-json]
  noegesis-wallet commit           [-node http://127.0.0.1:8090] -wallet ~/.noegesis/wallet.json -arch-hash <64hex> -weight-root <64hex> -nonce <64hex> [-json]
  noegesis-wallet reveal           [-node http://127.0.0.1:8090] -wallet ~/.noegesis/wallet.json -brain model.noe -nonce <64hex> [-json]
  noegesis-wallet sign-p2mr        [-wallet ~/.noegesis/wallet.json] [-leaf lattice|hash|hybrid] -msg "text" [-out sig.json]
  noegesis-wallet verify-p2mr      -address noe1... -msg "text" -sig sig.json [-tripwire]
  noegesis-wallet version

Notes:
  - All transfers, stakes, commits, and reveals are signed locally with your ML-DSA-65 wallet and submitted to POST /api/tx/submit (zero custodial node signing on devnet, testnet, or mainnet).
  - Addresses use BIP-350 Bech32m checksummed noe1... encoding (62 chars); unchecksummed hex is rejected. Use 'devnet-key' to export deterministic demo wallets for local -network devnet.`)
}

func cmdKeygen(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", defaultWalletPath(), "Output wallet JSON file path (mode 0600)")
	height := fs.Uint("hash-height", 4, "Pure SHA-256 WOTS+ backup Merkle tree height [1..10] (2^H slots)")
	if err := parseSubcommandFlags(fs, args); err != nil {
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
	unlock, err := lockWalletFile(*out)
	if err != nil {
		return err
	}
	defer unlock()
	if err := saveWallet(*out, wf); err != nil {
		return err
	}

	fmt.Fprintf(stdout, "Generated Post-Quantum Wallet -> %s (mode 0600)\n", *out)
	fmt.Fprintf(stdout, "  ML-DSA-65 Fast Address (DEFAULT) : %s\n", wf.MLDSAAddress)
	fmt.Fprintf(stdout, "    -> Use this address by default for balances, receiving NOE, transfers (`send`), mining, and staking (`stake`).\n")
	fmt.Fprintf(stdout, "  P2MR Address (Dual-Leaf Merkle)  : %s\n", wf.P2MRAddress)
	fmt.Fprintf(stdout, "    -> Crypto/wallet-layer dual-leaf root binding ML-DSA-65 + %d stateful SHA-256 WOTS+ slots (`sign-p2mr` / `verify-p2mr`).\n", 1<<wf.HashTreeHeight)
	fmt.Fprintf(stdout, "    -> NOTE: On-chain ledger transactions currently authenticate bare ML-DSA-65 addresses ONLY (P2MR spend paths are not yet wired into ledger consensus).\n")
	fmt.Fprintf(stdout, "  STATEFUL WOTS+ WARNING: Default height H=%d provides ONLY %d one-time hash signatures. Restoring an older wallet backup after using `sign-p2mr -leaf hash|hybrid` rolls back `hash_next_index` and catastrophically reuses a one-time WOTS+ key!\n", wf.HashTreeHeight, 1<<wf.HashTreeHeight)
	fmt.Fprintf(stdout, "  BACKUP WARNING: Back up %s offline securely (and re-back up immediately after any hash/hybrid P2MR signature). Losing this file permanently loses access to your NOE; NEVER share master_seed_hex.\n", *out)
	return nil
}

func cmdDevnetKey(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("devnet-key", flag.ContinueOnError)
	name := fs.String("name", "Alice", "Deterministic devnet demo account name (Alice, Carol, PyTorchMiner, Spammer, VerifierBob)")
	out := fs.String("out", "", "Output demo wallet JSON file path (mode 0600)")
	if err := parseSubcommandFlags(fs, args); err != nil {
		return err
	}
	if strings.TrimSpace(*name) == "" || strings.TrimSpace(*out) == "" {
		return fmt.Errorf("%w: specify -name <Alice|Carol|PyTorchMiner|Spammer|VerifierBob> and -out <path>", errUsage)
	}
	seed := ncrypto.DomainHash("noegesis/v0/devnet-demo-wallet", []byte(*name))
	acc, err := ncrypto.NewP2MRAccount(seed, 4)
	if err != nil {
		return err
	}
	wf := &walletFile{
		Version:         1,
		MasterSeedHex:   hex.EncodeToString(seed[:]),
		HashTreeHeight:  4,
		HashNextIndex:   0,
		P2MRAddress:     acc.Address.String(),
		P2MRAddressHex:  acc.Address.Hex(),
		MLDSAAddress:    acc.LatticeKey.Address.String(),
		MLDSAAddressHex: acc.LatticeKey.Address.Hex(),
	}
	unlock, err := lockWalletFile(*out)
	if err != nil {
		return err
	}
	defer unlock()
	if err := saveWallet(*out, wf); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Exported DEVNET-ONLY demo wallet %q -> %s (mode 0600)\n", *name, *out)
	fmt.Fprintf(stdout, "  ML-DSA-65 Address: %s\n", wf.MLDSAAddress)
	fmt.Fprintf(stdout, "  WARNING: Deterministic public demo key for local -network devnet ONLY. NEVER send real funds to this key!\n")
	return nil
}

func cmdAddress(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("address", flag.ContinueOnError)
	walletPath := fs.String("wallet", defaultWalletPath(), "Wallet JSON file path")
	if err := parseSubcommandFlags(fs, args); err != nil {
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
	fmt.Fprintf(stdout, "ML-DSA-65 Address (DEFAULT): %s\n", acc.LatticeKey.Address.String())
	fmt.Fprintf(stdout, "P2MR Address (Dual-Leaf)   : %s\n", acc.Address.String())
	fmt.Fprintf(stdout, "SHA-256 Hash Root          : %s\n", acc.HashKey.Root.Hex())
	fmt.Fprintf(stdout, "WOTS+ Backup Slots         : %d / %d remaining\n", remSlots, totalSlots)
	return nil
}

func cmdBalance(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("balance", flag.ContinueOnError)
	nodeURL := fs.String("node", "http://127.0.0.1:8090", "Noegesis node HTTP URL")
	name := fs.String("name", "", "Devnet-only named demo account (invalid on testnet/mainnet)")
	addr := fs.String("address", "", "Checksummed Bech32m account address (noe1...)")
	walletPath := fs.String("wallet", "", "Optional wallet JSON file to query its ML-DSA address")
	if err := parseSubcommandFlags(fs, args); err != nil {
		return err
	}

	q := url.Values{}
	if *name != "" {
		q.Set("name", *name)
	} else if *addr != "" {
		parsed, err := ncrypto.ParseAddress(*addr)
		if err != nil {
			return fmt.Errorf("-address must be a valid Bech32m noe1... address: %w", err)
		}
		q.Set("address", parsed.String())
	} else if *walletPath != "" {
		_, acc, err := loadWallet(*walletPath)
		if err != nil {
			return err
		}
		q.Set("address", acc.LatticeKey.Address.String())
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

func queryAccountState(nodeURL, address string) (liquidNoets, lockedNoets, nonce uint64, err error) {
	q := url.Values{}
	q.Set("address", address)
	endpoint := fmt.Sprintf("%s/api/balance?%s", strings.TrimRight(nodeURL, "/"), q.Encode())
	resp, err := http.Get(endpoint)
	if err != nil {
		return 0, 0, 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return 0, 0, 0, fmt.Errorf("balance query failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var res struct {
		LiquidNoets  uint64  `json:"liquid_noets"`
		LockedNoets  uint64  `json:"locked_noets"`
		Nonce        uint64  `json:"nonce"`
		PendingNonce *uint64 `json:"pending_nonce"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		return 0, 0, 0, err
	}
	nextNonce := res.Nonce
	if res.PendingNonce != nil && *res.PendingNonce > nextNonce {
		nextNonce = *res.PendingNonce
	}
	return res.LiquidNoets, res.LockedNoets, nextNonce, nil
}

func submitSignedTx(nodeURL string, tx *ledger.Tx) (string, error) {
	raw, err := p2p.EncodeTx(tx)
	if err != nil {
		return "", fmt.Errorf("encode signed tx: %w", err)
	}
	payload, _ := json.Marshal(map[string]string{
		"tx_base64": base64.StdEncoding.EncodeToString(raw),
	})
	resp, err := http.Post(strings.TrimRight(nodeURL, "/")+"/api/tx/submit", "application/json", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("submit tx failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		TxID string `json:"tx_id"`
	}
	_ = json.Unmarshal(body, &out)
	return out.TxID, nil
}

func cmdSend(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("send", flag.ContinueOnError)
	nodeURL := fs.String("node", "http://127.0.0.1:8090", "Noegesis node HTTP URL")
	walletPath := fs.String("wallet", defaultWalletPath(), "Local ML-DSA-65 wallet JSON file for client-side signing (works on devnet/testnet/mainnet)")
	to := fs.String("to", "", "Recipient Bech32m checksummed address (noe1...)")
	amount := fs.Float64("amount", 0, "Amount in NOE")
	fee := fs.Uint64("fee", 1000, "Transaction fee in noets (default 1000 = 0.00001 NOE)")
	if err := parseSubcommandFlags(fs, args); err != nil {
		return err
	}
	if *to == "" || *amount <= 0 {
		return errors.New("specify -wallet <wallet.json>, -to <noe1...>, and positive -amount")
	}
	if *walletPath == "" {
		return errors.New("specify -wallet <wallet.json> for client-side signing (custodial /api/tx/transfer was removed per Consensus Invariant #8; use `noegesis-wallet devnet-key -name Alice -out /tmp/alice.json` on devnet)")
	}
	_, acc, err := loadWallet(*walletPath)
	if err != nil {
		return err
	}
	toAddr, err := ncrypto.ParseAddress(*to)
	if err != nil {
		return fmt.Errorf("-to must be a valid Bech32m noe1... address: %w", err)
	}
	_, _, nonce, err := queryAccountState(*nodeURL, acc.LatticeKey.Address.String())
	if err != nil {
		return err
	}
	amtNoets := uint64(*amount * float64(protocol.NoetsPerNOE))
	tx, err := ledger.NewTransferTx(acc.LatticeKey, toAddr, amtNoets, *fee, nonce)
	if err != nil {
		return err
	}
	txID, err := submitSignedTx(*nodeURL, tx)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Broadcast Client-Signed ML-DSA-65 Transfer: %.4f NOE\n", *amount)
	fmt.Fprintf(stdout, "  From : %s\n", acc.LatticeKey.Address.String())
	fmt.Fprintf(stdout, "  To   : %s\n", toAddr.String())
	fmt.Fprintf(stdout, "  Nonce: %d | Fee: %d noets\n", nonce, *fee)
	fmt.Fprintf(stdout, "  TxID : %s\n", txID)
	return nil
}

func cmdStake(args []string, stdout io.Writer, isUnstake bool) error {
	name := "stake"
	if isUnstake {
		name = "unstake"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	nodeURL := fs.String("node", "http://127.0.0.1:8090", "Noegesis node HTTP URL")
	walletPath := fs.String("wallet", defaultWalletPath(), "Local ML-DSA-65 wallet JSON file (mode 0600)")
	amount := fs.Float64("amount", 100, "Amount in NOE (stake minimum 100 NOE, selection is separate)")
	fee := fs.Uint64("fee", 1000, "Transaction fee in noets (default 1000 = 0.00001 NOE)")
	if err := parseSubcommandFlags(fs, args); err != nil {
		return err
	}
	if *amount <= 0 {
		return errors.New("specify positive -amount")
	}
	_, acc, err := loadWallet(*walletPath)
	if err != nil {
		return err
	}
	addrStr := acc.LatticeKey.Address.String()
	liquidNoets, _, nonce, err := queryAccountState(*nodeURL, addrStr)
	if err != nil {
		return err
	}
	amtNoets := uint64(*amount * float64(protocol.NoetsPerNOE))
	if !isUnstake {
		if amtNoets < ledger.MinValidatorStakeNoets {
			return fmt.Errorf("minimum validator stake is %.0f NOE (got %.4f NOE)", float64(ledger.MinValidatorStakeNoets)/float64(protocol.NoetsPerNOE), *amount)
		}
		if liquidNoets < amtNoets+*fee {
			return fmt.Errorf("insufficient liquid NOE (have %.4f NOE, need %.4f NOE + fee); check the available balance and fee before staking",
				float64(liquidNoets)/float64(protocol.NoetsPerNOE), *amount)
		}
	}

	var tx *ledger.Tx
	if isUnstake {
		tx, err = ledger.NewValidatorUnstakeTx(acc.LatticeKey, amtNoets, *fee, nonce)
	} else {
		tx, err = ledger.NewValidatorStakeTx(acc.LatticeKey, amtNoets, *fee, nonce)
	}
	if err != nil {
		return err
	}
	txID, err := submitSignedTx(*nodeURL, tx)
	if err != nil {
		return err
	}
	if isUnstake {
		fmt.Fprintf(stdout, "Broadcast Client-Signed ML-DSA-65 TxValidatorUnstake: %.4f NOE\n", *amount)
	} else {
		fmt.Fprintf(stdout, "Broadcast Client-Signed ML-DSA-65 TxValidatorStake: %.4f NOE\n", *amount)
	}
	fmt.Fprintf(stdout, "  Validator : %s\n", addrStr)
	fmt.Fprintf(stdout, "  Nonce     : %d | Fee: %d noets\n", nonce, *fee)
	fmt.Fprintf(stdout, "  TxID      : %s\n", txID)
	if !isUnstake {
		fmt.Fprintln(stdout, "  Next Step : Confirm inclusion via /api/tx?id=<TxID>, then check validator_signing in /api/status. Stake does not guarantee selection.")
		fmt.Fprintln(stdout, "  Wire v11  : Follow docs/OPERATOR-RUNBOOK.md before signing. Use one synchronized noegesis-node run instance with -validator-key and the current signing state. Never reinitialize it.")
	}
	return nil
}

type nodeStatusInfo struct {
	Epoch               uint64 `json:"epoch"`
	BootstrapOpen       bool   `json:"bootstrap_open"`
	BootstrapDifficulty uint8  `json:"bootstrap_difficulty_bits"`
	TierID              uint32 `json:"tier_id"`
	MinBondNoets        uint64 `json:"min_bond_noets"`
}

func queryNodeStatus(nodeURL string) (*nodeStatusInfo, error) {
	resp, err := http.Get(strings.TrimRight(nodeURL, "/") + "/api/status")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status query failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	// Edge is tier zero. An absent or null scalar leaves its initial value
	// untouched, so start outside the set of usable tiers before signing.
	st := nodeStatusInfo{TierID: ^uint32(0)}
	if err := json.Unmarshal(body, &st); err != nil {
		return nil, err
	}
	switch st.TierID {
	case evalvm.TierEdge().TierID, evalvm.TierDesktop().TierID, evalvm.TierFlagship().TierID:
	default:
		return nil, errors.New("node status: missing or unsupported tier_id")
	}
	if st.MinBondNoets == 0 {
		st.MinBondNoets = protocol.BondFloorNoets
	}
	return &st, nil
}

func tierLimitsForID(tierID uint32) evalvm.TierLimits {
	switch tierID {
	case evalvm.TierEdge().TierID:
		return evalvm.TierEdge()
	case evalvm.TierFlagship().TierID:
		return evalvm.TierFlagship()
	default:
		return evalvm.TierDesktop()
	}
}

func decodeHash32Flag(name, hexStr string) (ncrypto.Hash, error) {
	var h ncrypto.Hash
	b, err := hex.DecodeString(strings.TrimSpace(hexStr))
	if err != nil || len(b) != 32 {
		return h, fmt.Errorf("%s must be a 64-char hex 32-byte value", name)
	}
	copy(h[:], b)
	return h, nil
}

func cmdBootstrapCommit(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("bootstrap-commit", flag.ContinueOnError)
	nodeURL := fs.String("node", "http://127.0.0.1:8090", "Noegesis node HTTP URL")
	walletPath := fs.String("wallet", defaultWalletPath(), "Local ML-DSA-65 wallet JSON file (mode 0600)")
	archHex := fs.String("arch-hash", "", "64-hex SHA-256 architecture hash")
	weightHex := fs.String("weight-root", "", "64-hex SHA-256 weight Merkle root")
	nonceHex := fs.String("nonce", "", "64-hex blind commitment nonce")
	jsonOut := fs.Bool("json", false, "Emit machine-readable JSON output")
	if err := parseSubcommandFlags(fs, args); err != nil {
		return err
	}
	archHash, err := decodeHash32Flag("-arch-hash", *archHex)
	if err != nil {
		return err
	}
	weightRoot, err := decodeHash32Flag("-weight-root", *weightHex)
	if err != nil {
		return err
	}
	nonceHash, err := decodeHash32Flag("-nonce", *nonceHex)
	if err != nil {
		return err
	}
	_, acc, err := loadWallet(*walletPath)
	if err != nil {
		return err
	}
	kp := acc.LatticeKey
	st, err := queryNodeStatus(*nodeURL)
	if err != nil {
		return err
	}
	if !st.BootstrapOpen {
		return protocol.ErrFreeSlotsExhausted
	}
	_, _, txNonce, err := queryAccountState(*nodeURL, kp.Address.String())
	if err != nil {
		return err
	}

	commitHash := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  kp.Address,
		Tier:       st.TierID,
		Epoch:      st.Epoch,
		ArchHash:   archHash,
		WeightRoot: weightRoot,
		Nonce:      nonceHash,
	})
	ticket := protocol.MineGenesisTicket(kp.Address, st.Epoch, st.TierID, commitHash, st.BootstrapDifficulty)
	sc, err := ncrypto.SignCommitment(kp, st.TierID, st.Epoch, 0, commitHash)
	if err != nil {
		return err
	}
	tx, err := ledger.NewBootstrapCommitTx(kp, sc, &ticket, 0, txNonce)
	if err != nil {
		return err
	}
	txID, err := submitSignedTx(*nodeURL, tx)
	if err != nil {
		return err
	}
	if *jsonOut {
		return json.NewEncoder(stdout).Encode(map[string]any{
			"tx_id":           txID,
			"miner_address":   kp.Address.Hex(),
			"miner_short":     kp.Address.Short(),
			"commit_hash":     ticket.CommitHash.Hex(),
			"ticket_hash":     ticket.Hash().Hex(),
			"pow_nonce":       ticket.PowNonce,
			"difficulty_bits": st.BootstrapDifficulty,
		})
	}
	fmt.Fprintf(stdout, "Broadcast Client-Signed ML-DSA-65 TxBootstrapCommit (Epoch %d, 0-NOE Free Slot)\n", st.Epoch)
	fmt.Fprintf(stdout, "  Miner      : %s\n", kp.Address.String())
	fmt.Fprintf(stdout, "  Micro-PoW  : %d bits (PowNonce=%d)\n", st.BootstrapDifficulty, ticket.PowNonce)
	fmt.Fprintf(stdout, "  TxID       : %s\n", txID)
	return nil
}

func cmdCommit(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("commit", flag.ContinueOnError)
	nodeURL := fs.String("node", "http://127.0.0.1:8090", "Noegesis node HTTP URL")
	walletPath := fs.String("wallet", defaultWalletPath(), "Local ML-DSA-65 wallet JSON file (mode 0600)")
	archHex := fs.String("arch-hash", "", "64-hex SHA-256 architecture hash")
	weightHex := fs.String("weight-root", "", "64-hex SHA-256 weight Merkle root")
	nonceHex := fs.String("nonce", "", "64-hex blind commitment nonce")
	fee := fs.Uint64("fee", 1000, "Transaction fee in noets")
	jsonOut := fs.Bool("json", false, "Emit machine-readable JSON output")
	if err := parseSubcommandFlags(fs, args); err != nil {
		return err
	}
	archHash, err := decodeHash32Flag("-arch-hash", *archHex)
	if err != nil {
		return err
	}
	weightRoot, err := decodeHash32Flag("-weight-root", *weightHex)
	if err != nil {
		return err
	}
	nonceHash, err := decodeHash32Flag("-nonce", *nonceHex)
	if err != nil {
		return err
	}
	_, acc, err := loadWallet(*walletPath)
	if err != nil {
		return err
	}
	kp := acc.LatticeKey
	st, err := queryNodeStatus(*nodeURL)
	if err != nil {
		return err
	}
	_, _, txNonce, err := queryAccountState(*nodeURL, kp.Address.String())
	if err != nil {
		return err
	}

	commitHash := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  kp.Address,
		Tier:       st.TierID,
		Epoch:      st.Epoch,
		ArchHash:   archHash,
		WeightRoot: weightRoot,
		Nonce:      nonceHash,
	})
	sc, err := ncrypto.SignCommitment(kp, st.TierID, st.Epoch, st.MinBondNoets, commitHash)
	if err != nil {
		return err
	}
	tx, err := ledger.NewCommitTx(kp, sc, *fee, txNonce)
	if err != nil {
		return err
	}
	txID, err := submitSignedTx(*nodeURL, tx)
	if err != nil {
		return err
	}
	if *jsonOut {
		return json.NewEncoder(stdout).Encode(map[string]any{
			"tx_id":         txID,
			"miner_address": kp.Address.Hex(),
			"miner_short":   kp.Address.Short(),
			"commit_hash":   commitHash.Hex(),
		})
	}
	fmt.Fprintf(stdout, "Broadcast Client-Signed ML-DSA-65 TxCommit (Epoch %d)\n", st.Epoch)
	fmt.Fprintf(stdout, "  Miner : %s\n", kp.Address.String())
	fmt.Fprintf(stdout, "  TxID  : %s\n", txID)
	return nil
}

func cmdReveal(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("reveal", flag.ContinueOnError)
	nodeURL := fs.String("node", "http://127.0.0.1:8090", "Noegesis node HTTP URL")
	walletPath := fs.String("wallet", defaultWalletPath(), "Local ML-DSA-65 wallet JSON file (mode 0600)")
	brainPath := fs.String("brain", "", "Path to compiled .noe brain file")
	nonceHex := fs.String("nonce", "", "64-hex blind commitment nonce")
	fee := fs.Uint64("fee", 1000, "Transaction fee in noets (auto-0 for 0-NOE free-slot reveals)")
	jsonOut := fs.Bool("json", false, "Emit machine-readable JSON output")
	if err := parseSubcommandFlags(fs, args); err != nil {
		return err
	}
	if strings.TrimSpace(*brainPath) == "" {
		return errors.New("specify -brain <model.noe>")
	}
	nonceHash, err := decodeHash32Flag("-nonce", *nonceHex)
	if err != nil {
		return err
	}
	brainRaw, err := os.ReadFile(*brainPath)
	if err != nil {
		return err
	}
	brain, err := miner.DecodeBrain(brainRaw)
	if err != nil {
		return fmt.Errorf("decode .noe brain: %w", err)
	}
	_, acc, err := loadWallet(*walletPath)
	if err != nil {
		return err
	}
	kp := acc.LatticeKey
	st, err := queryNodeStatus(*nodeURL)
	if err != nil {
		return err
	}

	examResp, err := http.Get(strings.TrimRight(*nodeURL, "/") + "/api/exam/current")
	if err != nil {
		return err
	}
	defer examResp.Body.Close()
	examBody, _ := io.ReadAll(examResp.Body)
	if examResp.StatusCode != http.StatusOK {
		return fmt.Errorf("exam query failed (%d): %s", examResp.StatusCode, strings.TrimSpace(string(examBody)))
	}
	var examDTO struct {
		Epoch        uint64 `json:"epoch"`
		Available    bool   `json:"available"`
		CanaryBase64 string `json:"canary_base64"`
		FullBase64   string `json:"full_base64"`
	}
	if err := json.Unmarshal(examBody, &examDTO); err != nil {
		return err
	}
	if !examDTO.Available {
		return fmt.Errorf("epoch %d post-cutoff exam is not available yet (awaiting H_exam+1)", st.Epoch)
	}
	canaryRaw, err := base64.StdEncoding.DecodeString(examDTO.CanaryBase64)
	if err != nil {
		return fmt.Errorf("decode canary exam: %w", err)
	}
	fullRaw, err := base64.StdEncoding.DecodeString(examDTO.FullBase64)
	if err != nil {
		return fmt.Errorf("decode full exam: %w", err)
	}
	bytesToTokens := func(raw []byte) []uint32 {
		toks := make([]uint32, len(raw))
		for i, b := range raw {
			toks[i] = uint32(b)
		}
		return toks
	}
	canaryExam := &evalvm.Exam{Name: fmt.Sprintf("epoch-%d-canary", examDTO.Epoch), Tokens: bytesToTokens(canaryRaw)}
	fullExam := &evalvm.Exam{Name: fmt.Sprintf("epoch-%d-full", examDTO.Epoch), Tokens: bytesToTokens(fullRaw)}

	limits := tierLimitsForID(st.TierID)
	cRes, err := evalvm.Evaluate(brain, canaryExam, limits)
	if err != nil {
		return fmt.Errorf("local SPEC-001 canary evaluation failed: %w", err)
	}
	fRes, err := evalvm.Evaluate(brain, fullExam, limits)
	if err != nil {
		return fmt.Errorf("local SPEC-001 full evaluation failed: %w", err)
	}

	liquidNoets, _, txNonce, err := queryAccountState(*nodeURL, kp.Address.String())
	if err != nil {
		return err
	}
	txFee := *fee
	if liquidNoets < txFee {
		txFee = 0
	}

	rev, err := protocol.SignReveal(kp, st.TierID, st.Epoch, brain, nonceHash, cRes.LossInt64, fRes.LossInt64, fRes.TraceRoot, fRes.StepCheckpoints)
	if err != nil {
		return err
	}
	tx, err := ledger.NewRevealTx(kp, rev, txFee, txNonce)
	if err != nil {
		return err
	}
	txID, err := submitSignedTx(*nodeURL, tx)
	if err != nil {
		return err
	}
	bpb := miner.MicroNatsToBitsPerByte(fRes.LossInt64)
	if *jsonOut {
		return json.NewEncoder(stdout).Encode(map[string]any{
			"tx_id":             txID,
			"miner_address":     kp.Address.Hex(),
			"miner_short":       kp.Address.Short(),
			"canary_loss_int64": cRes.LossInt64,
			"full_loss_int64":   fRes.LossInt64,
			"bits_per_byte":     bpb,
		})
	}
	fmt.Fprintf(stdout, "Broadcast Client-Signed ML-DSA-65 TxReveal (Epoch %d)\n", st.Epoch)
	fmt.Fprintf(stdout, "  Miner : %s\n", kp.Address.String())
	fmt.Fprintf(stdout, "  Loss  : %d micro-nats (%.3f bpb)\n", fRes.LossInt64, bpb)
	fmt.Fprintf(stdout, "  TxID  : %s\n", txID)
	return nil
}

func cmdSignP2MR(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("sign-p2mr", flag.ContinueOnError)
	walletPath := fs.String("wallet", defaultWalletPath(), "Wallet JSON file path")
	leafStr := fs.String("leaf", "lattice", "Signing leaf: lattice | hash | hybrid")
	msg := fs.String("msg", "", "Message string to sign")
	outPath := fs.String("out", "", "Optional output file for JSON P2MR signature")
	if err := parseSubcommandFlags(fs, args); err != nil {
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

	unlock, err := lockWalletFile(*walletPath)
	if err != nil {
		return err
	}
	defer unlock()

	wf, acc, err := loadWallet(*walletPath)
	if err != nil {
		return err
	}
	sig, err := acc.Sign(leaf, []byte(*msg))
	if err != nil {
		return err
	}
	// Persist updated stateful WOTS+ slot index atomically under flock BEFORE returning signature.
	if leaf == ncrypto.P2MRLeafHashOnly || leaf == ncrypto.P2MRLeafHybrid {
		usedIdx := wf.HashNextIndex
		wf.HashNextIndex = acc.HashKey.NextIndex
		if err := saveWallet(*walletPath, wf); err != nil {
			return err
		}
		totalSlots := uint32(1) << wf.HashTreeHeight
		rem := uint32(0)
		if wf.HashNextIndex < totalSlots {
			rem = totalSlots - wf.HashNextIndex
		}
		fmt.Fprintf(os.Stderr, "STATEFUL WOTS+ NOTICE: consumed one-time slot #%d (%d/%d remaining). Immediately refresh offline backups of %s so hash_next_index=%d is never rolled back.\n", usedIdx, rem, totalSlots, *walletPath, wf.HashNextIndex)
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
	hashHeight := fs.Uint("hash-height", uint(ncrypto.P2MRWOTSTreeHeight), "Verifier-committed WOTS+ Merkle tree height [1..12]")
	if err := parseSubcommandFlags(fs, args); err != nil {
		return err
	}
	if *hashHeight == 0 || *hashHeight > 12 {
		return fmt.Errorf("invalid -hash-height %d (must be in [1, 12])", *hashHeight)
	}
	addr, err := ncrypto.ParseAddress(*addrHex)
	if err != nil {
		return fmt.Errorf("specify valid Bech32m noe1... -address: %w", err)
	}

	raw, err := os.ReadFile(*sigPath)
	if err != nil {
		return err
	}
	var sig ncrypto.P2MRSignature
	if err := json.Unmarshal(raw, &sig); err != nil {
		return err
	}

	policy := ncrypto.P2MRPolicy{
		LatticeTripwireTripped: *tripwire,
		WOTSTreeHeight:         uint8(*hashHeight),
	}
	if err := ncrypto.VerifyP2MRSignature(addr, []byte(*msg), &sig, policy); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "VERIFIED OK: P2MR leaf=%d | Account=%s | LatticeTripwire=%v\n", sig.LeafVersion, addr.String(), *tripwire)
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, errUsage) {
			if err != errUsage {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
			}
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
