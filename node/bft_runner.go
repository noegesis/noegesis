package node

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

var (
	// ErrRawSeedForbiddenInFlag is returned when a caller passes a raw 64-hex
	// private seed into -validator-seed / NOEGESIS_VALIDATOR_SEED instead of a
	// demo label (Architect P1 #9: raw private seeds must live in 0600 key files).
	ErrRawSeedForbiddenInFlag = errors.New("node: -validator-seed accepts demo labels only, not raw 64-hex private seeds (use a 0600 file with -validator-key)")

	// ErrInsecureKeyFilePermissions is returned when a validator key file is
	// readable/writable/executable by group or others (must be 0600 or 0400).
	ErrInsecureKeyFilePermissions = errors.New("node: validator key file permissions too permissive (require 0600)")
	// ErrInsecureKeyFileOwner is returned when a validator key file is not owned
	// by the current process effective UID or is not a regular file (Round-5 #10).
	ErrInsecureKeyFileOwner = errors.New("node: validator key file must be a regular file owned by current user")
)

const maxValidatorKeyFileBytes = 64 * 1024

// ValidatorPubEntry is the public, secret-free JSON descriptor exchanged by
// independent node operators to assemble a BFT committee file (-bft-committee).
type ValidatorPubEntry struct {
	Address     string `json:"address"`
	PubKeyHex   string `json:"pubkey_hex"`
	VotingPower uint64 `json:"voting_power"`
}

func isRawHexSeed32(s string) bool {
	trimmed := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s), "0x"), "0X")
	if len(trimmed) != 64 {
		return false
	}
	raw, err := hex.DecodeString(trimmed)
	return err == nil && len(raw) == 32
}

func validatorKeyFromRawHexSeed(seedHex string) (*ncrypto.KeyPair, error) {
	trimmed := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(seedHex), "0x"), "0X")
	raw, err := hex.DecodeString(trimmed)
	if err != nil || len(raw) != 32 {
		return nil, fmt.Errorf("node: invalid 32-byte hex validator seed")
	}
	var seed [32]byte
	copy(seed[:], raw)
	return ncrypto.KeyPairFromSeed(seed)
}

// ValidatorKeyFromSeed deterministically derives a demo validator ML-DSA-65
// KeyPair strictly from a human-readable demo label string (P1 #9).
// Raw 64-hex 32-byte private seeds are explicitly rejected here so production
// secrets are never passed via -validator-seed / CLI flags / environment labels;
// real validator keys MUST be stored in a 0600 file and loaded with -validator-key.
func ValidatorKeyFromSeed(seedStr string) (*ncrypto.KeyPair, error) {
	seedStr = strings.TrimSpace(seedStr)
	if seedStr == "" {
		return nil, errors.New("node: empty validator seed")
	}
	if isRawHexSeed32(seedStr) {
		return nil, ErrRawSeedForbiddenInFlag
	}
	return ncrypto.KeyPairFromSeed(ncrypto.DomainHash("noegesis/v0/validator-key", []byte(seedStr)))
}

// readSecretKeyFile opens a private key file with O_NOFOLLOW|O_NONBLOCK (on
// Unix), verifies via fstat on the open descriptor that it is a regular file
// with mode 0600/0400 owned by the current effective UID, and reads at most
// maxBytes from that same descriptor.
func readSecretKeyFile(path string, maxBytes int64) ([]byte, error) {
	f, err := openSecretKeyFile(path)
	if err != nil {
		return nil, fmt.Errorf("node: open key file %s: %w", path, err)
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("node: fstat key file %s: %w", path, err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrInsecureKeyFileOwner, path)
	}
	if err := checkKeyFileOwnershipAndPerms(st, path); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("node: read key file %s: %w", path, err)
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("node: key file %s exceeds %d-byte limit", path, maxBytes)
	}
	return raw, nil
}

// ValidatorKeyFromFile loads a validator ML-DSA-65 KeyPair from a 0600 (or 0400)
// regular file owned by the current effective UID. Opens the file with
// O_NOFOLLOW|O_NONBLOCK, runs fstat on the open descriptor (eliminating
// stat-then-read TOCTOU races and symlink/FIFO attacks), and reads strictly
// from that same descriptor (Round-5 #10, Round-8 P2 #12).
func ValidatorKeyFromFile(path string) (*ncrypto.KeyPair, error) {
	raw, err := readSecretKeyFile(path, maxValidatorKeyFileBytes)
	if err != nil {
		return nil, err
	}
	return ValidatorKeyFromBytes(raw, path)
}

// ValidatorKeyFromBytes parses a validator ML-DSA-65 KeyPair from raw bytes
// (such as a wallet.json file or stdin stream) supporting noegesis-wallet
// master_seed_hex JSON, {"seed_hex":"..."} JSON, or a plain-text 64-char hex seed.
func ValidatorKeyFromBytes(raw []byte, source string) (*ncrypto.KeyPair, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, fmt.Errorf("node: empty validator key input (%s)", source)
	}
	if strings.HasPrefix(trimmed, "{") {
		var wf struct {
			MasterSeedHex string `json:"master_seed_hex"`
			SeedHex       string `json:"seed_hex"`
		}
		if err := json.Unmarshal(raw, &wf); err != nil {
			return nil, fmt.Errorf("node: parse validator key json %s: %w", source, err)
		}
		seedHex := strings.TrimSpace(wf.MasterSeedHex)
		if seedHex == "" {
			seedHex = strings.TrimSpace(wf.SeedHex)
		}
		if seedHex == "" {
			return nil, fmt.Errorf("node: validator key json %s missing master_seed_hex/seed_hex", source)
		}
		// Match noegesis-wallet P2MRAccount ML-DSA leaf derivation when master_seed_hex is used
		if wf.MasterSeedHex != "" {
			b, err := hex.DecodeString(seedHex)
			if err != nil || len(b) != 32 {
				return nil, fmt.Errorf("node: invalid 32-byte master_seed_hex in %s", source)
			}
			var seed [32]byte
			copy(seed[:], b)
			acc, err := ncrypto.NewP2MRAccount(seed, 4)
			if err != nil {
				return nil, err
			}
			return acc.LatticeKey, nil
		}
		if isRawHexSeed32(seedHex) {
			return validatorKeyFromRawHexSeed(seedHex)
		}
		return ValidatorKeyFromSeed(seedHex)
	}
	if isRawHexSeed32(trimmed) {
		return validatorKeyFromRawHexSeed(trimmed)
	}
	return ValidatorKeyFromSeed(trimmed)
}

// FormatValidatorPubEntry constructs the public, secret-free JSON entry for kp
// using canonical full noe1_<64-hex> addressing.
func FormatValidatorPubEntry(kp *ncrypto.KeyPair, votingPower uint64) ValidatorPubEntry {
	if votingPower == 0 {
		votingPower = 100 * protocol.NoetsPerNOE
	}
	return ValidatorPubEntry{
		Address:     kp.Address.String(),
		PubKeyHex:   hex.EncodeToString(kp.PublicKeyBytes()),
		VotingPower: votingPower,
	}
}

// LoadBFTCommitteeEntries reads a JSON array of public-only ValidatorPubEntry descriptors.
func LoadBFTCommitteeEntries(path string) ([]ValidatorPubEntry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("node: read bft committee %s: %w", path, err)
	}
	var entries []ValidatorPubEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("node: parse bft committee json %s: %w", path, err)
	}
	if len(entries) == 0 {
		return nil, ledger.ErrEmptyValidatorSet
	}
	return entries, nil
}

// ParseBFTCommittee validates ValidatorPubEntry descriptors and builds a
// canonically sorted ledger.ValidatorSet (containing zero private keys).
func ParseBFTCommittee(entries []ValidatorPubEntry) (*ledger.ValidatorSet, error) {
	if len(entries) == 0 {
		return nil, ledger.ErrEmptyValidatorSet
	}
	vals := make([]ledger.Validator, 0, len(entries))
	for i, e := range entries {
		pub, err := hex.DecodeString(strings.TrimSpace(e.PubKeyHex))
		if err != nil || len(pub) == 0 {
			return nil, fmt.Errorf("node: committee entry %d invalid pubkey_hex", i)
		}
		addr := ncrypto.AddressFromPublicKey(pub)
		if e.Address != "" {
			parsedAddr, perr := ncrypto.ParseAddress(e.Address)
			if perr != nil || parsedAddr != addr {
				return nil, fmt.Errorf("node: committee entry %d address %s != derived %s", i, e.Address, addr.String())
			}
		}
		power := e.VotingPower
		if power == 0 {
			power = 100 * protocol.NoetsPerNOE
		}
		vals = append(vals, ledger.Validator{
			Address:     addr,
			PubKey:      pub,
			VotingPower: power,
		})
	}
	return ledger.NewValidatorSet(vals)
}

// LoadBFTCommitteeFile reads a JSON array of ValidatorPubEntry descriptors and
// builds a verified ledger.ValidatorSet (containing zero private keys).
func LoadBFTCommitteeFile(path string) (*ledger.ValidatorSet, error) {
	entries, err := LoadBFTCommitteeEntries(path)
	if err != nil {
		return nil, err
	}
	return ParseBFTCommittee(entries)
}

// BuildBFTCommitteeFromSeeds derives ONLY the public keys for a list of seed
// labels to form a deterministic dev/testnet BFT committee.
func BuildBFTCommitteeFromSeeds(seeds []string, powerEach uint64) (*ledger.ValidatorSet, error) {
	if powerEach == 0 {
		powerEach = 100 * protocol.NoetsPerNOE
	}
	vals := make([]ledger.Validator, 0, len(seeds))
	for _, s := range seeds {
		kp, err := ValidatorKeyFromSeed(s)
		if err != nil {
			return nil, err
		}
		vals = append(vals, ledger.Validator{
			Address:     kp.Address,
			PubKey:      kp.PublicKeyBytes(),
			VotingPower: powerEach,
		})
	}
	return ledger.NewValidatorSet(vals)
}

// StartBFTLoop starts a background autonomous BFT proposer loop. On every tick,
// if this node holds the local validator key scheduled as proposer for Height+1,
// it proposes a candidate block over TCP, collects 2/3+ remote ML-DSA-65 votes,
// commits the QC-finalized block, and gossips it across the P2P mesh.
func (n *DevnetNode) StartBFTLoop(interval time.Duration) {
	if interval <= 0 || n.Peer == nil || n.ValidatorKey == nil {
		return
	}
	n.bftMu.Lock()
	if n.bftStop != nil {
		n.bftMu.Unlock()
		return
	}
	stopCh := make(chan struct{})
	n.bftStop = stopCh
	n.bftWG.Add(1)
	n.bftMu.Unlock()

	// Scale Tendermint Algorithm 1 liveness timeouts proportionally to interval
	// under p.bftMu BEFORE launching the BFT runner goroutine so incoming P2P
	// proposal/vote handlers never race on Timeout* fields.
	tp := interval * 2
	if tp < 250*time.Millisecond {
		tp = 250 * time.Millisecond
	}
	if tp > 3*time.Second {
		tp = 3 * time.Second
	}
	tv := interval
	if tv < 120*time.Millisecond {
		tv = 120 * time.Millisecond
	}
	if tv > 1*time.Second {
		tv = 1 * time.Second
	}
	tc := interval
	if tc < 120*time.Millisecond {
		tc = 120 * time.Millisecond
	}
	if tc > 1*time.Second {
		tc = 1 * time.Second
	}
	td := interval / 2
	if td < 80*time.Millisecond {
		td = 80 * time.Millisecond
	}
	if td > 500*time.Millisecond {
		td = 500 * time.Millisecond
	}
	n.Peer.SetDefaultBFTTimeouts(tp, tv, tc, td)

	go func() {
		defer n.bftWG.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		proposeTimeout := interval * 2
		if proposeTimeout < 2*time.Second {
			proposeTimeout = 2 * time.Second
		}
		if proposeTimeout > 10*time.Second {
			proposeTimeout = 10 * time.Second
		}

		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				n.mu.RLock()
				vs := n.Chain.Validators()
				curH := n.Chain.Height()
				nextH := curH + 1
				tipHash := n.Chain.Tip().Hash()
				valKey := n.ValidatorKey
				n.mu.RUnlock()

				if vs == nil || valKey == nil {
					continue
				}
				// Wait until at least one peer is connected when committee has > 1 validator
				if len(vs.Validators) > 1 && n.Peer.PeerCount() == 0 {
					continue
				}

				n.Peer.EnsureBFTHeight(nextH)
				curRound := n.Peer.CurrentRoundForHeight(nextH)

				sched, err := vs.ProposerForRound(nextH, curRound, tipHash)
				if err != nil || sched.Address != valKey.Address {
					continue
				}
				ts := time.Now().Unix()
				n.mu.RLock()
				prevTs := n.Chain.Tip().Header.TimestampUnix
				n.mu.RUnlock()
				if prevTs > 0 && ts <= prevTs {
					ts = prevTs + 1
				}
				blk, err := n.Peer.ProposeBFTBlockOverP2PForRound(curRound, ts, proposeTimeout)
				if err != nil {
					if errors.Is(err, protocol.ErrInternalDASInvariant) || n.Peer.FatalError() != nil {
						return
					}
					fmt.Fprintf(os.Stderr, "[BFT] Proposal failed at height %d round %d: %v\n", nextH, curRound, err)
					continue
				}
				if blk != nil && blk.QC != nil {
					fmt.Fprintf(os.Stderr, "[BFT] Finalized height #%d (header_round=%d commit_round=%d) | proposer=%s | votes=%d/%d | tip=%s\n",
						blk.Header.Height, blk.Header.Round, blk.QC.Round, blk.Header.Proposer.Short(), len(blk.QC.Votes), len(vs.Validators), blk.Hash().Short())
				}
			}
		}
	}()
}

func (n *DevnetNode) stopBFTLoop() {
	n.bftMu.Lock()
	stopCh := n.bftStop
	n.bftStop = nil
	synCh := n.synapseStop
	n.synapseStop = nil
	synCancel := n.synapseCancel
	n.synapseCancel = nil
	n.bftMu.Unlock()
	if synCancel != nil {
		synCancel()
	}
	if stopCh != nil {
		close(stopCh)
	}
	if synCh != nil {
		close(synCh)
	}
	if stopCh != nil || synCh != nil {
		n.bftWG.Wait()
	}
}
