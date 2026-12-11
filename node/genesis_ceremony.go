package node

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/protocol"
)

const (
	DomainFairLaunchGenesis = "noegesis/v0/fair-launch-genesis"
	GenesisSpecVersionV1    = "noegesis/genesis/v1"
	maxAnchorHeadlineBytes  = 200
)

var (
	ErrEmptyGenesisAnchor   = errors.New("node: fair-launch genesis requires a non-empty public external anchor (e.g. \"btc:<height>:<64-lowercase-hex> | <headline>\")")
	ErrInvalidGenesisAnchor = errors.New("node: invalid external_anchor format (expected \"btc:<height>:<64-lowercase-hex> | <headline>\" with height>=1, 64 lowercase hex chars, and 1..200 UTF-8 headline bytes without control/bidi runes)")
	ErrGenesisRequires0     = errors.New("node: fair-launch genesis ceremony is only valid for zero-premine networks (testnet or mainnet)")
	ErrCommitteeRequired    = errors.New("node: testnet and mainnet require a non-empty genesis_committee (single-proposer mode is restricted to devnet)")
	ErrGenesisFileMismatch  = errors.New("node: genesis.json verification failed")

	btcAnchorPrefixRe = regexp.MustCompile(`^btc:[1-9][0-9]*:[0-9a-f]{64}$`)
)

// GenesisFileSpec is a portable, cryptographically reproducible fair-launch
// genesis specification anchored to an unpredictable public external event
// (e.g. a future Bitcoin block hash + headline), proving zero pre-mining before
// the agreed launch moment and binding a mandatory BFT genesis committee into
// GenesisHash (SPEC-003 §3.8).
//
// Note (v10): The legacy uncommitted `genesis_unix` field was removed from
// GenesisFileSpec because Wire v10 Block #0 does not commit it into GenesisHash
// (any genesis.json carrying `genesis_unix` is rejected by DisallowUnknownFields).
// Consensus-committed `genesis_time_unix` + full `GenesisDocHash` land in Wire v11
// (SPEC-003 §3.8.2).
type GenesisFileSpec struct {
	SpecVersion          string              `json:"spec_version"`
	Network              string              `json:"network"`
	NetworkID            string              `json:"network_id"`
	ExternalAnchor       string              `json:"external_anchor"`
	ZeroPremine          bool                `json:"zero_premine"`
	EpochDurationBlocks  uint64              `json:"epoch_duration_blocks"`
	FreeSlotsPerEpoch    int                 `json:"free_slots_per_epoch"`
	CorpusRoot           string              `json:"corpus_root"`
	BaselineArchHash     string              `json:"baseline_arch_hash"`
	BaselineWeightRoot   string              `json:"baseline_weight_root"`
	PolicyHash           string              `json:"policy_hash"`
	GenesisCommittee     []ValidatorPubEntry `json:"genesis_committee"`
	GenesisCommitteeHash string              `json:"genesis_committee_hash"`
	GenesisHash          string              `json:"genesis_hash"`
}

// deriveFairLaunchProposer derives the deterministic Wire v10 Block #0 anchor
// commitment key from public genesis fields. Because its inputs are public,
// this key MUST NEVER authorize post-genesis block production: testnet and
// mainnet enforce a mandatory non-empty genesis_committee (Option A:
// ErrCommitteeRequired) so Chain.ApplyBlock always requires ProposerForRound +
// +2/3 BFT QC and DevnetNode never retains this key in node.Proposer.
// Removed completely in Wire v11 (SPEC-003 §3.8.2).
func deriveFairLaunchProposer(networkID, externalAnchor string) (*ncrypto.KeyPair, error) {
	seed := ncrypto.DomainHashFields(
		DomainFairLaunchGenesis,
		[]byte(networkID),
		[]byte(externalAnchor),
	)
	return ncrypto.KeyPairFromSeed(seed)
}

func isForbiddenAnchorRune(r rune) bool {
	if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
		return true
	}
	// Unicode Bidi_Control property (U+061C, U+200E..U+200F, U+202A..U+202E, U+2066..U+2069).
	if r == 0x061C || r == 0x200E || r == 0x200F ||
		(r >= 0x202A && r <= 0x202E) ||
		(r >= 0x2066 && r <= 0x2069) {
		return true
	}
	return false
}

// ValidateExternalAnchor enforces structured anchor syntax and rejects Unicode
// control / line-separator / bidi runes without network I/O.
// On testnet and mainnet, the anchor MUST match:
//
//	btc:<height>:<64-lowercase-hex> | <headline>
//
// where <height> >= 1 (no leading zeros), <64-lowercase-hex> is 64 lowercase hex
// chars, and <headline> is 1..200 valid UTF-8 bytes free of Cc/Zl/Zp/Bidi_Control.
func ValidateExternalAnchor(mode, externalAnchor string) error {
	if strings.TrimSpace(externalAnchor) == "" {
		return ErrEmptyGenesisAnchor
	}
	if externalAnchor != strings.TrimSpace(externalAnchor) {
		return fmt.Errorf("%w: leading or trailing whitespace is forbidden", ErrInvalidGenesisAnchor)
	}
	if !utf8.ValidString(externalAnchor) {
		return fmt.Errorf("%w: invalid UTF-8", ErrInvalidGenesisAnchor)
	}
	for _, r := range externalAnchor {
		if isForbiddenAnchorRune(r) {
			return fmt.Errorf("%w: forbidden control/bidi rune U+%04X", ErrInvalidGenesisAnchor, r)
		}
	}
	if mode == NetworkDevnet && strings.HasPrefix(externalAnchor, "devnet:") {
		if len(externalAnchor) <= len("devnet:") || len(externalAnchor) > maxAnchorHeadlineBytes+len("devnet:") {
			return fmt.Errorf("%w: devnet anchor must be 1..%d bytes after 'devnet:'", ErrInvalidGenesisAnchor, maxAnchorHeadlineBytes)
		}
		return nil
	}
	btcPart, headline, ok := strings.Cut(externalAnchor, " | ")
	if !ok {
		return fmt.Errorf("%w: missing ' | <headline>' separator", ErrInvalidGenesisAnchor)
	}
	if !btcAnchorPrefixRe.MatchString(btcPart) {
		return fmt.Errorf("%w: prefix %q does not match btc:<height>=1..>:<64-lowercase-hex>", ErrInvalidGenesisAnchor, btcPart)
	}
	if len(headline) == 0 || len(headline) > maxAnchorHeadlineBytes {
		return fmt.Errorf("%w: headline length %d out of [1, %d] bytes", ErrInvalidGenesisAnchor, len(headline), maxAnchorHeadlineBytes)
	}
	if strings.TrimSpace(headline) == "" {
		return fmt.Errorf("%w: headline must not be blank", ErrInvalidGenesisAnchor)
	}
	return nil
}

// BuildFairLaunchGenesis attempts to build a committeeless fair-launch genesis
// and now unconditionally fails with ErrCommitteeRequired on testnet/mainnet
// (Option A: public zero-premine networks MUST bind a non-empty BFT committee;
// use BuildFairLaunchGenesisWithCommittee). Kept for API compatibility.
func BuildFairLaunchGenesis(mode, externalAnchor string, genesisUnix int64) (*GenesisFileSpec, error) {
	return BuildFairLaunchGenesisWithCommittee(mode, externalAnchor, genesisUnix, nil)
}

// BuildFairLaunchGenesisWithCommittee constructs a deterministic, zero-premine
// GenesisFileSpec anchored to externalAnchor and cryptographically binding a
// mandatory non-empty genesis BFT committee (pubkeys + voting powers) into
// GenesisHash (SPEC-003 §3.8). The genesisUnix argument is ignored in Wire v10
// (not committed into GenesisHash; omitted from genesis.json).
func BuildFairLaunchGenesisWithCommittee(mode, externalAnchor string, _ int64, committee []ValidatorPubEntry) (*GenesisFileSpec, error) {
	if strings.TrimSpace(externalAnchor) == "" {
		return nil, ErrEmptyGenesisAnchor
	}
	netSpec, err := ResolveNetwork(mode)
	if err != nil {
		return nil, err
	}
	if !netSpec.ZeroPremine {
		return nil, ErrGenesisRequires0
	}
	if err := ValidateExternalAnchor(netSpec.Mode, externalAnchor); err != nil {
		return nil, err
	}
	if len(committee) == 0 {
		return nil, ErrCommitteeRequired
	}

	vs, err := ParseBFTCommittee(committee)
	if err != nil {
		return nil, fmt.Errorf("node: invalid genesis_committee: %w", err)
	}
	committeeHash := vs.Hash().Hex()
	canonicalEntries := make([]ValidatorPubEntry, 0, len(vs.Validators))
	for _, v := range vs.Validators {
		canonicalEntries = append(canonicalEntries, ValidatorPubEntry{
			Address:     v.Address.String(),
			PubKeyHex:   hex.EncodeToString(v.PubKey),
			VotingPower: v.VotingPower,
		})
	}

	dn, err := NewDevnetNodeWithConfig(Config{
		Network:          netSpec.Mode,
		GenesisAnchor:    externalAnchor,
		GenesisCommittee: canonicalEntries,
	})
	if err != nil {
		return nil, err
	}
	defer dn.Close()

	if dn.Chain.TotalGenesis() != 0 || dn.Chain.CirculatingSupply() != 0 {
		return nil, ErrGenesisRequires0
	}
	g0, ok := dn.Chain.BlockAt(0)
	if !ok {
		return nil, errors.New("genesis block #0 missing")
	}
	return &GenesisFileSpec{
		SpecVersion:          GenesisSpecVersionV1,
		Network:              netSpec.Mode,
		NetworkID:            netSpec.NetworkID,
		ExternalAnchor:       externalAnchor,
		ZeroPremine:          true,
		EpochDurationBlocks:  netSpec.Schedule.EpochDuration(),
		FreeSlotsPerEpoch:    protocol.MaxFreeEntrySlotsPerEpoch,
		CorpusRoot:           dn.CorpusRoot.Hex(),
		BaselineArchHash:     g0.Header.BaselineArchHash.Hex(),
		BaselineWeightRoot:   g0.Header.BaselineWeightRoot.Hex(),
		PolicyHash:           dn.Chain.Policy().PolicyHash().Hex(),
		GenesisCommittee:     canonicalEntries,
		GenesisCommitteeHash: committeeHash,
		GenesisHash:          g0.Hash().Hex(),
	}, nil
}

// VerifyGenesisFile independently recomputes every field and cryptographic root
// in spec (including spec_version, free_slots_per_epoch, external_anchor format,
// mandatory non-empty genesis_committee, policy_hash, genesis_committee_hash,
// and genesis_hash) and reports the exact mismatched field.
func VerifyGenesisFile(spec *GenesisFileSpec) error {
	if spec == nil {
		return fmt.Errorf("%w: nil genesis spec", ErrGenesisFileMismatch)
	}
	if !spec.ZeroPremine {
		return ErrGenesisRequires0
	}
	if len(spec.GenesisCommittee) == 0 {
		return ErrCommitteeRequired
	}
	recomputed, err := BuildFairLaunchGenesisWithCommittee(spec.Network, spec.ExternalAnchor, 0, spec.GenesisCommittee)
	if err != nil {
		return err
	}
	if spec.SpecVersion != recomputed.SpecVersion {
		return fmt.Errorf("%w: spec_version mismatch: file=%q != expected=%q", ErrGenesisFileMismatch, spec.SpecVersion, recomputed.SpecVersion)
	}
	if spec.Network != recomputed.Network {
		return fmt.Errorf("%w: network mismatch: file=%q != recomputed=%q", ErrGenesisFileMismatch, spec.Network, recomputed.Network)
	}
	if spec.NetworkID != recomputed.NetworkID {
		return fmt.Errorf("%w: network_id mismatch: file=%q != recomputed=%q", ErrGenesisFileMismatch, spec.NetworkID, recomputed.NetworkID)
	}
	if spec.EpochDurationBlocks != recomputed.EpochDurationBlocks {
		return fmt.Errorf("%w: epoch_duration_blocks mismatch: file=%d != recomputed=%d", ErrGenesisFileMismatch, spec.EpochDurationBlocks, recomputed.EpochDurationBlocks)
	}
	if spec.FreeSlotsPerEpoch != recomputed.FreeSlotsPerEpoch {
		return fmt.Errorf("%w: free_slots_per_epoch mismatch: file=%d != recomputed=%d", ErrGenesisFileMismatch, spec.FreeSlotsPerEpoch, recomputed.FreeSlotsPerEpoch)
	}
	if spec.CorpusRoot != recomputed.CorpusRoot {
		return fmt.Errorf("%w: corpus_root mismatch: file=%s != recomputed=%s", ErrGenesisFileMismatch, spec.CorpusRoot, recomputed.CorpusRoot)
	}
	if spec.BaselineArchHash != recomputed.BaselineArchHash {
		return fmt.Errorf("%w: baseline_arch_hash mismatch: file=%s != recomputed=%s", ErrGenesisFileMismatch, spec.BaselineArchHash, recomputed.BaselineArchHash)
	}
	if spec.BaselineWeightRoot != recomputed.BaselineWeightRoot {
		return fmt.Errorf("%w: baseline_weight_root mismatch: file=%s != recomputed=%s", ErrGenesisFileMismatch, spec.BaselineWeightRoot, recomputed.BaselineWeightRoot)
	}
	if spec.PolicyHash != recomputed.PolicyHash {
		return fmt.Errorf("%w: policy_hash mismatch: file=%s != recomputed=%s", ErrGenesisFileMismatch, spec.PolicyHash, recomputed.PolicyHash)
	}
	if spec.GenesisCommitteeHash != recomputed.GenesisCommitteeHash {
		return fmt.Errorf("%w: genesis_committee_hash mismatch: file=%s != recomputed=%s", ErrGenesisFileMismatch, spec.GenesisCommitteeHash, recomputed.GenesisCommitteeHash)
	}
	if len(spec.GenesisCommittee) != len(recomputed.GenesisCommittee) {
		return fmt.Errorf("%w: genesis_committee length mismatch: file=%d != recomputed=%d", ErrGenesisFileMismatch, len(spec.GenesisCommittee), len(recomputed.GenesisCommittee))
	}
	for i := range recomputed.GenesisCommittee {
		if spec.GenesisCommittee[i] != recomputed.GenesisCommittee[i] {
			return fmt.Errorf("%w: genesis_committee[%d] is non-canonical or tampered (expected sorted canonical address/pubkey/power)", ErrGenesisFileMismatch, i)
		}
	}
	if spec.GenesisHash != recomputed.GenesisHash {
		return fmt.Errorf("%w: genesis_hash mismatch: file=%s != recomputed=%s", ErrGenesisFileMismatch, spec.GenesisHash, recomputed.GenesisHash)
	}
	return nil
}

// rejectDuplicateJSONKeys verifies that raw contains a single top-level JSON
// object with no duplicate keys (including case-folded duplicates) at any
// nesting level and no trailing tokens.
func rejectDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok || d != '{' {
		return errors.New("genesis JSON root must be an object")
	}
	var walkValue func(first json.Token) error
	walkValue = func(first json.Token) error {
		delim, isDelim := first.(json.Delim)
		if !isDelim {
			return nil
		}
		switch delim {
		case '{':
			seen := make(map[string]struct{})
			for dec.More() {
				kTok, err := dec.Token()
				if err != nil {
					return err
				}
				k, ok := kTok.(string)
				if !ok {
					return fmt.Errorf("expected object key string, got %T", kTok)
				}
				lower := strings.ToLower(k)
				if _, dup := seen[lower]; dup {
					return fmt.Errorf("duplicate JSON key %q", k)
				}
				seen[lower] = struct{}{}
				vTok, err := dec.Token()
				if err != nil {
					return err
				}
				if err := walkValue(vTok); err != nil {
					return err
				}
			}
			endTok, err := dec.Token()
			if err != nil {
				return err
			}
			if endTok != json.Delim('}') {
				return fmt.Errorf("expected '}', got %v", endTok)
			}
		case '[':
			for dec.More() {
				vTok, err := dec.Token()
				if err != nil {
					return err
				}
				if err := walkValue(vTok); err != nil {
					return err
				}
			}
			endTok, err := dec.Token()
			if err != nil {
				return err
			}
			if endTok != json.Delim(']') {
				return fmt.Errorf("expected ']', got %v", endTok)
			}
		}
		return nil
	}
	if err := walkValue(d); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("trailing data after top-level JSON object")
	}
	return nil
}

// DecodeAndVerifyGenesisJSON strictly decodes raw genesis.json bytes (rejecting
// UTF-8 BOM, duplicate keys, unknown fields, and trailing tokens) and runs
// VerifyGenesisFile.
func DecodeAndVerifyGenesisJSON(raw []byte) (*GenesisFileSpec, error) {
	if bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
		return nil, fmt.Errorf("%w: leading UTF-8 BOM is forbidden", ErrGenesisFileMismatch)
	}
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrGenesisFileMismatch, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var spec GenesisFileSpec
	if err := dec.Decode(&spec); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrGenesisFileMismatch, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing tokens after genesis JSON object", ErrGenesisFileMismatch)
	}
	if err := VerifyGenesisFile(&spec); err != nil {
		return nil, err
	}
	return &spec, nil
}

// LoadGenesisFile reads, strictly decodes (DisallowUnknownFields, no duplicate
// keys, no trailing tokens), and cryptographically verifies a genesis.json file.
func LoadGenesisFile(path string) (*GenesisFileSpec, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return DecodeAndVerifyGenesisJSON(raw)
}
