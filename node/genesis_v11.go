package node

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
)

const (
	// GenesisSpecVersionV11 is the canonical Wire v11 genesis document schema tag
	// (SPEC-003 §3.8.2).
	GenesisSpecVersionV11 = "noegesis-genesis/v11"

	// DomainGenesisDocV11 is the hash domain for GenesisDocHash over the 11-field
	// canonical pre-hash genesis document (SPEC-003 §3.8.2).
	DomainGenesisDocV11 = "noegesis/v1/genesis-doc"

	// DomainGenesisGentxV11 is the DomainHashFields tag for self-signed genesis
	// validator transaction (gentx) digests (SPEC-003 §3.8.2).
	DomainGenesisGentxV11 = "noegesis/v1/genesis-gentx"

	// ContextGenesisGentxV11 is the FIPS 204 ML-DSA-65 signing context for gentx
	// Proof of Possession and consent signatures (SPEC-003 §3.8.2).
	ContextGenesisGentxV11 = "noegesis/v1/sig/genesis-gentx"

	// MaxGenesisFileBytesV11 caps raw Wire v11 genesis.json input size at 4 MiB
	// (architect ruling; a full 256-validator genesis.json is ~2.8 MB).
	MaxGenesisFileBytesV11 = 4 * 1024 * 1024

	// MaxSafeJSONIntV11 is 2^53 - 1 (9007199254740991), the maximum safe JSON
	// integer literal permitted anywhere in canonical genesis.json (SPEC-003 §3.8.2).
	MaxSafeJSONIntV11 int64 = (1 << 53) - 1

	// MaxGenesisAnchorHeadlineBytesV11 bounds the structured external_anchor
	// headline length in UTF-8 bytes (SPEC-003 §3.8.2).
	MaxGenesisAnchorHeadlineBytesV11 = 200
)

var (
	// ErrGenesisTooLargeV11 is returned when raw genesis.json exceeds MaxGenesisFileBytesV11.
	ErrGenesisTooLargeV11 = errors.New("node: v11 genesis.json exceeds MaxGenesisFileBytesV11")
	// ErrGenesisEncodingV11 is returned on malformed or non-canonical JSON encoding.
	ErrGenesisEncodingV11 = errors.New("node: v11 genesis.json invalid or non-canonical encoding")
	// ErrGenesisDuplicateKeyV11 is returned when any JSON object repeats a key.
	ErrGenesisDuplicateKeyV11 = errors.New("node: v11 genesis.json duplicate JSON key")
	// ErrGenesisUnknownKeyV11 is returned on any unknown, removed, or case-variant JSON key.
	ErrGenesisUnknownKeyV11 = errors.New("node: v11 genesis.json unknown or case-variant JSON key")
	// ErrGenesisUnsafeIntV11 is returned when any JSON numeric literal exceeds 2^53-1 or is non-integer.
	ErrGenesisUnsafeIntV11 = errors.New("node: v11 genesis.json numeric literal exceeds safe integer bound")
	// ErrGenesisInvalidFieldV11 is returned when a genesis field fails structural/format validation.
	ErrGenesisInvalidFieldV11 = errors.New("node: v11 genesis.json invalid field value")
	// ErrGenesisForbiddenRuneV11 is returned when a string field contains Cc, Zl, Zp, or Bidi_Control runes.
	ErrGenesisForbiddenRuneV11 = errors.New("node: v11 genesis.json forbidden Unicode control or bidi rune")
	// ErrGenesisCommitteeOrderV11 is returned when genesis_committee addresses are not strictly ascending.
	ErrGenesisCommitteeOrderV11 = errors.New("node: v11 genesis_committee addresses not strictly ascending")
	// ErrGenesisGentxSigInvalidV11 is returned when any gentx ML-DSA-65 signature fails verification.
	ErrGenesisGentxSigInvalidV11 = errors.New("node: v11 genesis_committee gentx signature invalid")
	// ErrGenesisDerivedMismatchV11 is returned when a derived genesis commitment mismatches.
	ErrGenesisDerivedMismatchV11 = errors.New("node: v11 genesis derived hash mismatch")
)

var (
	genesisNetworkIDReV11  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$`)
	genesisLowerHex64ReV11 = regexp.MustCompile(`^[0-9a-f]{64}$`)
	genesisLowerHexReV11   = regexp.MustCompile(`^[0-9a-f]+$`)
	genesisBTCAnchorReV11  = regexp.MustCompile(`^btc:([1-9][0-9]*):([0-9a-f]{64})$`)
	genesisJSONIntReV11    = regexp.MustCompile(`^-?(?:0|[1-9][0-9]*)$`)
)

func isStrictLowerHexLenV11(s string, wantLen int) bool {
	return len(s) == wantLen && genesisLowerHexReV11.MatchString(s)
}

// GenesisValidatorTx is one self-signed genesis committee validator entry in
// canonical Wire v11 genesis.json (SPEC-003 §3.8.2).
type GenesisValidatorTx struct {
	Address     string `json:"address"`
	PubKeyHex   string `json:"pubkey_hex"`
	VotingPower uint64 `json:"voting_power,string"`
	GentxSigHex string `json:"gentx_sig_hex"`
}

// GenesisDocV11 is the 11-field pre-hash consensus document committed by
// GenesisDocHash = DomainHash("noegesis/v1/genesis-doc", CanonicalJSON(GenesisDocV11))
// (SPEC-003 §3.8.2). Field order is normative.
type GenesisDocV11 struct {
	SpecVersion          string               `json:"spec_version"`
	Network              string               `json:"network"`
	NetworkID            string               `json:"network_id"`
	ExternalAnchor       string               `json:"external_anchor"`
	GenesisTimeUnix      int64                `json:"genesis_time_unix"`
	ZeroPremine          bool                 `json:"zero_premine"`
	BaselineArchHash     string               `json:"baseline_arch_hash"`
	BaselineWeightRoot   string               `json:"baseline_weight_root"`
	PolicyHash           string               `json:"policy_hash"`
	GenesisCommittee     []GenesisValidatorTx `json:"genesis_committee"`
	GenesisCommitteeHash string               `json:"genesis_committee_hash"`
}

// GenesisFileSpecV11 is the complete 14-field canonical Wire v11 genesis.json
// schema (11 pre-hash GenesisDocV11 fields + 3 derived commitments in exact
// normative order; SPEC-003 §3.8.2).
//
// Test-only until Wire v11 cutover (docs/WIRE-V11-PLAN.md item 08 / item 22).
type GenesisFileSpecV11 struct {
	SpecVersion          string               `json:"spec_version"`
	Network              string               `json:"network"`
	NetworkID            string               `json:"network_id"`
	ExternalAnchor       string               `json:"external_anchor"`
	GenesisTimeUnix      int64                `json:"genesis_time_unix"`
	ZeroPremine          bool                 `json:"zero_premine"`
	BaselineArchHash     string               `json:"baseline_arch_hash"`
	BaselineWeightRoot   string               `json:"baseline_weight_root"`
	PolicyHash           string               `json:"policy_hash"`
	GenesisCommittee     []GenesisValidatorTx `json:"genesis_committee"`
	GenesisCommitteeHash string               `json:"genesis_committee_hash"`
	GenesisDocHash       string               `json:"genesis_doc_hash"`
	GenesisStateRoot     string               `json:"genesis_state_root"`
	GenesisHash          string               `json:"genesis_hash"`
}

// Doc extracts the 11-field pre-hash GenesisDocV11 committed by GenesisDocHash.
func (g *GenesisFileSpecV11) Doc() GenesisDocV11 {
	committee := g.GenesisCommittee
	if committee == nil {
		committee = []GenesisValidatorTx{}
	}
	return GenesisDocV11{
		SpecVersion:          g.SpecVersion,
		Network:              g.Network,
		NetworkID:            g.NetworkID,
		ExternalAnchor:       g.ExternalAnchor,
		GenesisTimeUnix:      g.GenesisTimeUnix,
		ZeroPremine:          g.ZeroPremine,
		BaselineArchHash:     g.BaselineArchHash,
		BaselineWeightRoot:   g.BaselineWeightRoot,
		PolicyHash:           g.PolicyHash,
		GenesisCommittee:     committee,
		GenesisCommitteeHash: g.GenesisCommitteeHash,
	}
}

// CanonicalJSONV11 serializes v using the SPEC-003 §3.8.2 language- and
// Go-version-independent canonical JSON layout: 2-space indentation, single
// ASCII space after ':', HTML escaping of < > & (\u003c \u003e \u0026),
// verbatim UTF-8 for allowed printable ASCII and non-ASCII scalars, and
// exactly one trailing '\n'. Callers MUST reject forbidden Cc, Zl, Zp, and
// Bidi_Control runes on all string fields.
func CanonicalJSONV11(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(true)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("%w: canonical marshal: %v", ErrGenesisEncodingV11, err)
	}
	return buf.Bytes(), nil
}

// GentxDigestV11 computes the canonical 32-byte digest signed by each genesis
// committee validator's ML-DSA-65 key (SPEC-003 §3.8.2 item 4):
//
//	DomainHashFields("noegesis/v1/genesis-gentx",
//	    UTF8(NetworkID), UTF8(ExternalAnchor), be64(uint64(GenesisTimeUnix)),
//	    PolicyHash[32], Address[32], PubKey, be64(VotingPower))
func GentxDigestV11(
	networkID string,
	externalAnchor string,
	genesisTimeUnix int64,
	policyHash ncrypto.Hash,
	addr ncrypto.Address,
	pubKey []byte,
	votingPower uint64,
) ncrypto.Hash {
	var tsBuf [8]byte
	var vpBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], uint64(genesisTimeUnix))
	binary.BigEndian.PutUint64(vpBuf[:], votingPower)
	return ncrypto.DomainHashFields(
		DomainGenesisGentxV11,
		[]byte(networkID),
		[]byte(externalAnchor),
		tsBuf[:],
		policyHash[:],
		addr[:],
		pubKey,
		vpBuf[:],
	)
}

// SignGentxV11 produces a deterministic FIPS 204 ML-DSA-65 gentx signature
// under ContextGenesisGentxV11 over GentxDigestV11 (SPEC-003 §3.8.2 item 4).
func SignGentxV11(
	kp *ncrypto.KeyPair,
	networkID string,
	externalAnchor string,
	genesisTimeUnix int64,
	policyHash ncrypto.Hash,
	votingPower uint64,
) ([]byte, error) {
	if kp == nil {
		return nil, fmt.Errorf("%w: nil keypair", ErrGenesisGentxSigInvalidV11)
	}
	pk := kp.PublicKeyBytes()
	dig := GentxDigestV11(networkID, externalAnchor, genesisTimeUnix, policyHash, kp.Address, pk, votingPower)
	return kp.SignDeterministic(ContextGenesisGentxV11, dig[:])
}

// MakeGenesisValidatorTxV11 signs one entry with the locally selected policy.
// The complete committee is checked again when assembling the document.
func MakeGenesisValidatorTxV11(mode, anchor string, timestamp int64, power uint64, key *ncrypto.KeyPair) (GenesisValidatorTx, error) {
	network, err := ResolveNetworkV11(mode)
	if err != nil {
		return GenesisValidatorTx{}, err
	}
	if timestamp <= 0 || timestamp > MaxSafeJSONIntV11 {
		return GenesisValidatorTx{}, ErrGenesisInvalidFieldV11
	}
	if err := validateExternalAnchorV11(network.Mode, anchor); err != nil {
		return GenesisValidatorTx{}, err
	}
	sunset := networkSunsetV11(network.NetworkID)
	if _, err := ledger.ValidateBootstrapGenesisWeightsV11([]uint64{power}, sunset); err != nil {
		return GenesisValidatorTx{}, err
	}
	sig, err := SignGentxV11(key, network.NetworkID, anchor, timestamp, protocol.PolicyHashV3(network.Policy, sunset), power)
	if err != nil {
		return GenesisValidatorTx{}, err
	}
	return GenesisValidatorTx{
		Address: key.Address.String(), PubKeyHex: hex.EncodeToString(key.PublicKeyBytes()),
		VotingPower: power, GentxSigHex: hex.EncodeToString(sig),
	}, nil
}

// GenesisDocHashV11 computes DomainHash("noegesis/v1/genesis-doc", CanonicalJSONV11(doc))
// committing every byte of all 11 pre-hash GenesisDocV11 fields (SPEC-003 §3.8.2).
func GenesisDocHashV11(doc GenesisDocV11) (ncrypto.Hash, error) {
	if doc.GenesisCommittee == nil {
		doc.GenesisCommittee = []GenesisValidatorTx{}
	}
	raw, err := CanonicalJSONV11(doc)
	if err != nil {
		return ncrypto.Hash{}, err
	}
	return ncrypto.DomainHash(DomainGenesisDocV11, raw), nil
}

// RejectForbiddenGenesisRunesV11 validates UTF-8 and rejects every rune in
// Unicode General Categories Cc, Zl, Zp, or Unicode property Bidi_Control
// (SPEC-003 §3.8.2).
func RejectForbiddenGenesisRunesV11(field, s string) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("%w: field %s contains invalid UTF-8", ErrGenesisForbiddenRuneV11, field)
	}
	for _, r := range s {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) || unicode.Is(unicode.Bidi_Control, r) {
			return fmt.Errorf("%w: field %s contains forbidden rune U+%04X", ErrGenesisForbiddenRuneV11, field, r)
		}
	}
	return nil
}

var genesisTopLevelKeysV11 = map[string]bool{
	"spec_version":           true,
	"network":                true,
	"network_id":             true,
	"external_anchor":        true,
	"genesis_time_unix":      true,
	"zero_premine":           true,
	"baseline_arch_hash":     true,
	"baseline_weight_root":   true,
	"policy_hash":            true,
	"genesis_committee":      true,
	"genesis_committee_hash": true,
	"genesis_doc_hash":       true,
	"genesis_state_root":     true,
	"genesis_hash":           true,
}

var genesisCommitteeEntryKeysV11 = map[string]bool{
	"address":       true,
	"pubkey_hex":    true,
	"voting_power":  true,
	"gentx_sig_hex": true,
}

func validateSafeJSONNumberV11(num json.Number) error {
	s := string(num)
	if !genesisJSONIntReV11.MatchString(s) {
		return fmt.Errorf("%w: non-canonical or non-integer JSON number %q", ErrGenesisUnsafeIntV11, s)
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return fmt.Errorf("%w: JSON number %q overflows int64", ErrGenesisUnsafeIntV11, s)
	}
	if v > MaxSafeJSONIntV11 || v < -MaxSafeJSONIntV11 {
		return fmt.Errorf("%w: JSON number %d exceeds safe range [-%d, %d]", ErrGenesisUnsafeIntV11, v, MaxSafeJSONIntV11, MaxSafeJSONIntV11)
	}
	return nil
}

// ScanStrictGenesisJSONV11 walks raw JSON tokens before struct decoding to
// enforce SPEC-003 §3.8.2 strict encoding guarantees independently of
// encoding/json's case-insensitive field matching and last-key-wins semantics:
//   - rejects leading UTF-8 BOM, non-object root, and trailing tokens;
//   - rejects duplicate keys, unknown keys (including removed v10 fields
//     epoch_duration_blocks / free_slots_per_epoch), and case-variant /
//     Unicode-folded keys at every nesting level;
//   - rejects any JSON numeric literal > 2^53-1 (or non-integer);
//   - requires voting_power to be encoded as a JSON string (never a number)
//     and genesis_committee to be a JSON array of objects.
func ScanStrictGenesisJSONV11(raw []byte) error {
	if len(raw) == 0 {
		return fmt.Errorf("%w: empty genesis input", ErrGenesisEncodingV11)
	}
	if bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
		return fmt.Errorf("%w: leading UTF-8 BOM forbidden", ErrGenesisEncodingV11)
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: parse root token: %v", ErrGenesisEncodingV11, err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return fmt.Errorf("%w: top-level JSON value must be an object", ErrGenesisEncodingV11)
	}

	seenTop := make(map[string]bool, len(genesisTopLevelKeysV11))
	for dec.More() {
		ktok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w: parse top-level key: %v", ErrGenesisEncodingV11, err)
		}
		key, ok := ktok.(string)
		if !ok {
			return fmt.Errorf("%w: expected string key at top level", ErrGenesisEncodingV11)
		}
		if !genesisTopLevelKeysV11[key] {
			return fmt.Errorf("%w: top-level key %q", ErrGenesisUnknownKeyV11, key)
		}
		if seenTop[key] {
			return fmt.Errorf("%w: top-level key %q", ErrGenesisDuplicateKeyV11, key)
		}
		seenTop[key] = true

		if key == "genesis_committee" {
			if err := scanGenesisCommitteeArrayV11(dec); err != nil {
				return err
			}
			continue
		}
		vtok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w: parse value for %q: %v", ErrGenesisEncodingV11, key, err)
		}
		switch val := vtok.(type) {
		case json.Delim:
			return fmt.Errorf("%w: unexpected nested container for scalar key %q", ErrGenesisEncodingV11, key)
		case json.Number:
			if key != "genesis_time_unix" {
				return fmt.Errorf("%w: unexpected numeric value for key %q", ErrGenesisEncodingV11, key)
			}
			if err := validateSafeJSONNumberV11(val); err != nil {
				return err
			}
		case bool:
			if key != "zero_premine" {
				return fmt.Errorf("%w: unexpected bool value for key %q", ErrGenesisEncodingV11, key)
			}
		case string:
			if key == "genesis_time_unix" || key == "zero_premine" {
				return fmt.Errorf("%w: unexpected string value for key %q", ErrGenesisEncodingV11, key)
			}
		default:
			return fmt.Errorf("%w: unexpected null/invalid value for key %q", ErrGenesisEncodingV11, key)
		}
	}

	endTok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: parse closing root object: %v", ErrGenesisEncodingV11, err)
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return fmt.Errorf("%w: expected closing '}' for root object", ErrGenesisEncodingV11)
	}
	if extraTok, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%w: trailing token %v after root object", ErrGenesisEncodingV11, extraTok)
	}
	if len(seenTop) != len(genesisTopLevelKeysV11) {
		return fmt.Errorf("%w: missing required top-level fields (got %d, want %d)", ErrGenesisEncodingV11, len(seenTop), len(genesisTopLevelKeysV11))
	}
	return nil
}

func scanGenesisCommitteeArrayV11(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: parse genesis_committee: %v", ErrGenesisEncodingV11, err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return fmt.Errorf("%w: genesis_committee must be a JSON array", ErrGenesisEncodingV11)
	}
	idx := 0
	for dec.More() {
		etok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w: parse genesis_committee[%d]: %v", ErrGenesisEncodingV11, idx, err)
		}
		if d, ok := etok.(json.Delim); !ok || d != '{' {
			return fmt.Errorf("%w: genesis_committee[%d] must be a JSON object", ErrGenesisEncodingV11, idx)
		}
		seenEntry := make(map[string]bool, len(genesisCommitteeEntryKeysV11))
		for dec.More() {
			ktok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("%w: parse genesis_committee[%d] key: %v", ErrGenesisEncodingV11, idx, err)
			}
			key, ok := ktok.(string)
			if !ok {
				return fmt.Errorf("%w: expected string key in genesis_committee[%d]", ErrGenesisEncodingV11, idx)
			}
			if !genesisCommitteeEntryKeysV11[key] {
				return fmt.Errorf("%w: genesis_committee[%d] key %q", ErrGenesisUnknownKeyV11, idx, key)
			}
			if seenEntry[key] {
				return fmt.Errorf("%w: genesis_committee[%d] key %q", ErrGenesisDuplicateKeyV11, idx, key)
			}
			seenEntry[key] = true

			vtok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("%w: parse genesis_committee[%d].%s: %v", ErrGenesisEncodingV11, idx, key, err)
			}
			switch val := vtok.(type) {
			case string:
				// All 4 fields (address, pubkey_hex, voting_power, gentx_sig_hex) are JSON strings.
			case json.Number:
				if err := validateSafeJSONNumberV11(val); err != nil {
					return err
				}
				return fmt.Errorf("%w: genesis_committee[%d].%s must be a JSON string, not a number", ErrGenesisEncodingV11, idx, key)
			default:
				return fmt.Errorf("%w: genesis_committee[%d].%s must be a JSON string", ErrGenesisEncodingV11, idx, key)
			}
		}
		closeObj, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w: close genesis_committee[%d]: %v", ErrGenesisEncodingV11, idx, err)
		}
		if d, ok := closeObj.(json.Delim); !ok || d != '}' {
			return fmt.Errorf("%w: expected '}' closing genesis_committee[%d]", ErrGenesisEncodingV11, idx)
		}
		if len(seenEntry) != len(genesisCommitteeEntryKeysV11) {
			return fmt.Errorf("%w: genesis_committee[%d] missing required fields (got %d, want %d)", ErrGenesisEncodingV11, idx, len(seenEntry), len(genesisCommitteeEntryKeysV11))
		}
		idx++
	}
	closeArr, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: close genesis_committee array: %v", ErrGenesisEncodingV11, err)
	}
	if d, ok := closeArr.(json.Delim); !ok || d != ']' {
		return fmt.Errorf("%w: expected ']' closing genesis_committee", ErrGenesisEncodingV11)
	}
	return nil
}

func validateExternalAnchorV11(network, anchor string) error {
	if err := RejectForbiddenGenesisRunesV11("external_anchor", anchor); err != nil {
		return err
	}
	if network == NetworkDevnet && strings.HasPrefix(anchor, "devnet:") {
		if len(anchor) <= len("devnet:") {
			return fmt.Errorf("%w: devnet external_anchor must be non-empty after 'devnet:'", ErrGenesisInvalidFieldV11)
		}
		return nil
	}
	btcPart, headline, ok := strings.Cut(anchor, " | ")
	if !ok {
		return fmt.Errorf("%w: external_anchor must use structured format 'btc:<height>:<64-hex> | <headline>'", ErrGenesisInvalidFieldV11)
	}
	m := genesisBTCAnchorReV11.FindStringSubmatch(btcPart)
	if m == nil {
		return fmt.Errorf("%w: invalid bitcoin anchor prefix %q", ErrGenesisInvalidFieldV11, btcPart)
	}
	btcHeight, err := strconv.ParseUint(m[1], 10, 64)
	if err != nil || btcHeight < 1 {
		return fmt.Errorf("%w: invalid bitcoin anchor height %q", ErrGenesisInvalidFieldV11, m[1])
	}
	if len(headline) < 1 || len(headline) > MaxGenesisAnchorHeadlineBytesV11 {
		return fmt.Errorf("%w: external_anchor headline byte length %d out of [1, %d]", ErrGenesisInvalidFieldV11, len(headline), MaxGenesisAnchorHeadlineBytesV11)
	}
	return nil
}

// VerifyGenesisFileV11 strictly parses and cryptographically verifies a raw
// Wire v11 canonical genesis.json document against the caller-supplied local
// NichePolicy and SunsetPolicyParams (SPEC-003 §3.8.2, Plan item 08).
//
// Validation executes cheap structural and size checks BEFORE any ML-DSA-65
// signature verification (in particular, committee-size bounds run before all
// gentx signature checks):
//   - enforces MaxGenesisFileBytesV11 (4 MiB), strict raw JSON tokens (zero
//     BOM, duplicate/unknown/case-variant keys, trailing tokens, or unsafe
//     integers > 2^53-1), and byte-exact CanonicalJSONV11 round-trip equality;
//   - validates spec_version, network, network_id, zero_premine,
//     genesis_time_unix, external_anchor, forbidden Unicode runes, and strict
//     lowercase hex formats;
//   - enforces committee bounds (<= MaxActiveValidators = 256 on ALL networks
//     returning ledger.ErrCommitteeTooLarge; >= 1 on testnet/mainnet returning
//     ledger.ErrEmptyValidatorSet; empty committee allowed on devnet single-proposer
//     mode without applying the bootstrap weight lower bound);
//   - validates local policy via protocol.ValidatePolicyV3 and matches
//     protocol.PolicyHashV3(local, sunset) == policy_hash (ErrGenesisFileMismatch);
//   - validates every gentx (pubkey length, address == AddressFromPublicKey,
//     strictly ascending raw 32-byte addresses, shared
//     ledger.ValidateBootstrapGenesisWeightsV11 bounds, and fail-closed ML-DSA-65
//     verification over GentxDigestV11 under ContextGenesisGentxV11);
//   - recomputes and compares genesis_committee_hash (via ledger.ValidatorSet.Hash;
//     all-zero hash for empty devnet single-proposer committee per §3.8.2) and
//     genesis_doc_hash (GenesisDocHashV11).
//
// Recompute StateRoot_v1 and Header_0 from the validated document and
// compare both remaining hashes, including for single-proposer devnet.
//
// Test-only until Wire v11 cutover (docs/WIRE-V11-PLAN.md item 08 / item 22).
func VerifyGenesisFileV11(raw []byte, local protocol.NichePolicy, sunset protocol.SunsetPolicyParams) (*GenesisFileSpecV11, error) {
	verified, err := verifyGenesisV11(raw, local, sunset, nil)
	if err != nil {
		return nil, err
	}
	return verified.spec, nil
}

// BuildNetworkGenesisV11 constructs the canonical genesis file from signed
// gentx entries. No proposer key or running node participates in the ceremony.
func BuildNetworkGenesisV11(mode, anchor string, timestamp int64, entries []GenesisValidatorTx) ([]byte, error) {
	network, err := ResolveNetworkV11(mode)
	if err != nil {
		return nil, err
	}
	if len(entries) > protocol.MaxActiveValidators {
		return nil, ledger.ErrCommitteeTooLarge
	}
	// Order by raw address, not its Bech32m spelling. Never mutate caller input.
	addresses := make(map[string]ncrypto.Address, len(entries))
	for _, entry := range entries {
		addr, err := ncrypto.ParseAddress(entry.Address)
		if err != nil {
			return nil, fmt.Errorf("%w: genesis committee address: %v", ErrGenesisInvalidFieldV11, err)
		}
		addresses[entry.Address] = addr
	}
	committee := slices.Clone(entries)
	slices.SortFunc(committee, func(a, b GenesisValidatorTx) int {
		left, right := addresses[a.Address], addresses[b.Address]
		return bytes.Compare(left[:], right[:])
	})
	sunset := networkSunsetV11(network.NetworkID)
	baseline := miner.NewByteUniformBrain()
	if _, err := baseline.ValidateForV11(network.Policy.Tier); err != nil {
		return nil, err
	}
	genesisMode := network.Mode
	if genesisMode == NetworkTechtest {
		genesisMode = NetworkTestnet
	}
	spec := GenesisFileSpecV11{
		SpecVersion:        GenesisSpecVersionV11,
		Network:            genesisMode,
		NetworkID:          network.NetworkID,
		ExternalAnchor:     anchor,
		GenesisTimeUnix:    timestamp,
		ZeroPremine:        network.ZeroPremine,
		BaselineArchHash:   baseline.ArchHash().Hex(),
		BaselineWeightRoot: baseline.WeightRoot().Hex(),
		PolicyHash:         protocol.PolicyHashV3(network.Policy, sunset).Hex(),
		GenesisCommittee:   committee,
	}
	verified, err := deriveGenesisV11(spec, network.Policy, sunset, &network.NetworkID)
	if err != nil {
		return nil, err
	}
	raw, err := CanonicalJSONV11(verified.spec)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxGenesisFileBytesV11 {
		return nil, ErrGenesisTooLargeV11
	}
	return raw, nil
}

func networkSunsetV11(networkID string) protocol.SunsetPolicyParams {
	if networkID == protocol.TechTestnetID {
		return protocol.TechTestnetSunsetPolicyParams()
	}
	if networkID == "noegesis-mainnet-1" {
		return protocol.MainnetSunsetPolicyParams()
	}
	return protocol.TestnetSunsetPolicyParams()
}

// VerifyNetworkGenesisV11 binds the canonical document to a locally selected
// network. A matching policy hash alone cannot distinguish networks that share
// the same economic parameters.
func VerifyNetworkGenesisV11(raw []byte, networkID string) (*GenesisFileSpecV11, error) {
	verified, err := verifyNetworkGenesisV11(raw, networkID)
	if err != nil {
		return nil, err
	}
	return verified.spec, nil
}

func verifyNetworkGenesisV11(raw []byte, networkID string) (*verifiedGenesisV11, error) {
	policy, ok := protocol.PolicyForNetwork(networkID)
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownNetwork, networkID)
	}
	return verifyGenesisV11(raw, policy, networkSunsetV11(networkID), &networkID)
}

type verifiedGenesisV11 struct {
	spec  *GenesisFileSpecV11
	block *GenesisBlockV11
}

func verifyGenesisV11(raw []byte, local protocol.NichePolicy, sunset protocol.SunsetPolicyParams, expectedID *string) (*verifiedGenesisV11, error) {
	// a. Enforce 4 MiB file-size cap before parsing.
	if len(raw) > MaxGenesisFileBytesV11 {
		return nil, fmt.Errorf("%w: size %d > %d", ErrGenesisTooLargeV11, len(raw), MaxGenesisFileBytesV11)
	}

	// b & c. Strict raw JSON token scan (BOM, root object, trailing tokens,
	// duplicate/unknown/case-variant keys, numeric literals <= 2^53-1).
	if err := ScanStrictGenesisJSONV11(raw); err != nil {
		return nil, err
	}

	// d. Decode into typed struct and enforce byte-for-byte CanonicalJSONV11 equality.
	var spec GenesisFileSpecV11
	if err := json.Unmarshal(raw, &spec); err != nil {
		return nil, fmt.Errorf("%w: unmarshal: %v", ErrGenesisEncodingV11, err)
	}
	if spec.GenesisCommittee == nil {
		spec.GenesisCommittee = []GenesisValidatorTx{}
	}
	reencoded, err := CanonicalJSONV11(&spec)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(raw, reencoded) {
		return nil, fmt.Errorf("%w: input is not byte-exact canonical JSON", ErrGenesisEncodingV11)
	}

	declared := []struct{ name, value string }{
		{"genesis_committee_hash", spec.GenesisCommitteeHash},
		{"genesis_doc_hash", spec.GenesisDocHash},
		{"genesis_state_root", spec.GenesisStateRoot},
		{"genesis_hash", spec.GenesisHash},
	}
	for _, field := range declared {
		if err := RejectForbiddenGenesisRunesV11(field.name, field.value); err != nil {
			return nil, err
		}
		if !genesisLowerHex64ReV11.MatchString(field.value) {
			return nil, fmt.Errorf("%w: field %s must be 64 lowercase hex chars", ErrGenesisInvalidFieldV11, field.name)
		}
	}
	verified, err := deriveGenesisV11(spec, local, sunset, expectedID)
	if err != nil {
		return nil, err
	}
	derived := []string{verified.spec.GenesisCommitteeHash, verified.spec.GenesisDocHash, verified.spec.GenesisStateRoot, verified.spec.GenesisHash}
	for i, field := range declared {
		if field.value != derived[i] {
			return nil, fmt.Errorf("%w: %s %s != recomputed %s", ErrGenesisDerivedMismatchV11, field.name, field.value, derived[i])
		}
	}
	return verified, nil
}

// Both ceremony and verification must validate the same signed inputs. Compute
// all four commitments from those inputs, never from file-supplied hashes.
const soloAnchorPrefixV11 = "devnet:solo:"

// The address is derived from the canonical document, never from peer input
// or a local configuration override. Only an empty devnet may use this prefix.
func soloProposerV11(spec *GenesisFileSpecV11) (ncrypto.Address, error) {
	var zero ncrypto.Address
	suffix, reserved := strings.CutPrefix(spec.ExternalAnchor, soloAnchorPrefixV11)
	if len(spec.GenesisCommittee) != 0 || spec.Network != NetworkDevnet {
		if reserved {
			return zero, fmt.Errorf("%w: reserved solo anchor", ErrGenesisInvalidFieldV11)
		}
		return zero, nil
	}
	if spec.NetworkID != "noegesis-devnet-1" || !reserved || !genesisLowerHex64ReV11.MatchString(suffix) {
		return zero, fmt.Errorf("%w: single-proposer devnet requires a bound address", ErrGenesisInvalidFieldV11)
	}
	hash, err := decodeHash32(suffix)
	if err != nil || ncrypto.Address(hash) == zero {
		return zero, fmt.Errorf("%w: invalid single-proposer address", ErrGenesisInvalidFieldV11)
	}
	return ncrypto.Address(hash), nil
}

func deriveGenesisV11(spec GenesisFileSpecV11, local protocol.NichePolicy, sunset protocol.SunsetPolicyParams, expectedID *string) (*verifiedGenesisV11, error) {
	if spec.GenesisCommittee == nil {
		spec.GenesisCommittee = []GenesisValidatorTx{}
	}
	// e. Top-level field validation (forbidden runes, spec_version, network,
	// network_id, zero_premine, genesis_time_unix, external_anchor, 32-byte hashes).
	for _, kv := range []struct {
		name string
		val  string
	}{
		{"spec_version", spec.SpecVersion},
		{"network", spec.Network},
		{"network_id", spec.NetworkID},
		{"external_anchor", spec.ExternalAnchor},
		{"baseline_arch_hash", spec.BaselineArchHash},
		{"baseline_weight_root", spec.BaselineWeightRoot},
		{"policy_hash", spec.PolicyHash},
	} {
		if err := RejectForbiddenGenesisRunesV11(kv.name, kv.val); err != nil {
			return nil, err
		}
	}
	if spec.SpecVersion != GenesisSpecVersionV11 {
		return nil, fmt.Errorf("%w: spec_version %q != %q", ErrGenesisInvalidFieldV11, spec.SpecVersion, GenesisSpecVersionV11)
	}
	switch spec.Network {
	case NetworkMainnet, NetworkTestnet:
		if !spec.ZeroPremine {
			return nil, fmt.Errorf("%w: network %s requires zero_premine=true", ErrGenesisInvalidFieldV11, spec.Network)
		}
		if spec.GenesisTimeUnix <= 0 || spec.GenesisTimeUnix > MaxSafeJSONIntV11 {
			return nil, fmt.Errorf("%w: genesis_time_unix %d out of (0, %d] on %s", ErrGenesisInvalidFieldV11, spec.GenesisTimeUnix, MaxSafeJSONIntV11, spec.Network)
		}
	case NetworkDevnet:
		if spec.GenesisTimeUnix < 0 || spec.GenesisTimeUnix > MaxSafeJSONIntV11 {
			return nil, fmt.Errorf("%w: genesis_time_unix %d out of [0, %d] on devnet", ErrGenesisInvalidFieldV11, spec.GenesisTimeUnix, MaxSafeJSONIntV11)
		}
	default:
		return nil, fmt.Errorf("%w: unsupported network %q", ErrGenesisInvalidFieldV11, spec.Network)
	}
	if !genesisNetworkIDReV11.MatchString(spec.NetworkID) {
		return nil, fmt.Errorf("%w: invalid network_id %q", ErrGenesisInvalidFieldV11, spec.NetworkID)
	}
	if expectedID != nil {
		mode := spec.Network
		if *expectedID == protocol.TechTestnetID && mode == NetworkTestnet {
			mode = NetworkTechtest
		}
		network, err := ResolveNetworkV11(mode)
		if err != nil {
			return nil, err
		}
		if spec.NetworkID != *expectedID || network.NetworkID != *expectedID {
			return nil, fmt.Errorf("%w: network %q with ID %q does not match local network %q", ErrGenesisFileMismatch, spec.Network, spec.NetworkID, *expectedID)
		}
	}
	if err := validateExternalAnchorV11(spec.Network, spec.ExternalAnchor); err != nil {
		return nil, err
	}
	for _, hf := range []struct {
		name string
		val  string
	}{
		{"baseline_arch_hash", spec.BaselineArchHash},
		{"baseline_weight_root", spec.BaselineWeightRoot},
		{"policy_hash", spec.PolicyHash},
	} {
		if !genesisLowerHex64ReV11.MatchString(hf.val) {
			return nil, fmt.Errorf("%w: field %s must be 64 lowercase hex chars", ErrGenesisInvalidFieldV11, hf.name)
		}
	}

	// f. Committee count bounds (strictly BEFORE per-entry parsing and ML-DSA verification).
	if len(spec.GenesisCommittee) > protocol.MaxActiveValidators {
		return nil, fmt.Errorf("%w: got %d validators, max %d", ledger.ErrCommitteeTooLarge, len(spec.GenesisCommittee), protocol.MaxActiveValidators)
	}
	if (spec.Network == NetworkTestnet || spec.Network == NetworkMainnet) && len(spec.GenesisCommittee) == 0 {
		return nil, fmt.Errorf("%w: network=%s", ledger.ErrEmptyValidatorSet, spec.Network)
	}

	proposer, err := soloProposerV11(&spec)
	if err != nil {
		return nil, err
	}

	// g. Validate local policy v3 and require exact policy_hash match.
	if err := protocol.ValidatePolicyV3(local, sunset); err != nil {
		return nil, err
	}
	expectedPolHash := protocol.PolicyHashV3(local, sunset)
	if spec.PolicyHash != expectedPolHash.Hex() {
		return nil, fmt.Errorf("%w: local policy_hash %s != genesis policy_hash %s", ErrGenesisFileMismatch, expectedPolHash.Hex(), spec.PolicyHash)
	}

	// h. Per-entry gentx checks 1–3 (pubkey length, address derivation, strict
	//    ascending raw 32-byte address order, and shared bootstrap weight bounds).
	type parsedGentx struct {
		addr  ncrypto.Address
		pk    []byte
		sig   []byte
		power uint64
	}
	parsed := make([]parsedGentx, 0, len(spec.GenesisCommittee))
	powers := make([]uint64, 0, len(spec.GenesisCommittee))
	vals := make([]ledger.Validator, 0, len(spec.GenesisCommittee))
	var prevAddr ncrypto.Address

	for i, gv := range spec.GenesisCommittee {
		if err := RejectForbiddenGenesisRunesV11(fmt.Sprintf("genesis_committee[%d].address", i), gv.Address); err != nil {
			return nil, err
		}
		if err := RejectForbiddenGenesisRunesV11(fmt.Sprintf("genesis_committee[%d].pubkey_hex", i), gv.PubKeyHex); err != nil {
			return nil, err
		}
		if err := RejectForbiddenGenesisRunesV11(fmt.Sprintf("genesis_committee[%d].gentx_sig_hex", i), gv.GentxSigHex); err != nil {
			return nil, err
		}
		if !isStrictLowerHexLenV11(gv.PubKeyHex, ncrypto.PublicKeySize*2) {
			return nil, fmt.Errorf("%w: genesis_committee[%d].pubkey_hex must be %d lowercase hex chars", ErrGenesisInvalidFieldV11, i, ncrypto.PublicKeySize*2)
		}
		if !isStrictLowerHexLenV11(gv.GentxSigHex, ncrypto.SignatureSize*2) {
			return nil, fmt.Errorf("%w: genesis_committee[%d].gentx_sig_hex must be %d lowercase hex chars", ErrGenesisInvalidFieldV11, i, ncrypto.SignatureSize*2)
		}
		addr, err := ncrypto.ParseAddress(gv.Address)
		if err != nil {
			return nil, fmt.Errorf("%w: genesis_committee[%d].address: %v", ErrGenesisInvalidFieldV11, i, err)
		}
		if gv.Address != addr.String() {
			return nil, fmt.Errorf("%w: genesis_committee[%d].address %q is not canonical lowercase bech32m (want %s)", ErrGenesisInvalidFieldV11, i, gv.Address, addr.String())
		}
		pk, err := hex.DecodeString(gv.PubKeyHex)
		if err != nil || len(pk) != ncrypto.PublicKeySize {
			return nil, fmt.Errorf("%w: genesis_committee[%d].pubkey_hex invalid length %d", ErrGenesisInvalidFieldV11, i, len(pk))
		}
		if derived := ncrypto.AddressFromPublicKey(pk); derived != addr {
			return nil, fmt.Errorf("%w: genesis_committee[%d] address %s != AddressFromPublicKey %s", ncrypto.ErrAddressMismatch, i, addr, derived)
		}
		if i > 0 && bytes.Compare(prevAddr[:], addr[:]) >= 0 {
			return nil, fmt.Errorf("%w: genesis_committee[%d] address %s <= previous %s", ErrGenesisCommitteeOrderV11, i, addr, prevAddr)
		}
		prevAddr = addr
		sig, err := hex.DecodeString(gv.GentxSigHex)
		if err != nil || len(sig) != ncrypto.SignatureSize {
			return nil, fmt.Errorf("%w: genesis_committee[%d].gentx_sig_hex invalid length %d", ErrGenesisInvalidFieldV11, i, len(sig))
		}
		parsed = append(parsed, parsedGentx{addr: addr, pk: pk, sig: sig, power: gv.VotingPower})
		powers = append(powers, gv.VotingPower)
		vals = append(vals, ledger.Validator{
			Address:     addr,
			PubKey:      pk,
			VotingPower: gv.VotingPower,
		})
	}

	// Architect ruling #6: devnet empty committee (single-proposer mode) has no
	// bootstrap weight, so ValidateBootstrapGenesisWeightsV11 applies whenever
	// len(GenesisCommittee) > 0 (always on testnet/mainnet, and on non-empty devnet).
	if len(powers) > 0 {
		if _, err := ledger.ValidateBootstrapGenesisWeightsV11(powers, sunset); err != nil {
			return nil, err
		}
	}

	// i. Per-entry gentx check 4 & 5: fail-closed ML-DSA-65 signature verification.
	for i, p := range parsed {
		dig := GentxDigestV11(spec.NetworkID, spec.ExternalAnchor, spec.GenesisTimeUnix, expectedPolHash, p.addr, p.pk, p.power)
		if err := ncrypto.Verify(p.pk, ContextGenesisGentxV11, dig[:], p.sig); err != nil {
			return nil, fmt.Errorf("%w: genesis_committee[%d] (%s): %v", ErrGenesisGentxSigInvalidV11, i, p.addr, err)
		}
	}

	// j. Derive the committee and document commitments.
	var wantCommitteeHash string
	if len(vals) > 0 {
		vs, err := ledger.NewValidatorSet(vals)
		if err != nil {
			return nil, err
		}
		wantCommitteeHash = vs.Hash().Hex()
	} else {
		// Non-BFT single-proposer devnet mode uses zero validator-set hash (SPEC-003 §3.8.2).
		wantCommitteeHash = (ncrypto.Hash{}).Hex()
	}
	spec.GenesisCommitteeHash = wantCommitteeHash
	wantDocHash, err := GenesisDocHashV11(spec.Doc())
	if err != nil {
		return nil, err
	}
	spec.GenesisDocHash = wantDocHash.Hex()

	// k. Neither declared hash is an input to the state or the header.
	block, err := buildGenesisBlockV11(&spec, wantDocHash, vals, proposer, local, sunset)
	if err != nil {
		return nil, err
	}
	spec.GenesisStateRoot = block.Header.StateRoot.Hex()
	spec.GenesisHash = block.Header.Hash().Hex()
	return &verifiedGenesisV11{spec: &spec, block: block}, nil
}
