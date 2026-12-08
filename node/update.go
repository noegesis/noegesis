package node

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

const (
	DomainReleaseManifest  = "noegesis/v0/release-manifest"
	ContextReleaseManifest = "noegesis/v0/sig/release-manifest"
	MaxReleaseManifestSize = 1 << 20 // 1 MiB strict bound on remote manifest fetch
)

var (
	ErrInvalidReleaseManifest  = errors.New("node: invalid release manifest")
	ErrInvalidReleaseSignature = errors.New("node: invalid post-quantum release manifest signature")
	ErrUntrustedReleaseSigner  = errors.New("node: release manifest signer is not in trusted maintainer set")
	ErrBinaryHashMismatch      = errors.New("node: local binary SHA-256 does not match signed release manifest")
)

// ReleaseManifest is a read-only, FIPS 204 ML-DSA-65 signed software release
// descriptor. Noegesis nodes NEVER auto-download or auto-execute binaries;
// operators verify this manifest offline/online via `noegesis-node check-update`
// before choosing whether to upgrade.
type ReleaseManifest struct {
	Version         string            `json:"version"`
	ProtocolVersion uint32            `json:"protocol_version"`
	MinPeerVersion  uint32            `json:"min_peer_version"`
	NetworkID       string            `json:"network_id"`
	PublishedUnix   int64             `json:"published_unix"`
	ReleaseURL      string            `json:"release_url"`
	SHA256Sums      map[string]string `json:"sha256sums"`
	Notes           string            `json:"notes,omitempty"`
	SignerPubKeyHex string            `json:"signer_pubkey_hex"`
	SignatureHex    string            `json:"signature_hex"`
}

// UpdateCheckReport summarizes a strictly read-only release signature & version check.
type UpdateCheckReport struct {
	Verified         bool   `json:"verified"`
	SignerShort      string `json:"signer_short"`
	SignerAddress    string `json:"signer_address"`
	LocalClient      string `json:"local_client"`
	LocalProtocol    uint32 `json:"local_protocol_version"`
	LatestVersion    string `json:"latest_version"`
	LatestProtocol   uint32 `json:"latest_protocol_version"`
	MinPeerVersion   uint32 `json:"min_peer_version"`
	NetworkID        string `json:"network_id"`
	ReleaseURL       string `json:"release_url"`
	UpgradeAvailable bool   `json:"upgrade_available"`
	UpgradeRequired  bool   `json:"upgrade_required"`
	Status           string `json:"status"`
}

func appendLenBytes(buf []byte, s string) []byte {
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(s)))
	return append(buf, []byte(s)...)
}

// CanonicalBytes serializes all signed fields of ReleaseManifest deterministically
// so any 1-bit tamper in version, protocol version, URL, or SHA256SUMS breaks
// the post-quantum ML-DSA-65 signature.
func (m *ReleaseManifest) CanonicalBytes() []byte {
	buf := make([]byte, 0, 512)
	buf = append(buf, []byte(DomainReleaseManifest)...)
	buf = append(buf, 0)
	buf = appendLenBytes(buf, m.Version)
	buf = binary.BigEndian.AppendUint32(buf, m.ProtocolVersion)
	buf = binary.BigEndian.AppendUint32(buf, m.MinPeerVersion)
	buf = appendLenBytes(buf, m.NetworkID)
	buf = binary.BigEndian.AppendUint64(buf, uint64(m.PublishedUnix))
	buf = appendLenBytes(buf, m.ReleaseURL)
	buf = appendLenBytes(buf, m.Notes)

	keys := make([]string, 0, len(m.SHA256Sums))
	for k := range m.SHA256Sums {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(keys)))
	for _, k := range keys {
		buf = appendLenBytes(buf, k)
		buf = appendLenBytes(buf, strings.ToLower(strings.TrimSpace(m.SHA256Sums[k])))
	}
	return buf
}

// SignReleaseManifest signs m with a post-quantum FIPS 204 ML-DSA-65 keypair.
func SignReleaseManifest(kp *ncrypto.KeyPair, m *ReleaseManifest) error {
	if kp == nil || m == nil || m.Version == "" || m.ProtocolVersion == 0 {
		return ErrInvalidReleaseManifest
	}
	sig, err := kp.SignDeterministic(ContextReleaseManifest, m.CanonicalBytes())
	if err != nil {
		return err
	}
	m.SignerPubKeyHex = hex.EncodeToString(kp.PublicKeyBytes())
	m.SignatureHex = hex.EncodeToString(sig)
	return nil
}

// VerifyReleaseManifest checks the FIPS 204 ML-DSA-65 signature on m and
// verifies that the derived signer address belongs to trustedSigners.
func VerifyReleaseManifest(m *ReleaseManifest, trustedSigners []ncrypto.Address) (ncrypto.Address, error) {
	if m == nil || m.Version == "" || m.ProtocolVersion == 0 {
		return ncrypto.Address{}, ErrInvalidReleaseManifest
	}
	if len(trustedSigners) == 0 {
		return ncrypto.Address{}, fmt.Errorf("%w: empty trusted signer list", ErrUntrustedReleaseSigner)
	}
	pub, err := hex.DecodeString(strings.TrimSpace(m.SignerPubKeyHex))
	if err != nil || len(pub) == 0 {
		return ncrypto.Address{}, fmt.Errorf("%w: malformed signer pubkey", ErrInvalidReleaseSignature)
	}
	sig, err := hex.DecodeString(strings.TrimSpace(m.SignatureHex))
	if err != nil || len(sig) == 0 {
		return ncrypto.Address{}, fmt.Errorf("%w: malformed signature", ErrInvalidReleaseSignature)
	}
	if err := ncrypto.Verify(pub, ContextReleaseManifest, m.CanonicalBytes(), sig); err != nil {
		return ncrypto.Address{}, fmt.Errorf("%w: %v", ErrInvalidReleaseSignature, err)
	}
	signerAddr := ncrypto.AddressFromPublicKey(pub)
	for _, allowed := range trustedSigners {
		if signerAddr == allowed {
			return signerAddr, nil
		}
	}
	return signerAddr, fmt.Errorf("%w: got %s (%s)", ErrUntrustedReleaseSigner, signerAddr.Short(), signerAddr.Hex())
}

// VerifyBinarySHA256 hashes a local downloaded release binary and compares it
// strictly against expectedHex from a verified ReleaseManifest.
func VerifyBinarySHA256(filePath, expectedHex string) error {
	expectedHex = strings.ToLower(strings.TrimSpace(expectedHex))
	if len(expectedHex) != 64 {
		return fmt.Errorf("%w: invalid expected sha256 length", ErrBinaryHashMismatch)
	}
	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != expectedHex {
		return fmt.Errorf("%w: got %s, want %s", ErrBinaryHashMismatch, got, expectedHex)
	}
	return nil
}

// CheckUpdate verifies m against trustedSigners and compares its protocol version
// against localProto without modifying any files or executing remote code.
func CheckUpdate(localProto uint32, localClient string, m *ReleaseManifest, trustedSigners []ncrypto.Address) (*UpdateCheckReport, error) {
	signerAddr, err := VerifyReleaseManifest(m, trustedSigners)
	if err != nil {
		return nil, err
	}
	rep := &UpdateCheckReport{
		Verified:         true,
		SignerShort:      signerAddr.Short(),
		SignerAddress:    signerAddr.Hex(),
		LocalClient:      localClient,
		LocalProtocol:    localProto,
		LatestVersion:    m.Version,
		LatestProtocol:   m.ProtocolVersion,
		MinPeerVersion:   m.MinPeerVersion,
		NetworkID:        m.NetworkID,
		ReleaseURL:       m.ReleaseURL,
		UpgradeAvailable: m.ProtocolVersion > localProto,
		UpgradeRequired:  m.MinPeerVersion > localProto,
		Status:           "UP_TO_DATE",
	}
	switch {
	case rep.UpgradeRequired:
		rep.Status = "UPGRADE_REQUIRED"
	case rep.UpgradeAvailable:
		rep.Status = "UPGRADE_AVAILABLE"
	}
	return rep, nil
}

// LoadReleaseManifest reads a JSON ReleaseManifest from a local file path or
// an http(s):// URL with strict size & timeout bounds.
func LoadReleaseManifest(source string) (*ReleaseManifest, error) {
	source = strings.TrimSpace(source)
	if source == "" {
		return nil, fmt.Errorf("%w: empty manifest source", ErrInvalidReleaseManifest)
	}
	var raw []byte
	var err error
	if strings.HasPrefix(source, "https://") || strings.HasPrefix(source, "http://") {
		client := &http.Client{Timeout: 10 * time.Second}
		resp, err := client.Get(source)
		if err != nil {
			return nil, fmt.Errorf("node: fetch release manifest: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("node: fetch release manifest HTTP %d", resp.StatusCode)
		}
		raw, err = io.ReadAll(io.LimitReader(resp.Body, MaxReleaseManifestSize+1))
		if err != nil {
			return nil, err
		}
		if len(raw) > MaxReleaseManifestSize {
			return nil, fmt.Errorf("%w: manifest exceeds %d bytes", ErrInvalidReleaseManifest, MaxReleaseManifestSize)
		}
	} else {
		raw, err = os.ReadFile(source)
		if err != nil {
			return nil, err
		}
	}

	var m ReleaseManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidReleaseManifest, err)
	}
	return &m, nil
}
