package node

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

func TestReleaseManifestPQSignatureAndTamperDefense(t *testing.T) {
	maintainer, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("test-maintainer", []byte("release-key-1")))
	if err != nil {
		t.Fatal(err)
	}
	attacker, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("test-attacker", []byte("rogue-key")))
	if err != nil {
		t.Fatal(err)
	}

	// Create a dummy release binary and compute its real SHA-256
	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "noegesis-node-v0.4.0-darwin-arm64")
	binPayload := []byte("NOEGESIS-SIGNED-BINARY-V0.4.0-PAYLOAD")
	if err := os.WriteFile(binPath, binPayload, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(binPayload)
	sumHex := hex.EncodeToString(sum[:])

	manifest := &ReleaseManifest{
		Version:         "0.4.0",
		ProtocolVersion: 4,
		MinPeerVersion:  3,
		NetworkID:       "noegesis-mainnet-1",
		PublishedUnix:   1796705000,
		ReleaseURL:      "https://github.com/noegesis/noegesis/releases/tag/v0.4.0",
		SHA256Sums: map[string]string{
			filepath.Base(binPath): sumHex,
		},
		Notes: "PEX + DNS Seeds + PQ Signed Update Verification",
	}
	if err := SignReleaseManifest(maintainer, manifest); err != nil {
		t.Fatalf("SignReleaseManifest: %v", err)
	}

	trusted := []ncrypto.Address{maintainer.Address}

	// 1. Legitimate manifest + HTTP fetch passes strictly read-only CheckUpdate
	rawJSON, _ := json.Marshal(manifest)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(rawJSON)
	}))
	defer srv.Close()

	loaded, err := LoadReleaseManifest(srv.URL)
	if err != nil {
		t.Fatalf("LoadReleaseManifest URL: %v", err)
	}
	rep, err := CheckUpdate(3, "noegesis-node/0.3.1", loaded, trusted)
	if err != nil {
		t.Fatalf("CheckUpdate valid manifest: %v", err)
	}
	if !rep.Verified || !rep.UpgradeAvailable || rep.UpgradeRequired || rep.Status != "UPGRADE_AVAILABLE" {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if err := VerifyBinarySHA256(binPath, loaded.SHA256Sums[filepath.Base(binPath)]); err != nil {
		t.Fatalf("VerifyBinarySHA256 valid binary: %v", err)
	}

	// 2. Attack 1 (MITM Supply-Chain Tamper): alter SHA256Sums by 1 hex char -> ML-DSA-65 MUST reject!
	tampered := *loaded
	tampered.SHA256Sums = map[string]string{
		filepath.Base(binPath): "0" + sumHex[1:],
	}
	if _, err := CheckUpdate(3, "noegesis-node/0.3.1", &tampered, trusted); !errors.Is(err, ErrInvalidReleaseSignature) {
		t.Fatalf("expected ErrInvalidReleaseSignature on tampered sha256sums, got %v", err)
	}

	// 3. Attack 2 (Rogue Key): attacker signs valid ML-DSA-65 manifest with untrusted key -> MUST reject!
	rogue := *manifest
	rogue.ReleaseURL = "https://evil.example/backdoor"
	if err := SignReleaseManifest(attacker, &rogue); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckUpdate(3, "noegesis-node/0.3.1", &rogue, trusted); !errors.Is(err, ErrUntrustedReleaseSigner) {
		t.Fatalf("expected ErrUntrustedReleaseSigner for rogue key, got %v", err)
	}

	// 4. Attack 3 (Trojan Local Binary): 1-byte altered binary fails SHA-256 verification!
	trojanPath := filepath.Join(tmpDir, "trojan-binary")
	if err := os.WriteFile(trojanPath, append(binPayload, '!'), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := VerifyBinarySHA256(trojanPath, loaded.SHA256Sums[filepath.Base(binPath)]); !errors.Is(err, ErrBinaryHashMismatch) {
		t.Fatalf("expected ErrBinaryHashMismatch on trojan binary, got %v", err)
	}
}
