package node

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

func TestNoviceOnboardingFixesP0AndP1(t *testing.T) {
	dir := t.TempDir()

	// 1. P0-1 & P1-1: Boot a zero-premine testnet node with DataDir.
	n1, err := NewDevnetNodeWithConfig(Config{
		Network: NetworkTestnet,
		DataDir: dir,
	})
	if err != nil {
		t.Fatalf("NewDevnetNodeWithConfig(testnet): %v", err)
	}
	if len(n1.Network.DefaultDNSSeeds) == 0 {
		t.Fatalf("expected non-empty DefaultDNSSeeds for testnet")
	}
	if n1.Identity == nil || n1.IdentityPath == "" {
		t.Fatalf("expected persisted node identity in data-dir")
	}

	// Verify node-identity.json exists with strict 0600 permissions.
	idPath := filepath.Join(dir, "node-identity.json")
	info, err := os.Stat(idPath)
	if err != nil {
		t.Fatalf("stat %s: %v", idPath, err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected node-identity.json mode 0600, got %#o", perm)
	}
	firstAddr := n1.Identity.LatticeKey.Address.String()
	firstHex := n1.Identity.LatticeKey.Address.Hex()

	srv := httptest.NewServer(n1.Handler())
	defer srv.Close()

	// 2. P0-1 & P1-1: /api/status exposes node_address, identity_file, and isolated=true warning when 0 peers.
	stResp, err := http.Get(srv.URL + "/api/status")
	if err != nil {
		t.Fatalf("GET /api/status: %v", err)
	}
	defer stResp.Body.Close()
	var st StatusResponse
	if err := json.NewDecoder(stResp.Body).Decode(&st); err != nil {
		t.Fatalf("decode /api/status: %v", err)
	}
	if st.NodeAddress != firstAddr || st.NodeAddressHex != firstHex {
		t.Fatalf("status node_address mismatch: got %q/%q want %q/%q", st.NodeAddress, st.NodeAddressHex, firstAddr, firstHex)
	}
	if st.IdentityFile != idPath {
		t.Fatalf("status identity_file mismatch: got %q want %q", st.IdentityFile, idPath)
	}
	if !st.Isolated || !strings.Contains(st.SyncWarning, "0 peers") {
		t.Fatalf("expected isolated=true with sync_warning on 0-peer testnet, got isolated=%v warn=%q", st.Isolated, st.SyncWarning)
	}

	// Verify public SynapsePulse strips identity_file and data_dir.
	pulse := n1.BuildSynapsePulse()
	if pulse.Status.IdentityFile != "" || pulse.Status.DataDir != "" {
		t.Fatalf("SynapsePulse leaked local host paths: identity=%q dataDir=%q", pulse.Status.IdentityFile, pulse.Status.DataDir)
	}

	// 3. P0-2: testnet MUST forbid ALL devnet-only endpoints with HTTP 403 Forbidden.
	devnetOnlyChecks := []struct {
		path string
		body string
	}{
		{"/api/block/produce", `{"count":1}`},
		{"/api/miner/train_epoch", `{"miner":"Alice","arch":"unigram"}`},
		{"/api/tx/transfer", `{"from":"Alice","to":"VerifierBob","amount_noe":1}`},
		{"/api/bounties/create", `{"sponsor":"VerifierBob","title":"x","mode":"compression","reward_noe":10,"exam_text":"hello"}`},
		{"/api/bounties/settle", `{"id":1}`},
		{"/api/validator/stake", `{"account":"Alice","amount_noe":100}`},
		{"/api/validator/unstake", `{"account":"Alice","amount_noe":100}`},
	}
	for _, tc := range devnetOnlyChecks {
		resp, err := http.Post(srv.URL+tc.path, "application/json", bytes.NewBufferString(tc.body))
		if err != nil {
			t.Fatalf("POST %s: %v", tc.path, err)
		}
		var errBody map[string]string
		_ = json.NewDecoder(resp.Body).Decode(&errBody)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected HTTP 403 on testnet POST %s, got %d (%v)", tc.path, resp.StatusCode, errBody)
		}
		if !strings.Contains(errBody["error"], "devnet") {
			t.Fatalf("expected clear devnet-only reason on %s, got %q", tc.path, errBody["error"])
		}
	}

	// 3b. P0-1: bootstrap_commit without miner_seed_hex signs directly with local node persisted ML-DSA-65 identity.
	bcBody, _ := json.Marshal(map[string]any{
		"arch_hash":   strings.Repeat("11", 32),
		"weight_root": strings.Repeat("22", 32),
		"nonce_hex":   strings.Repeat("33", 32),
	})
	bcResp, err := http.Post(srv.URL+"/api/miner/bootstrap_commit", "application/json", bytes.NewReader(bcBody))
	if err != nil {
		t.Fatalf("POST /api/miner/bootstrap_commit: %v", err)
	}
	var bcOut map[string]any
	_ = json.NewDecoder(bcResp.Body).Decode(&bcOut)
	bcResp.Body.Close()
	if bcResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on node-identity bootstrap_commit, got %d (%+v)", bcResp.StatusCode, bcOut)
	}
	if bcOut["miner_address"] != firstHex || bcOut["miner_short"] != firstAddr {
		t.Fatalf("expected bootstrap_commit to sign with node identity %s (%s), got %+v", firstAddr, firstHex, bcOut)
	}

	// /api/accounts displays LocalNode ML-DSA-65 identity while n1.Accounts remains strictly empty.
	if len(n1.Accounts) != 0 {
		t.Fatalf("testnet must keep n.Accounts empty, got %d", len(n1.Accounts))
	}
	accResp, err := http.Get(srv.URL + "/api/accounts")
	if err != nil {
		t.Fatalf("GET /api/accounts: %v", err)
	}
	defer accResp.Body.Close()
	var accs []AccountDTO
	_ = json.NewDecoder(accResp.Body).Decode(&accs)
	if len(accs) != 1 || accs[0].Address != firstAddr {
		t.Fatalf("expected LocalNode account %s in /api/accounts, got %+v", firstAddr, accs)
	}

	// 4. P1-2: /v1/chat/completions on Gen #0 returns 503 structured error (never 40 NUL bytes).
	chatResp, err := http.Post(srv.URL+"/v1/chat/completions", "application/json",
		bytes.NewBufferString(`{"model":"noegesis-latest","messages":[{"role":"user","content":"hello"}],"max_tokens":40}`))
	if err != nil {
		t.Fatalf("POST /v1/chat/completions: %v", err)
	}
	defer chatResp.Body.Close()
	if chatResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on Gen #0 chat completion, got %d", chatResp.StatusCode)
	}
	var chatErr struct {
		Error struct {
			Message string `json:"message"`
			Code    string `json:"code"`
		} `json:"error"`
	}
	_ = json.NewDecoder(chatResp.Body).Decode(&chatErr)
	if chatErr.Error.Code != "genesis_unsynced_gen0" || strings.Contains(chatErr.Error.Message, "\x00") {
		t.Fatalf("unexpected Gen #0 chat error payload: %+v", chatErr)
	}

	// /api/brain/infer on Gen #0 returns empty continuation + clear notice (never NUL bytes).
	inferResp, err := http.Post(srv.URL+"/api/brain/infer", "application/json",
		bytes.NewBufferString(`{"prompt":"hello","max_tokens":16}`))
	if err != nil {
		t.Fatalf("POST /api/brain/infer: %v", err)
	}
	defer inferResp.Body.Close()
	var inferBody map[string]any
	_ = json.NewDecoder(inferResp.Body).Decode(&inferBody)
	if cont, _ := inferBody["continuation"].(string); cont != "" {
		t.Fatalf("expected empty continuation on Gen #0 infer, got %q", cont)
	}
	if notice, _ := inferBody["notice"].(string); notice == "" {
		t.Fatalf("expected informative notice on Gen #0 infer")
	}

	n1.Close()

	// 5. P1-1 persistence across restart: reloading the same DataDir restores the exact same identity.
	n2, err := NewDevnetNodeWithConfig(Config{
		Network: NetworkTestnet,
		DataDir: dir,
	})
	if err != nil {
		t.Fatalf("reload NewDevnetNodeWithConfig: %v", err)
	}
	defer n2.Close()
	if got := n2.Identity.LatticeKey.Address.Hex(); got != firstHex {
		t.Fatalf("identity drifted across restart: got %s want %s", got, firstHex)
	}

	// 6. P1-1 unified address format in VerifyReleaseManifest / CheckUpdate.
	kpGood, _ := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("test/good", []byte("1")))
	kpRogue, _ := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("test/rogue", []byte("2")))
	m := &ReleaseManifest{
		Version:         "0.9.1",
		ProtocolVersion: 7,
		MinPeerVersion:  7,
		NetworkID:       "noegesis-testnet-1",
		SHA256Sums:      map[string]string{"bin": strings.Repeat("a", 64)},
	}
	if err := SignReleaseManifest(kpGood, m); err != nil {
		t.Fatalf("SignReleaseManifest: %v", err)
	}
	rep, err := CheckUpdate(7, "noegesis-node/0.9.0", m, []ncrypto.Address{kpGood.Address})
	if err != nil {
		t.Fatalf("CheckUpdate good: %v", err)
	}
	if rep.SignerShort != kpGood.Address.Short() || rep.SignerAddress != kpGood.Address.Hex() {
		t.Fatalf("unexpected report signer fields: %+v", rep)
	}
	_, err = VerifyReleaseManifest(m, []ncrypto.Address{kpRogue.Address})
	if err == nil || !strings.Contains(err.Error(), kpGood.Address.Short()) || !strings.Contains(err.Error(), kpGood.Address.Hex()) {
		t.Fatalf("expected unified short+hex signer format on error, got %v", err)
	}
}
