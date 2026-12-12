package node

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
)

func TestNoviceOnboardingFixesP0AndP1(t *testing.T) {
	dir := t.TempDir()
	comm, _, _ := testPublicGenesisCommittee(t, "novice-onboarding")

	// 1. P0-1 & P1-1: Boot a zero-premine testnet node with DataDir.
	n1, err := NewDevnetNodeWithConfig(Config{
		Network:          NetworkTestnet,
		GenesisCommittee: comm,
		DataDir:          dir,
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

	// Verify node-identity.json exists with strict 0600 permissions (explicit t.Skip on Windows).
	idPath := filepath.Join(dir, "node-identity.json")
	info, err := os.Stat(idPath)
	if err != nil {
		t.Fatalf("stat %s: %v", idPath, err)
	}
	t.Run("unix_node_identity_mode_0600", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX 0600 file mode bits are not enforced by Windows ACLs")
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected node-identity.json mode 0600, got %#o", perm)
		}
	})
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

	// 3. P0 #5 (Consensus Invariant #8): ALL custodial HTTP signing/control endpoints
	//    MUST be completely removed (404/405) on BOTH testnet AND devnet (zero devnet exception).
	removedCustodialEndpoints := []struct {
		path string
		body string
	}{
		{"/api/block/produce", `{"count":1}`},
		{"/api/miner/train_epoch", `{"miner":"Alice","arch":"unigram"}`},
		{"/api/miner/commit", `{"miner":"Alice"}`},
		{"/api/miner/reveal", `{"miner":"Alice"}`},
		{"/api/miner/bootstrap_commit", `{"use_node_identity":true}`},
		{"/api/tx/transfer", `{"from":"Alice","to":"VerifierBob","amount_noe":1}`},
		{"/api/validator/stake", `{"account":"Alice","amount_noe":100}`},
		{"/api/validator/unstake", `{"account":"Alice","amount_noe":100}`},
	}
	for _, tc := range removedCustodialEndpoints {
		resp, err := http.Post(srv.URL+tc.path, "application/json", bytes.NewBufferString(tc.body))
		if err != nil {
			t.Fatalf("POST %s: %v", tc.path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("expected HTTP 404/405 for removed custodial POST %s on testnet, got %d", tc.path, resp.StatusCode)
		}
	}

	// 3b. Client-signed TxBootstrapCommit via POST /api/tx/submit succeeds with zero keys over HTTP.
	// Sign TxBootstrapCommit locally with the persisted identity key and submit via POST /api/tx/submit.
	var archH, weightR, nonceH ncrypto.Hash
	for i := range archH {
		archH[i] = 0x11
		weightR[i] = 0x22
		nonceH[i] = 0x33
	}
	kp := n1.Identity.LatticeKey
	commitH := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  kp.Address,
		Tier:       st.TierID,
		Epoch:      st.Epoch,
		ArchHash:   archH,
		WeightRoot: weightR,
		Nonce:      nonceH,
	})
	ticket := protocol.MineGenesisTicket(kp.Address, st.Epoch, st.TierID, commitH, st.BootstrapDifficulty)
	sc, err := ncrypto.SignCommitment(kp, st.TierID, st.Epoch, 0, commitH)
	if err != nil {
		t.Fatalf("sign commitment: %v", err)
	}
	bootTx, err := ledger.NewBootstrapCommitTx(kp, sc, &ticket, 0, 0)
	if err != nil {
		t.Fatalf("new bootstrap tx: %v", err)
	}
	rawBootTx, err := p2p.EncodeTx(bootTx)
	if err != nil {
		t.Fatalf("encode bootstrap tx: %v", err)
	}
	subBootBody, _ := json.Marshal(map[string]string{
		"tx_base64": base64.StdEncoding.EncodeToString(rawBootTx),
	})
	subBootResp, err := http.Post(srv.URL+"/api/tx/submit", "application/json", bytes.NewReader(subBootBody))
	if err != nil {
		t.Fatalf("POST /api/tx/submit (bootstrap): %v", err)
	}
	var subBootOut map[string]any
	_ = json.NewDecoder(subBootResp.Body).Decode(&subBootOut)
	subBootResp.Body.Close()
	if subBootResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on client-signed TxBootstrapCommit via /api/tx/submit, got %d (%+v)", subBootResp.StatusCode, subBootOut)
	}
	if subBootOut["sender"] != firstAddr {
		t.Fatalf("expected sender %s, got %+v", firstAddr, subBootOut)
	}
	if len(firstAddr) != 62 || !strings.HasPrefix(firstAddr, "noe1") {
		t.Fatalf("expected canonical Bech32m noe1... address (len=62), got %q (len=%d)", firstAddr, len(firstAddr))
	}
	// Typo in last char of Bech32m address MUST be rejected by /api/balance with HTTP 400!
	typoAddr := firstAddr[:len(firstAddr)-1] + "q"
	if firstAddr[len(firstAddr)-1] == 'q' {
		typoAddr = firstAddr[:len(firstAddr)-1] + "p"
	}
	typoResp, err := http.Get(srv.URL + "/api/balance?address=" + typoAddr)
	if err != nil {
		t.Fatalf("GET /api/balance typo: %v", err)
	}
	typoResp.Body.Close()
	if typoResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for checksum-typo address %q, got %d", typoAddr, typoResp.StatusCode)
	}

	// /api/accounts displays LocalNode ML-DSA-65 identity while n1.AccountAddrs remains strictly empty.
	if len(n1.AccountAddrs) != 0 {
		t.Fatalf("testnet must keep n.AccountAddrs empty, got %d", len(n1.AccountAddrs))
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
		Network:          NetworkTestnet,
		GenesisCommittee: comm,
		DataDir:          dir,
	})
	if err != nil {
		t.Fatalf("reload NewDevnetNodeWithConfig: %v", err)
	}
	defer n2.Close()
	if got := n2.Identity.LatticeKey.Address.Hex(); got != firstHex {
		t.Fatalf("identity drifted across restart: got %s want %s", got, firstHex)
	}

	// 6. P1-4 unified canonical full noe1_<64-hex> address format in VerifyReleaseManifest / CheckUpdate.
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
	if rep.SignerAddress != kpGood.Address.String() {
		t.Fatalf("expected canonical full signer address %s, got %+v", kpGood.Address.String(), rep)
	}
	_, err = VerifyReleaseManifest(m, []ncrypto.Address{kpRogue.Address})
	if err == nil || !strings.Contains(err.Error(), kpGood.Address.String()) {
		t.Fatalf("expected canonical full signer address %s on error, got %v", kpGood.Address.String(), err)
	}

	// 7. P0-1: Testnet MUST reject label-derived validator seeds by default.
	if _, err := NewDevnetNodeWithConfig(Config{
		Network:           NetworkTestnet,
		ValidatorSeed:     "noegesis-bft-val-1",
		BFTCommitteeSeeds: []string{"noegesis-bft-val-1", "noegesis-bft-val-2", "noegesis-bft-val-3"},
	}); err == nil || !strings.Contains(err.Error(), "forbidden on testnet") {
		t.Fatalf("expected testnet to reject label validator seeds by default, got err=%v", err)
	}

	// 8. P0-2: Client-signed TxValidatorStake via POST /api/tx/submit joins a -dynamic-bft genesis committee (3 -> 4)!
	dynNode, err := NewDevnetNodeWithConfig(Config{
		Network:           NetworkDevnet,
		BFTCommitteeSeeds: []string{"boot-1", "boot-2", "boot-3"},
		DynamicStakedBFT:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dynNode.Close()
	dynNode.PublishSnapshot()
	dynSrv := httptest.NewServer(dynNode.Handler())
	defer dynSrv.Close()

	// Verify /api/validators distinguishes genesis_bootstrap_weight from onchain_stake with full noe1_<64-hex> addresses.
	vResp0, err := http.Get(dynSrv.URL + "/api/validators")
	if err != nil {
		t.Fatal(err)
	}
	var vData0 map[string]any
	_ = json.NewDecoder(vResp0.Body).Decode(&vData0)
	vResp0.Body.Close()
	if vData0["dynamic_bft_enabled"] != true || int(vData0["validator_count"].(float64)) != 3 {
		t.Fatalf("expected 3 genesis bootstrap validators with dynamic_bft_enabled=true, got %+v", vData0)
	}

	// Alice signs TxValidatorStake locally and broadcasts via POST /api/tx/submit (zero node-hosted account keys).
	aliceKP := clientMustDemoKey(t, "Alice")
	stakeTx, err := ledger.NewValidatorStakeTx(aliceKP, 100*protocol.NoetsPerNOE, DefaultBaseFee, 0)
	if err != nil {
		t.Fatal(err)
	}
	rawTx, err := p2p.EncodeTx(stakeTx)
	if err != nil {
		t.Fatal(err)
	}
	subBody, _ := json.Marshal(map[string]string{"tx_base64": base64.StdEncoding.EncodeToString(rawTx)})
	subResp, err := http.Post(dynSrv.URL+"/api/tx/submit", "application/json", bytes.NewReader(subBody))
	if err != nil {
		t.Fatal(err)
	}
	var subOut map[string]any
	_ = json.NewDecoder(subResp.Body).Decode(&subOut)
	subResp.Body.Close()
	if subResp.StatusCode != http.StatusOK || subOut["sender"] != aliceKP.Address.String() {
		t.Fatalf("expected 200 on POST /api/tx/submit, got %d (%+v)", subResp.StatusCode, subOut)
	}

	// Produce a block signed by the 3 genesis validators -> Alice dynamically joins as validator #4 (3 -> 4)!
	b1, _ := ValidatorKeyFromSeed("boot-1")
	b2, _ := ValidatorKeyFromSeed("boot-2")
	b3, _ := ValidatorKeyFromSeed("boot-3")
	signers := []*ncrypto.KeyPair{b1, b2, b3}
	sched := mustProposerForHeight(t, dynNode.Chain.Validators(), 1, dynNode.Chain.Tip().Hash())
	var propKP *ncrypto.KeyPair
	for _, s := range signers {
		if s.Address == sched.Address {
			propKP = s
			break
		}
	}
	if _, err := dynNode.Chain.ProduceBFTBlock(propKP, signers, 1770000100); err != nil {
		t.Fatalf("ProduceBFTBlock with Alice stake tx: %v", err)
	}
	// Under CometBFT H+2 validator-set pipeline delay, Alice joins NextValidators immediately
	// and activates in Validators at height 1+2 = 3 (after transition block #2).
	if got := len(dynNode.Chain.Validators().Validators); got != 3 {
		t.Fatalf("H+2 delay: height 2 committee must remain 3, got %d", got)
	}
	if got := len(dynNode.Chain.NextValidators().Validators); got != 4 {
		t.Fatalf("expected NextValidators (H+2) to grow 3 -> 4 after Alice TxValidatorStake, got %d", got)
	}
	sched2 := mustProposerForHeight(t, dynNode.Chain.Validators(), 2, dynNode.Chain.Tip().Hash())
	var propKP2 *ncrypto.KeyPair
	for _, s := range signers {
		if s.Address == sched2.Address {
			propKP2 = s
			break
		}
	}
	if _, err := dynNode.Chain.ProduceBFTBlock(propKP2, signers, 1770000101); err != nil {
		t.Fatalf("ProduceBFTBlock height 2 transition: %v", err)
	}
	if got := len(dynNode.Chain.Validators().Validators); got != 4 {
		t.Fatalf("expected dynamic BFT committee to grow 3 -> 4 at height 3 (H+2), got %d", got)
	}
}
