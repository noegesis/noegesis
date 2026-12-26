package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/node"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
)

type fixture21 struct {
	snapshot    node.ProvenanceSnapshotV11
	model       []byte
	genesisPath string
	now         int64
}

func must21[T any](t *testing.T, v T, err error) T {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func fixtureKey21(t *testing.T, id byte) *ncrypto.KeyPair {
	t.Helper()
	key, err := ncrypto.KeyPairFromSeed([ncrypto.SeedSize]byte{id})
	return must21(t, key, err)
}

func newFixture21(t *testing.T) fixture21 {
	return buildFixture21(t, false)
}

func buildFixture21(t *testing.T, wrongNonce bool) fixture21 {
	t.Helper()
	f := fixture21{now: 1770000100, genesisPath: filepath.Join("..", "..", "spec", "testdata", "spec003_v11_genesis_golden.json")}
	raw, err := os.ReadFile(f.genesisPath)
	if err != nil {
		t.Fatal(err)
	}
	policy, sunset := protocol.InterimDevnetDesktopPolicy(), protocol.TestnetSunsetPolicyParams()
	spec, err := node.VerifyGenesisFileV11(raw, policy, sunset)
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := node.AssembleGenesisBlockV11(raw, policy, sunset)
	if err != nil {
		t.Fatal(err)
	}
	brain := testfixtures.NewBigramBrain()
	f.model, err = miner.EncodeBrainV11(brain)
	if err != nil {
		t.Fatal(err)
	}
	s := &f.snapshot
	s.Network, s.NetworkID, s.PolicyHash = spec.Network, spec.NetworkID, spec.PolicyHash
	s.Blocks = make([]node.ProvenanceBlockV11, 8)
	s.Blocks[0].Header = genesis.Header
	key := fixtureKey21(t, 1)
	tier := protocol.DefaultEdgePolicy().Tier.TierID
	nonce := [ncrypto.NonceSize]byte{2}
	commitment := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr: key.Address, Tier: tier, Epoch: 1, ArchHash: brain.ArchHash(), WeightRoot: brain.WeightRoot(), Nonce: nonce,
	})
	signed, err := ncrypto.SignCommitment(key, tier, 1, protocol.MinValidatorStakeNoets, commitment)
	if err != nil {
		t.Fatal(err)
	}
	commit, err := ledger.NewCommitTx(key, signed, ledger.DefaultMinMempoolFeeNoets, 1)
	if err != nil {
		t.Fatal(err)
	}
	if wrongNonce {
		nonce[0]++
	}
	rev, err := protocol.SignRevealV11(key, tier, 1, brain, nonce, 123, 456, ncrypto.Hash{3}, []ncrypto.Hash{{4}})
	if err != nil {
		t.Fatal(err)
	}
	reveal, err := ledger.NewRevealTx(key, rev, ledger.DefaultMinMempoolFeeNoets, 2)
	if err != nil {
		t.Fatal(err)
	}
	transfer, err := ledger.NewTransferTx(key, fixtureKey21(t, 2).Address, 100, ledger.DefaultMinMempoolFeeNoets, 0)
	if err != nil {
		t.Fatal(err)
	}
	s.Blocks[1].Txs = []*ledger.Tx{transfer, commit}
	s.Blocks[2].Txs = []*ledger.Tx{reveal}
	s.Generations = []node.ProvenanceGenerationV11{{}, {
		BrainGeneration: node.BrainGeneration{Generation: 1, Epoch: 1, ArchHash: brain.ArchHash().Hex(), WeightRoot: brain.WeightRoot().Hex(), LossMicroNats: 456},
		CommitHeight:    1, CommitIndex: 1, RevealHeight: 2, FinalizedHeight: 3,
	}}
	// Three successive committees with disjoint keys. Only the chosen
	// checkpoint committee is exported, even when querying an earlier height.
	var sets [3]*ledger.ValidatorSet
	var keys [3][]*ncrypto.KeyPair
	for i := range sets {
		var vals []ledger.Validator
		for j := range 4 {
			k := fixtureKey21(t, byte(10+4*i+j))
			keys[i] = append(keys[i], k)
			vals = append(vals, ledger.Validator{Address: k.Address, PubKey: k.PublicKeyBytes(), VotingPower: 1})
		}
		sets[i], err = ledger.NewValidatorSet(vals)
		if err != nil {
			t.Fatal(err)
		}
	}
	history := []ncrypto.Hash{genesis.Header.Hash()}
	for i := 1; i < len(s.Blocks); i++ {
		b := &s.Blocks[i]
		group := (i - 1) / 3
		b.Committee = sets[group]
		h := &b.Header
		h.Height = uint64(i)
		h.Epoch = 1
		h.TimestampUnix = f.now
		h.PrevHash = history[i-1]
		h.HistoryRoot = ncrypto.ComputeHistoryMMRRoot(history)
		h.ValidatorsHash = b.Committee.Hash()
		h.NextValidatorsHash = sets[i/3].Hash()
		h.TxCount = uint32(len(b.Txs))
		h.TxRoot, err = ledger.ComputeTxRootV11(b.Txs)
		if err != nil {
			t.Fatal(err)
		}
		if i >= 3 {
			h.BaselineArchHash, h.BaselineWeightRoot = brain.ArchHash(), brain.WeightRoot()
		}
		if i > 3 {
			h.Epoch = 2
		}
		b.QC = &ledger.QuorumCertificate{Height: h.Height, BlockHash: h.Hash()}
		for _, k := range keys[group][:3] {
			vote, err := ledger.SignPrecommit(k, history[0], h.Height, 0, h.Hash())
			if err != nil {
				t.Fatal(err)
			}
			b.QC.Votes = append(b.QC.Votes, vote)
		}
		history = append(history, h.Hash())
	}
	return f
}

func (f fixture21) export(t *testing.T, query string, want int) node.ProvenanceV11 {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle("/api/brain/provenance", &f.snapshot)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/brain/provenance"+query, nil))
	if rec.Code != want {
		t.Fatalf("%q: HTTP %d, want %d: %s", query, rec.Code, want, rec.Body)
	}
	var p node.ProvenanceV11
	if want == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
			t.Fatal(err)
		}
		if p.VerificationStatus != "unverified_node_response" {
			t.Fatal(p.VerificationStatus)
		}
	}
	return p
}

func (f fixture21) trust(height uint64) checkpointTrustV11 {
	return checkpointTrustV11{genesis: f.snapshot.Blocks[0].Header.Hash(), height: height, hash: f.snapshot.Blocks[height].Header.Hash(), period: 5, now: f.now}
}

func TestV11_21_ProvenanceAcrossCommittees(t *testing.T) {
	f := newFixture21(t)
	for _, q := range []string{"?checkpoint_height=", "?checkpoint_height=+3", "?checkpoint_height=03", "?checkpoint_height=-1", "?checkpoint_height=2", "?checkpoint_height=3&checkpoint_height=4", "?checkpoint_height=18446744073709551616", "?gen=2"} {
		f.export(t, q, http.StatusBadRequest)
	}
	f.export(t, "?checkpoint_height=8", http.StatusNotFound)
	f.export(t, "?gen=0", http.StatusNotFound)
	for _, height := range []uint64{3, 4, 7} {
		query := "?gen=1&checkpoint_height=" + strconv.FormatUint(height, 10)
		if height == 7 {
			query = ""
		}
		p := f.export(t, query, http.StatusOK)
		if p.CheckpointHeight != height || (p.FinalizedMMRProof == nil) != (height == 3) || len(p.CheckpointValidators) != 4 || p.LossMicroNats != 456 {
			t.Fatal("wrong checkpoint or export shape")
		}
		trust := f.trust(height)
		if status, err := verifyProvenanceV11(&p, f.model, trust); err != nil || status != "verified" {
			t.Fatalf("height %d: %q %v", height, status, err)
		}
		p.VerificationStatus = "verified"
		trust.height, trust.hash = 0, ncrypto.Hash{}
		if status, err := verifyProvenanceV11(&p, f.model, trust); err != nil || status != "unverified_long_range" {
			t.Fatalf("untrusted proof: %q %v", status, err)
		}
	}
}

func TestV11_21_RejectTampering(t *testing.T) {
	f := newFixture21(t)
	original := f.export(t, "", http.StatusOK)
	raw, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*node.ProvenanceV11){
		"claimed genesis":      func(p *node.ProvenanceV11) { p.GenesisHash = p.ArchHash },
		"genesis path":         func(p *node.ProvenanceV11) { p.GenesisMMRProof.PeakSiblings[0] = p.ArchHash },
		"commit path":          func(p *node.ProvenanceV11) { p.CommitMMRProof = nil },
		"reveal path":          func(p *node.ProvenanceV11) { p.RevealMMRProof = p.CommitMMRProof },
		"final path":           func(p *node.ProvenanceV11) { p.FinalizedMMRProof.PeakSiblings[0] = p.WeightRoot },
		"checkpoint height":    func(p *node.ProvenanceV11) { p.CheckpointHeight-- },
		"checkpoint hash":      func(p *node.ProvenanceV11) { p.CheckpointBlockHash = p.ArchHash },
		"checkpoint committee": func(p *node.ProvenanceV11) { p.CheckpointValidators[0].VotingPower++ },
		"zero power":           func(p *node.ProvenanceV11) { p.CheckpointValidators[0].VotingPower = 0 },
		"excessive power":      func(p *node.ProvenanceV11) { p.CheckpointValidators[0].VotingPower = protocol.MaxTotalVotingPower },
		"missing address":      func(p *node.ProvenanceV11) { p.CheckpointValidators[0].Address = "" },
		"duplicate vote":       func(p *node.ProvenanceV11) { p.CheckpointQC.Votes[1] = p.CheckpointQC.Votes[0] },
		"insufficient quorum":  func(p *node.ProvenanceV11) { p.CheckpointQC.Votes = p.CheckpointQC.Votes[:2] },
		"forged QC": func(p *node.ProvenanceV11) {
			p.CheckpointQC.Votes[0].SignatureHex = strings.Repeat("00", ncrypto.SignatureSize)
		},
		"commit index":     func(p *node.ProvenanceV11) { p.CommitTxProof.Index = 0 },
		"leaf count":       func(p *node.ProvenanceV11) { p.RevealTxProof.LeafCount++ },
		"swapped tx":       func(p *node.ProvenanceV11) { p.CommitTxBase64 = p.RevealTxBase64 },
		"wrong epoch":      func(p *node.ProvenanceV11) { p.Epoch++ },
		"wrong arch":       func(p *node.ProvenanceV11) { p.ArchHash = p.WeightRoot },
		"wrong weights":    func(p *node.ProvenanceV11) { p.WeightRoot = p.ArchHash },
		"wrong final hash": func(p *node.ProvenanceV11) { p.FinalizedBlockHash = p.ArchHash },
		"truncated header": func(p *node.ProvenanceV11) { p.FinalizedHeaderHex = p.FinalizedHeaderHex[2:] },
		"reveal witness": func(p *node.ProvenanceV11) {
			data, err := base64.StdEncoding.DecodeString(p.RevealTxBase64)
			if err != nil {
				t.Fatal(err)
			}
			tx, err := p2p.DecodeTx(data)
			if err != nil {
				t.Fatal(err)
			}
			tx.Reveal.ClaimedSteps[0][0] ^= 1
			data, err = p2p.EncodeTx(tx)
			if err != nil {
				t.Fatal(err)
			}
			p.RevealTxBase64 = base64.StdEncoding.EncodeToString(data)
		},
	} {
		t.Run(name, func(t *testing.T) {
			var p node.ProvenanceV11
			if err := json.Unmarshal(raw, &p); err != nil {
				t.Fatal(err)
			}
			mutate(&p)
			if status, err := verifyProvenanceV11(&p, f.model, f.trust(7)); err == nil || status != "" {
				t.Fatalf("accepted %q", status)
			}
		})
	}
	p := f.export(t, "?checkpoint_height=3", http.StatusOK)
	p.FinalizedMMRProof = original.FinalizedMMRProof
	if _, err := verifyProvenanceV11(&p, f.model, f.trust(3)); err == nil {
		t.Fatal("unexpected MMR proof at checkpoint")
	}
	other, err := miner.EncodeBrainV11(testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyProvenanceV11(&original, other, f.trust(7)); err == nil {
		t.Fatal("accepted wrong model")
	}
}

func TestV11_21_SignedButUnbound(t *testing.T) {
	f := buildFixture21(t, true)
	p := f.export(t, "", http.StatusOK)
	if _, err := verifyProvenanceV11(&p, f.model, f.trust(7)); err == nil || !strings.Contains(err.Error(), "blind commitment mismatch") {
		t.Fatalf("expected binding failure after valid signatures and roots: %v", err)
	}
}

func TestV11_21_ValidAlternateWitness(t *testing.T) {
	f := newFixture21(t)
	p := f.export(t, "", http.StatusOK)
	tx := f.snapshot.Blocks[2].Txs[0]
	r := tx.Reveal
	key := fixtureKey21(t, 1)
	rev, err := protocol.SignRevealV11(key, r.Tier, r.Epoch, r.Brain, r.Nonce, r.ClaimedCanaryLoss, r.ClaimedFullLoss, r.ClaimedTraceRoot, []ncrypto.Hash{{5}})
	if err != nil {
		t.Fatal(err)
	}
	alternate, err := ledger.NewRevealTx(key, rev, tx.Fee, tx.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.VerifyTxV11(alternate); err != nil {
		t.Fatal(err)
	}
	raw, err := p2p.EncodeTx(alternate)
	if err != nil {
		t.Fatal(err)
	}
	p.RevealTxBase64 = base64.StdEncoding.EncodeToString(raw)
	if _, err := verifyProvenanceV11(&p, f.model, f.trust(7)); err == nil || !strings.Contains(err.Error(), "WTxID inclusion") {
		t.Fatalf("expected witness inclusion failure: %v", err)
	}
}

func TestV11_21_Freshness(t *testing.T) {
	for _, network := range []struct {
		id         string
		def, limit uint64
	}{
		{"noegesis-mainnet-1", 172800, 201600}, {"noegesis-testnet-1", 5, 6}, {"noegesis-techtest-1", 900, 1200}, {"", 5, 6},
	} {
		def, err := periodV11(network.id, nil)
		if err != nil || def != network.def {
			t.Fatal(network, def, err)
		}
		for _, n := range []uint64{0, 1, network.limit - 1, network.limit, math.MaxUint64} {
			_, err := periodV11(network.id, &n)
			if (err == nil) != (n > 0 && n < network.limit) {
				t.Fatal(network, n, err)
			}
		}
		for _, tc := range []struct {
			now, stamp int64
			ok         bool
		}{
			{1000, 1000 - int64(def), true}, {1000, 999 - int64(def), false}, {1000, 1600, true}, {1000, 1601, false},
			{math.MinInt64, math.MaxInt64, false}, {math.MaxInt64, math.MinInt64, false}, {math.MaxInt64, math.MaxInt64, true},
		} {
			h := ledger.BlockHeaderV11{Height: 1, TimestampUnix: tc.stamp}
			trust := checkpointTrustV11{height: 1, hash: h.Hash(), period: def, now: tc.now}
			if err := trust.check(h); (err == nil) != tc.ok {
				t.Fatal(network, tc, err)
			}
		}
	}
}

func TestV11_22_ExplicitVerifierSelection(t *testing.T) {
	f := newFixture21(t)
	proof := f.export(t, "", http.StatusOK)
	dir := t.TempDir()
	path := filepath.Join(dir, "noegesis_proof.json")
	raw, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "model.noe"), f.model, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{path, "-genesis-file", f.genesisPath}
	var out, stderr bytes.Buffer
	if code := run(append([]string{"--wire-v11"}, args...), &out, &stderr); code != 0 || out.String() != "unverified_long_range\n" {
		t.Fatalf("explicit v11 verification: exit %d, stdout %q, stderr %q", code, out.String(), stderr.String())
	}
	out.Reset()
	stderr.Reset()
	if code := run(args, &out, &stderr); code == 0 {
		t.Fatal("legacy verifier accepted a v11 proof")
	}
	out.Reset()
	stderr.Reset()
	if code := run([]string{"--wire-v11", path, "-allow-no-qc"}, &out, &stderr); code != 2 || out.Len() != 0 {
		t.Fatalf("v11 accepted a legacy trust override: exit %d, stdout %q", code, out.String())
	}
}

func TestV11_21_OfflineFiles(t *testing.T) {
	f := newFixture21(t)
	p := f.export(t, "", http.StatusOK)
	dir := t.TempDir()
	path := filepath.Join(dir, "proof.json")
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "model.noe"), f.model, 0600); err != nil {
		t.Fatal(err)
	}
	anchor := []string{"-genesis-hash", p.GenesisHash}
	checkpoint := []string{"-trusted-checkpoint-height", "7", "-trusted-checkpoint-hash", p.CheckpointBlockHash}
	run := func(want string, args ...string) {
		t.Helper()
		var out, stderr bytes.Buffer
		code := runV11WithClock(append([]string{path, "-json"}, args...), &out, &stderr, func() int64 { return f.now })
		if want == "" {
			if code == 0 || out.Len() != 0 {
				t.Fatalf("unexpected success: %s", out.String())
			}
			return
		}
		if code != 0 || out.String() != "{\"verification_status\":\""+want+"\"}\n" {
			t.Fatalf("exit %d: %s %s", code, out.String(), stderr.String())
		}
	}
	run("unverified_long_range", anchor...)
	var out, stderr bytes.Buffer
	if code := runV11(append([]string{path}, anchor...), &out, &stderr); code != 0 || out.String() != "unverified_long_range\n" {
		t.Fatalf("hash-only command: %d %s %s", code, out.String(), stderr.String())
	}
	run("verified", append(anchor, checkpoint...)...)
	run("verified", append([]string{"-genesis-file", f.genesisPath}, checkpoint...)...)
	run("", checkpoint...)
	run("", append(anchor, checkpoint[:2]...)...)
	run("", append(anchor, checkpoint[2:]...)...)
	run("", append(anchor, "-trusted-checkpoint-height", "6", "-trusted-checkpoint-hash", p.CheckpointBlockHash)...)
	run("", append(anchor, "-trusted-checkpoint-height", "7", "-trusted-checkpoint-hash", p.WeightRoot)...)
	run("", append(anchor, "-trusting-period-sec", "6")...)
	run("", append(anchor, "-trusting-period-sec", "0")...)
	run("", append(anchor, "-network-id", "noegesis-mainnet-1")...)
	run("", "-genesis-file", f.genesisPath, "-genesis-hash", p.WeightRoot)
	run("", "-genesis-hash", hex.EncodeToString(make([]byte, 32)))
	f.now += 6
	run("", append(anchor, checkpoint...)...)
	run("unverified_long_range", anchor...)
}

// This fixture signs real blocks and replays them through the node. Unlike
// the compact proof vectors, neither the winning index nor the post-state
// root is supplied by the test.
func TestV11_22_OfflineProofFromCertifiedHistory(t *testing.T) {
	const network = "noegesis-testnet-1"
	const anchor = "btc:950000:0000000000000000000000000000000000000000000000000000000000000000 | proof replay"
	const ts = int64(1770000100)
	const power = 200 * protocol.NoetsPerNOE
	policy := protocol.InterimDevnetDesktopPolicy()
	policyHash := protocol.PolicyHashV3(policy, protocol.TestnetSunsetPolicyParams())
	keys := make(map[ncrypto.Address]*ncrypto.KeyPair)
	var entries []node.GenesisValidatorTx
	for i := byte(1); i <= 4; i++ {
		key := fixtureKey21(t, i)
		keys[key.Address] = key
		sig, err := node.SignGentxV11(key, network, anchor, ts, policyHash, power)
		entries = append(entries, node.GenesisValidatorTx{
			Address: key.Address.String(), PubKeyHex: hex.EncodeToString(key.PublicKeyBytes()),
			VotingPower: power, GentxSigHex: hex.EncodeToString(must21(t, sig, err)),
		})
	}
	raw, err := node.BuildNetworkGenesisV11("testnet", anchor, ts, entries)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	syncNode, err := node.OpenSyncNodeV11(dir, network, raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := syncNode.Close(); err != nil {
		t.Fatal(err)
	}
	_, state, err := node.LoadNetworkGenesisV11(raw, network)
	if err != nil {
		t.Fatal(err)
	}
	minerKey := fixtureKey21(t, 5)
	keys[minerKey.Address] = minerKey
	brain := miner.TrainByteUnigram("replay-winner", bytes.Repeat([]byte{0}, 4096), 0.5)
	nonce := [ncrypto.NonceSize]byte{7}
	tier := policy.Tier.TierID
	commitment := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr: minerKey.Address, Tier: tier, Epoch: 1, Nonce: nonce,
		ArchHash: brain.ArchHash(), WeightRoot: brain.WeightRoot(),
	})
	signed, err := ncrypto.SignCommitment(minerKey, tier, 1, 0, commitment)
	ticket := protocol.MineGenesisTicket(minerKey.Address, 1, tier, commitment, policy.BootstrapDifficultyBits)
	commit, err := ledger.NewBootstrapCommitTx(minerKey, must21(t, signed, err), &ticket, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	exam := &ledger.BlockExamPayload{Name: "replay", CanaryTokens: make([]uint32, 32), FullTokens: make([]uint32, 1536)}
	canary, err := evalvm.EvaluateV11(brain, exam.CanaryExam(), policy.Tier)
	if err != nil {
		t.Fatal(err)
	}
	full, err := evalvm.EvaluateV11(brain, exam.FullExam(), policy.Tier)
	if err != nil {
		t.Fatal(err)
	}
	reveal, err := protocol.SignRevealV11(minerKey, tier, 1, brain, nonce, canary.LossInt64, full.LossInt64, full.TraceRoot, full.StepCheckpoints)
	revealTx, err := ledger.NewRevealTx(minerKey, must21(t, reveal, err), 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	_, _, examHeight, _, final := state.Schedule().Bounds(1)
	var qc *ledger.QuorumCertificate
	for height := uint64(1); height <= final+3; height++ {
		body := ledger.BlockBodyV11{LastCommit: qc}
		switch height {
		case 1:
			body.Txs = []*ledger.Tx{commit}
		case examHeight + 1:
			body.ExamPayload = exam
			body.Txs = []*ledger.Tx{revealTx}
		case final + 1:
			stake, err := ledger.NewValidatorStakeTx(minerKey, ledger.MinValidatorStakeNoets, 0, 2)
			body.Txs = []*ledger.Tx{must21(t, stake, err)}
		}
		set := state.State.Committee.Validators
		proposer, err := set.ProposerForRound(height, 0, state.TipHeader().Hash())
		if err != nil {
			t.Fatal(err)
		}
		h, err := state.BuildProposalHeaderV11(proposer.Address, 0, ts+int64(height), body)
		if err != nil {
			t.Fatalf("prepare %d: %v", height, err)
		}
		key := keys[proposer.Address]
		sig, err := key.SignDeterministic(ledger.ContextBlock, h.Encode())
		if err != nil {
			t.Fatal(err)
		}
		var votes []ledger.CommitVote
		for _, v := range set.Validators {
			vote, err := ledger.SignPrecommit(keys[v.Address], state.GenesisHash(), height, 0, h.Hash())
			votes = append(votes, must21(t, vote, err))
		}
		qc, err = ledger.NewLastCommitV11(height, 0, h.Hash(), votes)
		if err != nil {
			t.Fatal(err)
		}
		frame, err := p2p.EncodeCertifiedV11(h, body, key.PublicKeyBytes(), sig, qc)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("certified-replay %d %s %s %s %s", height, h.Hash().Hex(), h.StateRoot.Hex(), h.HistoryRoot.Hex(), h.ValidatorsHash.Hex())
		state, err = p2p.ReplayCertifiedV11(state, frame)
		if err != nil {
			t.Fatalf("replay %d: %v", height, err)
		}
		if err := os.WriteFile(filepath.Join(dir, "blocks-v11", fmt.Sprintf("%020d.block", height)), frame, 0600); err != nil {
			t.Fatal(err)
		}
	}
	snapshot, err := node.LoadProvenanceSnapshotV11(dir, network, raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Generations) != 2 || snapshot.Generations[1].Winner != minerKey.Address.String() ||
		snapshot.Generations[1].FinalizedHeight != final || snapshot.Generations[1].LossMicroNats != full.LossInt64 ||
		len(snapshot.Blocks[final].Committee.Validators) != 4 || len(snapshot.Blocks[final+3].Committee.Validators) != 5 {
		t.Fatal("replay did not recover the winner and subsequent committee change")
	}
	model, exported, err := snapshot.ExportWinnerV11(1)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := miner.EncodeBrainV11(brain)
	if err != nil || !bytes.Equal(model, expected) {
		t.Fatal("exported model differs from the winning reveal")
	}
	proof := httptest.NewRecorder()
	snapshot.ServeHTTP(proof, httptest.NewRequest(http.MethodGet, "/api/brain/provenance?gen=1", nil))
	if proof.Code != http.StatusOK {
		t.Fatal(proof.Body.String())
	}
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write("model.noe", model)
	encoded, err := json.Marshal(exported)
	if err != nil || !bytes.Equal(encoded, bytes.TrimSpace(proof.Body.Bytes())) {
		t.Fatalf("offline export and provenance response differ: %v", err)
	}
	args := []string{"-proof", write("noegesis_proof.json", encoded), "-genesis-file", write("genesis.json", raw)}
	tip := state.TipHeader()
	check := func(args []string, want int, status string) {
		t.Helper()
		var out, stderr bytes.Buffer
		code := runV11WithClock(args, &out, &stderr, func() int64 { return tip.TimestampUnix })
		if code != want || strings.TrimSpace(out.String()) != status {
			t.Fatalf("offline verification: %d %q %s", code, out.String(), stderr.String())
		}
	}
	check(args, 0, "unverified_long_range")
	trusted := append(args, "-trusted-checkpoint-height", strconv.FormatUint(tip.Height, 10), "-trusted-checkpoint-hash", tip.Hash().Hex())
	check(trusted, 0, "verified")
	write("model.noe", append(model, 0))
	check(trusted, 1, "")
}
