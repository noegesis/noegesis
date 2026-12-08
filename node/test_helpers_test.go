package node

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
)

func clientMustDemoKey(t *testing.T, name string) *ncrypto.KeyPair {
	t.Helper()
	kp, err := DevnetDemoKeyPair(name)
	if err != nil {
		t.Fatalf("DevnetDemoKeyPair(%q): %v", name, err)
	}
	return kp
}

func clientSubmitTxOverHTTP(t *testing.T, baseURL string, tx *ledger.Tx) map[string]any {
	t.Helper()
	raw, err := p2p.EncodeTx(tx)
	if err != nil {
		t.Fatalf("EncodeTx: %v", err)
	}
	body, _ := json.Marshal(map[string]string{
		"tx_base64": base64.StdEncoding.EncodeToString(raw),
	})
	resp, err := http.Post(baseURL+"/api/tx/submit", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST /api/tx/submit: %v", err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode /api/tx/submit response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/tx/submit returned %d: %+v", resp.StatusCode, out)
	}
	return out
}

func clientSubmitCommit(t *testing.T, dn *DevnetNode, kp *ncrypto.KeyPair, brain *evalvm.Brain, nonce [ncrypto.NonceSize]byte) ncrypto.Hash {
	t.Helper()
	dn.mu.RLock()
	ep := dn.Chain.ActiveEpochNumber()
	tier := dn.Chain.Policy().Tier.TierID
	minBond := dn.Chain.Policy().MinBondNoets
	txNonce := dn.nextMempoolNonce(kp.Address)
	dn.mu.RUnlock()

	cHash := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  kp.Address,
		Tier:       tier,
		Epoch:      ep,
		ArchHash:   brain.ArchHash(),
		WeightRoot: brain.WeightRoot(),
		Nonce:      nonce,
	})
	sc, err := ncrypto.SignCommitment(kp, tier, ep, minBond, cHash)
	if err != nil {
		t.Fatalf("SignCommitment: %v", err)
	}
	tx, err := ledger.NewCommitTx(kp, sc, DefaultBaseFee, txNonce)
	if err != nil {
		t.Fatalf("NewCommitTx: %v", err)
	}
	if _, err := dn.SubmitSignedTx(tx); err != nil {
		t.Fatalf("SubmitSignedTx(commit): %v", err)
	}
	return tx.ID()
}

func clientSubmitReveal(t *testing.T, dn *DevnetNode, kp *ncrypto.KeyPair, brain *evalvm.Brain, nonce [ncrypto.NonceSize]byte) (ncrypto.Hash, int64, int64) {
	t.Helper()
	dn.mu.RLock()
	ep := dn.Chain.ActiveEpochNumber()
	tier := dn.Chain.Policy().Tier
	canary := dn.CanaryExams[ep]
	full := dn.FullExams[ep]
	txNonce := dn.nextMempoolNonce(kp.Address)
	dn.mu.RUnlock()

	if canary == nil || full == nil {
		t.Fatalf("epoch %d post-cutoff exam not finalized", ep)
	}
	cRes, err := evalvm.Evaluate(brain, canary, tier)
	if err != nil {
		t.Fatalf("canary eval: %v", err)
	}
	fRes, err := evalvm.Evaluate(brain, full, tier)
	if err != nil {
		t.Fatalf("full eval: %v", err)
	}
	rev, err := protocol.SignReveal(kp, tier.TierID, ep, brain, nonce, cRes.LossInt64, fRes.LossInt64, fRes.TraceRoot, fRes.StepCheckpoints)
	if err != nil {
		t.Fatalf("SignReveal: %v", err)
	}
	tx, err := ledger.NewRevealTx(kp, rev, DefaultBaseFee, txNonce)
	if err != nil {
		t.Fatalf("NewRevealTx: %v", err)
	}
	if _, err := dn.SubmitSignedTx(tx); err != nil {
		t.Fatalf("SubmitSignedTx(reveal): %v", err)
	}
	return tx.ID(), cRes.LossInt64, fRes.LossInt64
}

func clientTrainAndRunEpoch(t *testing.T, dn *DevnetNode, minerName, archPreset string) *protocol.EpochSummary {
	t.Helper()
	kp := clientMustDemoKey(t, minerName)

	dn.mu.RLock()
	corpus := append([]byte(nil), dn.TrainCorpus...)
	ep := dn.Chain.ActiveEpochNumber()
	curH := dn.Chain.Height()
	_, hCommit, _, _, hFinal := dn.Chain.Schedule().Bounds(ep)
	dn.mu.RUnlock()

	var brain *evalvm.Brain
	switch archPreset {
	case "unigram":
		brain = miner.TrainByteUnigram(fmt.Sprintf("ByteM%d-Unigram", ep), corpus, 0.5)
	case "bigram":
		brain = miner.TrainByteBigram(fmt.Sprintf("ByteM%d-Bigram", ep), corpus, 1.5)
	default:
		t.Fatalf("unsupported arch preset %q", archPreset)
	}

	if curH >= hCommit {
		if _, err := dn.ProduceBlocks(int(hFinal - curH)); err != nil {
			t.Fatalf("finish epoch blocks: %v", err)
		}
	}

	dn.mu.RLock()
	activeEp := dn.Chain.ActiveEpochNumber()
	_, _, hExam, _, hFinal := dn.Chain.Schedule().Bounds(activeEp)
	curH = dn.Chain.Height()
	dn.mu.RUnlock()

	nonce := ncrypto.DomainHash("client-test-nonce", []byte(fmt.Sprintf("%d:%s:%s:%d", activeEp, minerName, archPreset, curH)))
	clientSubmitCommit(t, dn, kp, brain, nonce)

	dn.mu.RLock()
	curH = dn.Chain.Height()
	dn.mu.RUnlock()
	if _, err := dn.ProduceBlocks(int(hExam + 1 - curH)); err != nil {
		t.Fatalf("advance to H_exam+1: %v", err)
	}

	clientSubmitReveal(t, dn, kp, brain, nonce)

	dn.mu.RLock()
	curH = dn.Chain.Height()
	dn.mu.RUnlock()
	if _, err := dn.ProduceBlocks(int(hFinal - curH)); err != nil {
		t.Fatalf("advance to H_final: %v", err)
	}

	dn.mu.RLock()
	defer dn.mu.RUnlock()
	if len(dn.Chain.EpochHistorySnapshot()) == 0 {
		t.Fatalf("epoch did not finalize")
	}
	return dn.Chain.EpochHistorySnapshot()[len(dn.Chain.EpochHistorySnapshot())-1]
}
