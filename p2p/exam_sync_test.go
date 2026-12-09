package p2p

import (
	"net"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/miner"
)

func makeTestRealityBundle(t *testing.T, epoch uint64, futureBH ncrypto.Hash, salt string) *miner.RealityBundle {
	t.Helper()
	cutoff := int64(1770000000)
	arts := []miner.RealityArtifact{
		{
			Source:        "arxiv",
			ID:            "2612.001-" + salt,
			PublishedUnix: cutoff + 60,
			Content:       []byte("Deterministic fixed-point Q16.16 tensor evaluation eliminates cross-ISA consensus splits across arm64 and amd64 nodes while compressing scientific abstracts. " + salt),
		},
		{
			Source:        "arxiv",
			ID:            "2612.002-" + salt,
			PublishedUnix: cutoff + 120,
			Content:       []byte("Block-quantized INT8 and INT4 inner products with calibrated scales preserve near-native transformer perplexity inside pure-integer verifiable virtual machines. " + salt),
		},
		{
			Source:        "github",
			ID:            "commit-a-" + salt,
			PublishedUnix: cutoff + 180,
			Content:       []byte("feat(p2p): add zero-trust MsgGetExamBundle and MsgExamBundle synchronization with FIFO block prefetch and cryptographic ExamRoot verification across multi-node meshes. " + salt),
		},
		{
			Source:        "github",
			ID:            "commit-b-" + salt,
			PublishedUnix: cutoff + 240,
			Content:       []byte("feat(storage): content-addressed tensor chunk deduplication and randomized Merkle data availability sampling enforce full open-source weight availability. " + salt),
		},
	}
	policy := miner.DefaultRealityPolicy(cutoff, 0, 64, 256)
	policy.MaxSourceShareBps = 5500
	b, err := miner.AssembleLayer1RealityBundle(epoch, futureBH, arts, policy)
	if err != nil {
		t.Fatalf("AssembleLayer1RealityBundle: %v", err)
	}
	return b
}

func waitExamCond(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", desc)
}

func TestP2PExamBundleGossipFetchAndByzantineDefense(t *testing.T) {
	chainA := newUpgradeTestChain(t)
	chainB := newUpgradeTestChain(t)
	chainC := newUpgradeTestChain(t)

	nodeA := NewPeerNode("exam-A", chainA)
	nodeB := NewPeerNode("exam-B", chainB)
	nodeC := NewPeerNode("exam-C", chainC)
	for _, n := range []*PeerNode{nodeA, nodeB, nodeC} {
		if err := n.Start("127.0.0.1:0"); err != nil {
			t.Fatalf("start %s: %v", n.ID, err)
		}
		defer n.Close()
	}

	// Topology: A <-> B <-> C
	if err := nodeB.Connect(nodeA.Addr()); err != nil {
		t.Fatalf("B->A: %v", err)
	}
	if err := nodeC.Connect(nodeB.Addr()); err != nil {
		t.Fatalf("C->B: %v", err)
	}
	waitExamCond(t, 2*time.Second, func() bool {
		return nodeA.PeerCount() >= 1 && nodeB.PeerCount() >= 2 && nodeC.PeerCount() >= 1
	}, "A-B-C mesh connected")

	futureBH := ncrypto.DomainHash("future-block", []byte("h-exam-ep1"))
	bundle := makeTestRealityBundle(t, 1, futureBH, "canonical-v1")

	// 1. Node A puts and gossips canonical Layer 1 bundle -> must propagate A -> B -> C!
	added, err := nodeA.PutExamBundle(bundle)
	if err != nil || !added {
		t.Fatalf("nodeA.PutExamBundle: added=%v err=%v", added, err)
	}
	nodeA.BroadcastExamBundle(bundle, nil)

	waitExamCond(t, 3*time.Second, func() bool {
		gotB, okB := nodeB.GetExamBundle(1, futureBH)
		gotC, okC := nodeC.GetExamBundle(1, futureBH)
		return okB && okC && gotB.ExamRoot == bundle.ExamRoot && gotC.ExamRoot == bundle.ExamRoot
	}, "bundle gossiped across A -> B -> C with bit-exact ExamRoot")

	// 2. Standalone FetchExamBundle over dedicated TCP dial returns exact verified bundle
	fetched, err := FetchExamBundle(nodeC.Addr(), 1, futureBH)
	if err != nil || fetched == nil || fetched.ExamRoot != bundle.ExamRoot {
		t.Fatalf("FetchExamBundle failed: bundle=%v err=%v", fetched, err)
	}

	// 3. Byzantine Attack 1: Tampered RawBytes (ExamRoot mismatch) sent over raw wire MUST be rejected!
	wbValid, err := toWireExamBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	tamperedRaw := *wbValid
	tamperedRaw.Epoch = 2
	tamperedRaw.RawBytes = append([]byte(nil), wbValid.RawBytes...)
	tamperedRaw.RawBytes[0] ^= 0xFF // corrupt 1 bit!

	conn, err := net.DialTimeout("tcp", nodeB.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := completeClientHello(conn, "byzantine-exam-attacker"); err != nil {
		t.Fatalf("attacker hello: %v", err)
	}
	_ = writeFrame(conn, MsgExamBundle, ExamBundleMsg{Bundle: &tamperedRaw})

	// 4. Byzantine Attack 2: Pre-cutoff Arrow-of-Time violation (PublishedUnix <= CutoffUnix) MUST be rejected!
	preCutoff := *wbValid
	preCutoff.Epoch = 3
	preCutoff.Selected = append([]miner.SelectedArtifact(nil), wbValid.Selected...)
	preCutoff.Selected[0].PublishedUnix = preCutoff.CutoffUnix - 10
	_ = writeFrame(conn, MsgExamBundle, ExamBundleMsg{Bundle: &preCutoff})

	// 5. Byzantine Attack 3: Valid alternate bundle trying to equivocate/overwrite Epoch 1's verified ExamRoot!
	equivBundle := makeTestRealityBundle(t, 1, futureBH, "equivocation-attack")
	wbEquiv, err := toWireExamBundle(equivBundle)
	if err != nil {
		t.Fatal(err)
	}
	_ = writeFrame(conn, MsgExamBundle, ExamBundleMsg{Bundle: wbEquiv})

	waitExamCond(t, 2*time.Second, func() bool {
		return nodeB.RejectedExamBundles() >= 3
	}, "nodeB rejected all 3 Byzantine exam bundle attacks")

	// Verify Epoch 1 canonical ExamRoot on nodeB was NOT overwritten by equivocation!
	stillB, ok := nodeB.GetExamBundle(1, futureBH)
	if !ok || stillB.ExamRoot != bundle.ExamRoot {
		t.Fatalf("nodeB canonical ExamRoot corrupted after equivocation attack")
	}
	if _, ok := nodeB.GetExamBundle(2, futureBH); ok {
		t.Fatalf("tampered epoch 2 bundle should not be cached")
	}
	t.Logf("P2P EXAM BUNDLE SYNC + BYZANTINE DEFENSE VERIFIED: ExamRoot=%s | Rejected=%d",
		bundle.ExamRoot.Short(), nodeB.RejectedExamBundles())
}
