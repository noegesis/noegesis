package miner

import (
	"errors"
	"fmt"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

func TestLayer1RealityAssemblyDeterminismAndAntiPoisoning(t *testing.T) {
	const cutoff int64 = 1796700000
	const windowEnd int64 = 1796786400
	futureBH := ncrypto.DomainHash("test-future-bh", []byte("epoch-42"))

	policy := DefaultRealityPolicy(cutoff, windowEnd, 128, 1024)
	policy.MinDistinctSources = 3
	policy.MaxSourceShareBps = 4_000 // <= 40% (409 bytes) from any single source!

	// Honest artifacts from 3 independent public streams (all strictly after cutoff)
	honest := []RealityArtifact{
		{Source: "arxiv", ID: "2612.00001", PublishedUnix: cutoff + 600, Content: []byte("Deterministic pure-integer state-space models achieve exact bit-level reproducibility across arm64 and amd64 without floating-point drift.")},
		{Source: "arxiv", ID: "2612.00002", PublishedUnix: cutoff + 1200, Content: []byte("Information-theoretic bounds on lossless compression of unfolding scientific literature under fixed inference gas budgets.")},
		{Source: "arxiv", ID: "2612.00003", PublishedUnix: cutoff + 1800, Content: []byte("Post-quantum Merkle signature schemes combining ML-DSA-65 with pure SHA-256 WOTS+ trees eliminate single-assumption lattice risk.")},
		{Source: "rfc", ID: "rfc-9901", PublishedUnix: cutoff + 900, Content: []byte("Section 4.2 specifies big-endian wire framing, peer exchange anti-poisoning bounds, and network isolation identifiers for peer-to-peer nodes.")},
		{Source: "rfc", ID: "rfc-9902", PublishedUnix: cutoff + 1500, Content: []byte("Content-addressed tensor chunk deduplication and randomized Merkle data availability sampling guarantee weight openness across epochs.")},
		{Source: "rfc", ID: "rfc-9903", PublishedUnix: cutoff + 2400, Content: []byte("Zero-premine fair launch ceremonies bind block zero to an unpredictable external timestamp anchor before public mining begins.")},
		{Source: "github-commits", ID: "a1b2c3d4", PublishedUnix: cutoff + 300, Content: []byte("feat(evalvm): add block-quantized Q8_B32 BDOT32 inner product with exact int64 accumulation and zero IEEE-754 instructions.")},
		{Source: "github-commits", ID: "e5f6a7b8", PublishedUnix: cutoff + 700, Content: []byte("fix(miner): enforce strict bounds checks on .noe header lengths before allocating weight slices to prevent OOM DoS.")},
		{Source: "github-commits", ID: "c9d0e1f2", PublishedUnix: cutoff + 1100, Content: []byte("test(protocol): verify seven adversarial actors against permanent bounded free-entry slots and Stage 7 zero-trust verification.")},
	}

	// 1. Order-independent bit-exact determinism test: reversed input order MUST yield identical ExamRoot!
	rev := make([]RealityArtifact, len(honest))
	for i := range honest {
		rev[i] = honest[len(honest)-1-i]
	}
	b1, err := AssembleLayer1RealityBundle(42, futureBH, honest, policy)
	if err != nil {
		t.Fatalf("AssembleLayer1RealityBundle #1: %v", err)
	}
	b2, err := AssembleLayer1RealityBundle(42, futureBH, rev, policy)
	if err != nil {
		t.Fatalf("AssembleLayer1RealityBundle #2: %v", err)
	}
	if b1.ExamRoot != b2.ExamRoot || b1.CanaryRoot != b2.CanaryRoot {
		t.Fatalf("non-deterministic exam assembly across input arrival orders")
	}
	if err := VerifyRealityBundle(b1, policy); err != nil {
		t.Fatalf("VerifyRealityBundle: %v", err)
	}

	// 2. Adversarial Attack A: Single-Source Post-Cutoff Reality Poisoning Flood (200 spam commits!)
	// + Attack B: Pre-Cutoff leaked papers (PublishedUnix <= cutoff)
	// + Attack C: Future-spoofed timestamps (PublishedUnix > windowEnd)
	// + Attack D: Cross-source copy-paste duplicate spam (50 copies across sources)
	attacked := append([]RealityArtifact(nil), honest...)
	for i := 0; i < 200; i++ {
		attacked = append(attacked, RealityArtifact{
			Source:        "github-commits",
			ID:            fmt.Sprintf("poison-flood-%04d", i),
			PublishedUnix: cutoff + 100 + int64(i),
			Content:       []byte(fmt.Sprintf("POISONED REPEATED GARBAGE COMMIT PAYLOAD #%04d AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", i)),
		})
	}
	// Pre-cutoff & future-spoofed
	attacked = append(attacked,
		RealityArtifact{Source: "arxiv", ID: "leaked-before-cutoff", PublishedUnix: cutoff, Content: []byte("THIS PAPER WAS PUBLISHED BEFORE CUTOFF AND MUST NEVER ENTER THE EXAM STREAM!")},
		RealityArtifact{Source: "arxiv", ID: "spoofed-far-future", PublishedUnix: windowEnd + 3600, Content: []byte("THIS ARTIFACT HAS A SPOOFED TIMESTAMP AFTER H_EXAM AND MUST BE DROPPED!")},
	)
	// Cross-source copy-paste spam
	dupBody := []byte("CROSS-SOURCE COPY-PASTE SPAM PAYLOAD ATTEMPTING TO DOMINATE EXAM BYTES")
	for i := 0; i < 50; i++ {
		attacked = append(attacked, RealityArtifact{
			Source:        "github-commits",
			ID:            fmt.Sprintf("dup-%d", i),
			PublishedUnix: cutoff + 50 + int64(i),
			Content:       dupBody,
		})
	}

	bAtk, err := AssembleLayer1RealityBundle(42, futureBH, attacked, policy)
	if err != nil {
		t.Fatalf("AssembleLayer1RealityBundle under attack: %v", err)
	}
	if err := VerifyRealityBundle(bAtk, policy); err != nil {
		t.Fatalf("VerifyRealityBundle under attack: %v", err)
	}

	maxCap := (policy.TargetFullBytes * policy.MaxSourceShareBps) / 10_000
	if bAtk.SourceBytes["github-commits"] > maxCap {
		t.Fatalf("single-source flood bypassed 40%% cap: got %d > %d", bAtk.SourceBytes["github-commits"], maxCap)
	}
	honestShare := bAtk.SourceBytes["arxiv"] + bAtk.SourceBytes["rfc"]
	if honestShare < policy.TargetFullBytes-maxCap {
		t.Fatalf("expected honest non-flooded sources to retain >= 60%% (%d B), got %d B", policy.TargetFullBytes-maxCap, honestShare)
	}
	for _, s := range bAtk.Selected {
		if s.ID == "leaked-before-cutoff" || s.ID == "spoofed-far-future" {
			t.Fatalf("Arrow-of-Time violated: forbidden artifact %q admitted", s.ID)
		}
	}

	// 3. Reject single-source monopoly when MinDistinctSources is not met
	singleOnly := []RealityArtifact{honest[0], honest[1], honest[2]}
	if _, err := AssembleLayer1RealityBundle(42, futureBH, singleOnly, policy); !errors.Is(err, ErrInsufficientSources) {
		t.Fatalf("expected ErrInsufficientSources, got %v", err)
	}

	t.Logf("LAYER 1 ANTI-POISONING VERIFIED: 200-commit flood capped at %d/%d B (<=40%%); arxiv=%d B, rfc=%d B; ExamRoot=%s",
		bAtk.SourceBytes["github-commits"], policy.TargetFullBytes, bAtk.SourceBytes["arxiv"], bAtk.SourceBytes["rfc"], bAtk.ExamRoot.Short())
}

func TestParseRealAtomAndGitHubFeedsAndEvaluateSPEC001(t *testing.T) {
	arxivXML := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <id>http://arxiv.org/abs/2612.10001v1</id>
    <published>2026-12-08T05:10:00Z</published>
    <title>Pure-Integer Deterministic Transformers</title>
    <summary>We prove bit-exact cross-architecture consensus for fixed-point Q16.16 and block-quantized INT8 neural inference.</summary>
  </entry>
  <entry>
    <id>http://arxiv.org/abs/2612.10002v1</id>
    <published>2026-12-08T05:20:00Z</published>
    <title>Open-Source Ratchets in Decentralized AI</title>
    <summary>Economic analysis of non-concave issuance curves showing splitting breakthroughs across epochs is strictly dominated.</summary>
  </entry>
</feed>`)

	githubJSON := []byte(`[
  {
    "sha": "93a4e41abc123",
    "commit": {
      "message": "docs(spec): finalize SPEC-003 P2MR dual-leaf accounts, bounded free slots, and P2P PEX v4 wire framing.",
      "committer": { "date": "2026-12-08T05:15:00Z" }
    }
  },
  {
    "sha": "df26a15def456",
    "commit": {
      "message": "feat(node): add fair-launch genesis ceremony anchoring block zero to public external Bitcoin block hash.",
      "committer": { "date": "2026-12-08T05:25:00Z" }
    }
  }
]`)

	arxivArts, err := ParseAtomFeed("arxiv", arxivXML)
	if err != nil || len(arxivArts) != 2 {
		t.Fatalf("ParseAtomFeed: err=%v len=%d", err, len(arxivArts))
	}
	ghArts, err := ParseGitHubCommitsJSON("github", githubJSON)
	if err != nil || len(ghArts) != 2 {
		t.Fatalf("ParseGitHubCommitsJSON: err=%v len=%d", err, len(ghArts))
	}

	all := append(arxivArts, ghArts...)
	cutoff := arxivArts[0].PublishedUnix - 600 // strictly before all 4 published entries
	policy := DefaultRealityPolicy(cutoff, 0, 64, 384)
	policy.MinDistinctSources = 2
	policy.MaxSourceShareBps = 5_500 // 55% max per source for 2-source exam

	bundle, err := AssembleLayer1RealityBundle(1, ncrypto.DomainHash("feed-bh", []byte("ep1")), all, policy)
	if err != nil {
		t.Fatalf("AssembleLayer1RealityBundle: %v", err)
	}
	if err := VerifyRealityBundle(bundle, policy); err != nil {
		t.Fatalf("VerifyRealityBundle: %v", err)
	}

	// Evaluate Gen #0 Uniform vs trained Unigram directly inside pure-integer SPEC-001!
	gen0 := NewByteUniformBrain()
	unigram := TrainByteUnigram("Layer1-Unigram", []byte("Pure-Integer Deterministic Transformers and Open-Source Ratchets with SPEC-003 P2MR dual-leaf accounts."), 1.0)
	r0, err := evalvm.Evaluate(gen0, bundle.FullExam, evalvm.TierDesktop)
	if err != nil {
		t.Fatalf("eval gen0: %v", err)
	}
	r1, err := evalvm.Evaluate(unigram, bundle.FullExam, evalvm.TierDesktop)
	if err != nil {
		t.Fatalf("eval unigram: %v", err)
	}
	if r1.LossInt64 >= r0.LossInt64 {
		t.Fatalf("expected trained brain to beat Gen #0 on parsed Layer 1 feed: %d >= %d", r1.LossInt64, r0.LossInt64)
	}
	t.Logf("PARSED REAL ATOM+JSON -> SPEC-001 VERIFIED: Gen0=%.3f bpb -> Unigram=%.3f bpb | Sources=%v | ExamRoot=%s",
		MicroNatsToBitsPerByte(r0.LossInt64), MicroNatsToBitsPerByte(r1.LossInt64), bundle.SourceBytes, bundle.ExamRoot.Short())
}
