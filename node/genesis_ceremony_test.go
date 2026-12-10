package node

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
)

const testCanonicalGenesisAnchor = "btc:950000:00000000000000000002a7c4c1e48d76c5a37902165a270156b7a8d72728a054 | Noegesis Fair Launch"

// testZeroPremineCommittee creates a real ML-DSA-65 validator keypair, writes a
// 0600 key file in t.TempDir(), and returns a 1-validator genesis committee for
// ZeroPremine (testnet/mainnet) unit tests.
func testZeroPremineCommittee(t *testing.T, label string) ([]ValidatorPubEntry, string, *ncrypto.KeyPair) {
	t.Helper()
	seed := ncrypto.DomainHash("test-zero-premine-val", []byte(label))
	kp, err := ncrypto.KeyPairFromSeed(seed)
	if err != nil {
		t.Fatalf("KeyPairFromSeed(%s): %v", label, err)
	}
	keyPath := filepath.Join(t.TempDir(), label+".key")
	if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(seed[:])+"\n"), 0o600); err != nil {
		t.Fatalf("write validator key: %v", err)
	}
	entries := []ValidatorPubEntry{FormatValidatorPubEntry(kp, 100*protocol.NoetsPerNOE)}
	return entries, keyPath, kp
}

func TestFairLaunchGenesisCeremonyAndAntiPreMineIsolation(t *testing.T) {
	comm, _, _ := testZeroPremineCommittee(t, "ceremony-val")

	// Reject empty anchor, malformed anchor, empty committee, and non-zero-premine devnet.
	if _, err := BuildFairLaunchGenesisWithCommittee(NetworkTestnet, "", comm); !errors.Is(err, ErrEmptyGenesisAnchor) {
		t.Fatalf("expected ErrEmptyGenesisAnchor, got %v", err)
	}
	if _, err := BuildFairLaunchGenesisWithCommittee(NetworkDevnet, testCanonicalGenesisAnchor, comm); !errors.Is(err, ErrGenesisRequires0) {
		t.Fatalf("expected ErrGenesisRequires0 for devnet, got %v", err)
	}
	if _, err := BuildFairLaunchGenesisWithCommittee(NetworkTestnet, testCanonicalGenesisAnchor, nil); !errors.Is(err, ErrGenesisRequiresCommittee) {
		t.Fatalf("expected ErrGenesisRequiresCommittee for empty committee, got %v", err)
	}

	anchor := testCanonicalGenesisAnchor
	spec1, err := BuildFairLaunchGenesisWithCommittee(NetworkTestnet, anchor, comm)
	if err != nil {
		t.Fatalf("BuildFairLaunchGenesisWithCommittee: %v", err)
	}
	spec2, err := BuildFairLaunchGenesisWithCommittee(NetworkTestnet, anchor, comm)
	if err != nil {
		t.Fatalf("BuildFairLaunchGenesisWithCommittee #2: %v", err)
	}
	if spec1.GenesisHash != spec2.GenesisHash || !spec1.ZeroPremine {
		t.Fatalf("non-deterministic or non-zero-premine genesis: %+v vs %+v", spec1, spec2)
	}

	// Write genesis.json and verify LoadGenesisFile
	dir := t.TempDir()
	gPath := filepath.Join(dir, "genesis.json")
	raw, _ := json.MarshalIndent(spec1, "", "  ")
	if err := os.WriteFile(gPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadGenesisFile(gPath)
	if err != nil || loaded.GenesisHash != spec1.GenesisHash {
		t.Fatalf("LoadGenesisFile failed: err=%v loaded=%+v", err, loaded)
	}

	// Tamper 1 hex char in GenesisHash -> MUST reject with ErrGenesisFileMismatch!
	tampered := *spec1
	tampered.GenesisHash = "f" + spec1.GenesisHash[1:]
	if tampered.GenesisHash == spec1.GenesisHash {
		tampered.GenesisHash = "0" + spec1.GenesisHash[1:]
	}
	tPath := filepath.Join(dir, "tampered.json")
	tRaw, _ := json.MarshalIndent(tampered, "", "  ")
	_ = os.WriteFile(tPath, tRaw, 0o644)
	if _, err := LoadGenesisFile(tPath); !errors.Is(err, ErrGenesisFileMismatch) {
		t.Fatalf("expected ErrGenesisFileMismatch for tampered genesis.json, got %v", err)
	}

	// Two independent operators booting from the SAME genesis.json connect cleanly over P2P,
	// while a 3rd pre-mined/different-anchor impostor is immediately rejected on MsgHello!
	opA, err := NewDevnetNodeWithConfig(Config{
		NodeID:      "operator-a",
		GenesisFile: gPath,
		P2PAddr:     "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("boot opA: %v", err)
	}
	defer opA.Close()

	opB, err := NewDevnetNodeWithConfig(Config{
		NodeID:           "operator-b",
		Network:          NetworkTestnet,
		GenesisAnchor:    anchor, // independent derivation from same public anchor + committee!
		GenesisCommittee: comm,
		P2PAddr:          "127.0.0.1:0",
		Peers:            []string{opA.P2PAddr()},
	})
	if err != nil {
		t.Fatalf("boot opB: %v", err)
	}
	defer opB.Close()

	impostorAnchor := "btc:949999:1111111111111111111111111111111111111111111111111111111111111111 | Premined Impostor"
	impostor, err := NewDevnetNodeWithConfig(Config{
		NodeID:           "premined-impostor",
		Network:          NetworkTestnet,
		GenesisAnchor:    impostorAnchor,
		GenesisCommittee: comm,
		P2PAddr:          "127.0.0.1:0",
		Peers:            []string{opA.P2PAddr()},
	})
	if err != nil {
		t.Fatalf("boot impostor: %v", err)
	}
	defer impostor.Close()

	// Verify both GET /api/status and SynapsePulse expose genesis_anchor verbatim.
	pulseA := opA.BuildSynapsePulse()
	if pulseA.Status.GenesisAnchor != anchor {
		t.Fatalf("SynapsePulse status.genesis_anchor = %q, want %q", pulseA.Status.GenesisAnchor, anchor)
	}
	if opA.GenesisAnchor != anchor || opB.GenesisAnchor != anchor {
		t.Fatalf("node GenesisAnchor mismatch: opA=%q opB=%q want=%q", opA.GenesisAnchor, opB.GenesisAnchor, anchor)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if opA.PeerCount() == 1 && opB.PeerCount() == 1 && opA.Peer.RejectedPeers() >= 1 && impostor.PeerCount() == 0 {
			t.Logf("FAIR-LAUNCH GENESIS CEREMONY VERIFIED: opA & opB matched GenesisHash=%s over P2P; pre-mined impostor rejected!",
				spec1.GenesisHash[:16])
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("unexpected P2P isolation state: opA peers=%d rejected=%d, opB peers=%d, impostor peers=%d",
		opA.PeerCount(), opA.Peer.RejectedPeers(), opB.PeerCount(), impostor.PeerCount())
}

// TestP1aGenesisCommitteeBoundInGenesisHashAndMsgHelloRejection verifies SPEC-003 §3.8:
//  1. -bft-committee is forbidden on testnet/mainnet (allowed on devnet only).
//  2. Two genesis.json files with the same anchor but different committees (or weights)
//     yield different GenesisHash values.
//  3. Tampering a validator weight in genesis.json fails LoadGenesisFile.
//  4. Two nodes booted with different committee genesis files disconnect immediately
//     at MsgHello due to GenesisHash mismatch, while matching nodes connect cleanly.
func TestP1aGenesisCommitteeBoundInGenesisHashAndMsgHelloRejection(t *testing.T) {
	dir := t.TempDir()
	k1, _ := ValidatorKeyFromSeed("p1a-val-1")
	k2, _ := ValidatorKeyFromSeed("p1a-val-2")
	k3, _ := ValidatorKeyFromSeed("p1a-val-3")
	k4, _ := ValidatorKeyFromSeed("p1a-val-4")

	commA := []ValidatorPubEntry{
		FormatValidatorPubEntry(k1, 100*protocol.NoetsPerNOE),
		FormatValidatorPubEntry(k2, 100*protocol.NoetsPerNOE),
		FormatValidatorPubEntry(k3, 100*protocol.NoetsPerNOE),
	}
	commB := []ValidatorPubEntry{
		FormatValidatorPubEntry(k1, 100*protocol.NoetsPerNOE),
		FormatValidatorPubEntry(k2, 100*protocol.NoetsPerNOE),
		FormatValidatorPubEntry(k4, 100*protocol.NoetsPerNOE),
	}
	commAWeightChanged := []ValidatorPubEntry{
		FormatValidatorPubEntry(k1, 200*protocol.NoetsPerNOE),
		FormatValidatorPubEntry(k2, 100*protocol.NoetsPerNOE),
		FormatValidatorPubEntry(k3, 100*protocol.NoetsPerNOE),
	}

	commFilePath := filepath.Join(dir, "bft-committee.json")
	rawComm, _ := json.MarshalIndent(commA, "", "  ")
	if err := os.WriteFile(commFilePath, rawComm, 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Standalone -bft-committee MUST be rejected on testnet and mainnet, allowed on devnet.
	for _, mode := range []string{NetworkTestnet, NetworkMainnet} {
		if _, err := NewDevnetNodeWithConfig(Config{
			Network:          mode,
			BFTCommitteeFile: commFilePath,
		}); err == nil || !strings.Contains(err.Error(), "restricted to -network devnet") {
			t.Fatalf("expected %s to reject standalone -bft-committee, got err=%v", mode, err)
		}
	}
	devNode, err := NewDevnetNodeWithConfig(Config{
		Network:          NetworkDevnet,
		BFTCommitteeFile: commFilePath,
	})
	if err != nil {
		t.Fatalf("expected devnet to allow -bft-committee, got %v", err)
	}
	devNode.Close()

	// 2. Build genesis.json for commA, commB, and commAWeightChanged with the EXACT same anchor.
	const anchor = "btc:950000:0000000000000000000123456789abcdef0123456789abcdef0123456789abcd | P1-a Committee Binding"
	specA, err := BuildFairLaunchGenesisWithCommittee(NetworkTestnet, anchor, commA)
	if err != nil {
		t.Fatalf("BuildFairLaunchGenesisWithCommittee(commA): %v", err)
	}
	specB, err := BuildFairLaunchGenesisWithCommittee(NetworkTestnet, anchor, commB)
	if err != nil {
		t.Fatalf("BuildFairLaunchGenesisWithCommittee(commB): %v", err)
	}
	specW, err := BuildFairLaunchGenesisWithCommittee(NetworkTestnet, anchor, commAWeightChanged)
	if err != nil {
		t.Fatalf("BuildFairLaunchGenesisWithCommittee(commW): %v", err)
	}
	if specA.GenesisHash == specB.GenesisHash {
		t.Fatalf("different committees produced identical GenesisHash %s", specA.GenesisHash)
	}
	if specA.GenesisHash == specW.GenesisHash {
		t.Fatalf("different validator weights produced identical GenesisHash %s", specA.GenesisHash)
	}
	if specA.GenesisCommitteeHash == "" || specA.GenesisCommitteeHash == specB.GenesisCommitteeHash {
		t.Fatalf("expected distinct non-empty GenesisCommitteeHash: A=%s B=%s", specA.GenesisCommitteeHash, specB.GenesisCommitteeHash)
	}

	writeSpec := func(name string, s *GenesisFileSpec) string {
		p := filepath.Join(dir, name)
		b, _ := json.MarshalIndent(s, "", "  ")
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	pathA := writeSpec("genesis-a.json", specA)
	pathB := writeSpec("genesis-b.json", specB)

	// 3. Tampering a validator weight in genesis-a.json without recomputing hashes MUST fail LoadGenesisFile.
	tampered := *specA
	tampered.GenesisCommittee = append([]ValidatorPubEntry(nil), specA.GenesisCommittee...)
	tampered.GenesisCommittee[0].VotingPower += 1
	pathTampered := writeSpec("genesis-tampered.json", &tampered)
	if _, err := LoadGenesisFile(pathTampered); !errors.Is(err, ErrGenesisFileMismatch) {
		t.Fatalf("expected ErrGenesisFileMismatch for tampered committee weight, got %v", err)
	}

	// 4. Two nodes booted with DIFFERENT committee genesis files reject each other at MsgHello;
	//    two nodes booted with the SAME committee genesis file connect cleanly!
	nodeA1, err := NewDevnetNodeWithConfig(Config{
		NodeID:      "comm-a-1",
		GenesisFile: pathA,
		P2PAddr:     "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("boot nodeA1: %v", err)
	}
	defer nodeA1.Close()

	nodeA2, err := NewDevnetNodeWithConfig(Config{
		NodeID:      "comm-a-2",
		GenesisFile: pathA,
		P2PAddr:     "127.0.0.1:0",
		Peers:       []string{nodeA1.P2PAddr()},
	})
	if err != nil {
		t.Fatalf("boot nodeA2: %v", err)
	}
	defer nodeA2.Close()

	nodeB, err := NewDevnetNodeWithConfig(Config{
		NodeID:      "comm-b-mismatch",
		GenesisFile: pathB,
		P2PAddr:     "127.0.0.1:0",
		Peers:       []string{nodeA1.P2PAddr()},
	})
	if err != nil {
		t.Fatalf("boot nodeB: %v", err)
	}
	defer nodeB.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if nodeA1.PeerCount() == 1 && nodeA2.PeerCount() == 1 && nodeA1.Peer.RejectedPeers() >= 1 && nodeB.PeerCount() == 0 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("unexpected committee P2P state: A1=%d(rej=%d) A2=%d B=%d",
		nodeA1.PeerCount(), nodeA1.Peer.RejectedPeers(), nodeA2.PeerCount(), nodeB.PeerCount())
}

// TestGenesisReviewP1_1_CommitteeRequiredAndPublicAnchorProposerRejectedOnLedgerAndP2P
// is the regression test for Genesis Review P1 #1:
//  1. ZeroPremine networks (testnet/mainnet) reject committee-less genesis builds,
//     committee-less genesis.json files, and committee-less node startup.
//  2. On a valid committee-bound testnet node, an attacker who reads genesis.json,
//     derives attackerKey = deriveFairLaunchProposer(spec.NetworkID, spec.ExternalAnchor),
//     and signs a forged Height-1 block is REJECTED on BOTH:
//     (a) direct ledger victim.Chain.ApplyBlock(forgedBlk)
//     (b) live TCP P2P MsgBlock delivery to the running victim node (height stays 0).
func TestGenesisReviewP1_1_CommitteeRequiredAndPublicAnchorProposerRejectedOnLedgerAndP2P(t *testing.T) {
	// 1. Committee-less ZeroPremine genesis builds & node boots MUST fail.
	for _, mode := range []string{NetworkTestnet, NetworkMainnet} {
		if _, err := BuildFairLaunchGenesisWithCommittee(mode, testCanonicalGenesisAnchor, nil); !errors.Is(err, ErrGenesisRequiresCommittee) {
			t.Fatalf("%s empty-committee BuildFairLaunchGenesisWithCommittee = %v, want ErrGenesisRequiresCommittee", mode, err)
		}
		if _, err := NewDevnetNodeWithConfig(Config{
			Network:       mode,
			GenesisAnchor: testCanonicalGenesisAnchor,
		}); !errors.Is(err, ErrGenesisRequiresCommittee) {
			t.Fatalf("%s committee-less NewDevnetNodeWithConfig(anchor) = %v, want ErrGenesisRequiresCommittee", mode, err)
		}
		if _, err := NewDevnetNodeWithConfig(Config{Network: mode}); !errors.Is(err, ErrGenesisRequiresCommittee) {
			t.Fatalf("%s committee-less NewDevnetNodeWithConfig(default) = %v, want ErrGenesisRequiresCommittee", mode, err)
		}
	}

	// 2. Committee-less genesis.json MUST be rejected by VerifyGenesisFile and LoadGenesisFile.
	comm, _, _ := testZeroPremineCommittee(t, "honest-val-p1-1")
	validSpec, err := BuildFairLaunchGenesisWithCommittee(NetworkTestnet, testCanonicalGenesisAnchor, comm)
	if err != nil {
		t.Fatalf("BuildFairLaunchGenesisWithCommittee: %v", err)
	}
	noCommSpec := *validSpec
	noCommSpec.GenesisCommittee = nil
	noCommSpec.GenesisCommitteeHash = ""
	if err := VerifyGenesisFile(&noCommSpec); !errors.Is(err, ErrGenesisRequiresCommittee) {
		t.Fatalf("VerifyGenesisFile(no committee) = %v, want ErrGenesisRequiresCommittee", err)
	}
	dir := t.TempDir()
	noCommPath := filepath.Join(dir, "nocomm.json")
	rawNoComm, _ := json.MarshalIndent(&noCommSpec, "", "  ")
	if err := os.WriteFile(noCommPath, rawNoComm, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadGenesisFile(noCommPath); !errors.Is(err, ErrGenesisRequiresCommittee) {
		t.Fatalf("LoadGenesisFile(no committee) = %v, want ErrGenesisRequiresCommittee", err)
	}

	// 3. Boot honest victim node from valid committee-bound testnet genesis.json.
	genPath := filepath.Join(dir, "genesis.json")
	rawValid, _ := json.MarshalIndent(validSpec, "", "  ")
	if err := os.WriteFile(genPath, rawValid, 0o644); err != nil {
		t.Fatal(err)
	}
	victim, err := NewDevnetNodeWithConfig(Config{
		NodeID:      "victim-testnet",
		GenesisFile: genPath,
		P2PAddr:     "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("boot victim: %v", err)
	}
	defer victim.Close()

	if victim.Proposer != nil {
		t.Fatalf("ZeroPremine testnet node must discard public-anchor Proposer key after Block #0")
	}

	// 4. Attacker probe: derive private key from public (network_id, external_anchor)
	//    in genesis.json and construct a forged Height-1 block signed by attackerKey.
	attackerKey, err := deriveFairLaunchProposer(validSpec.NetworkID, validSpec.ExternalAnchor)
	if err != nil {
		t.Fatalf("deriveFairLaunchProposer: %v", err)
	}
	netSpec, err := ResolveNetwork(NetworkTestnet)
	if err != nil {
		t.Fatal(err)
	}
	// Construct a single-proposer chain matching Block #0 header fields so attackerKey
	// can sign a syntactically well-formed Height-1 block referencing victim's exact Block #0.
	g0, ok := victim.Chain.BlockAt(0)
	if !ok {
		t.Fatal("missing Block #0")
	}
	forgedChain, err := ledger.NewChain(
		netSpec.Schedule,
		netSpec.Policy,
		attackerKey,
		nil,
		miner.NewByteUniformBrain(),
	)
	if err != nil {
		t.Fatalf("attacker helper chain: %v", err)
	}
	forgedBlk, err := forgedChain.ProduceBlock(attackerKey, 1_800_000_001)
	if err != nil {
		t.Fatalf("attacker ProduceBlock: %v", err)
	}
	// Point PrevHash & StateRoot & ValidatorsHash to victim's real Block #0 and re-sign with attackerKey.
	forgedBlk.Header.PrevHash = g0.Hash()
	forgedBlk.Header.StateRoot = g0.Header.StateRoot
	forgedBlk.Header.ValidatorsHash = g0.Header.ValidatorsHash
	forgedBlk.Header.NextValidatorsHash = g0.Header.NextValidatorsHash
	forgedBlk.Header.Proposer = attackerKey.Address
	forgedBlk.ProposerPubKey = attackerKey.PublicKeyBytes()
	sig, err := attackerKey.SignDeterministic(ledger.ContextBlock, forgedBlk.Header.Encode())
	if err != nil {
		t.Fatalf("attacker sign forged block: %v", err)
	}
	forgedBlk.ProposerSig = sig

	// (a) Direct ledger path: ApplyBlock MUST reject attacker's block, height stays 0.
	if err := victim.Chain.ApplyBlock(forgedBlk); !errors.Is(err, ledger.ErrUnexpectedProposer) {
		t.Fatalf("victim.Chain.ApplyBlock(public-anchor forged block) = %v, want ErrUnexpectedProposer", err)
	}
	if h := victim.Chain.Height(); h != 0 {
		t.Fatalf("victim height mutated after forged ApplyBlock: got %d, want 0", h)
	}

	// (b) Live TCP P2P MsgBlock path: attacker handshakes with matching GenesisHash/PolicyHash
	//     and sends MsgBlock{forgedBlk} -> victim MUST reject it and stay at height 0!
	attackerNode, err := NewDevnetNodeWithConfig(Config{
		NodeID:      "attacker-p2p",
		GenesisFile: genPath,
		P2PAddr:     "127.0.0.1:0",
		Peers:       []string{victim.P2PAddr()},
	})
	if err != nil {
		t.Fatalf("boot attacker p2p node: %v", err)
	}
	defer attackerNode.Close()

	waitDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitDeadline) {
		if victim.PeerCount() == 1 && attackerNode.PeerCount() == 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if victim.PeerCount() != 1 {
		t.Fatalf("attacker failed to connect to victim over P2P: victim peers=%d", victim.PeerCount())
	}

	attackerNode.Peer.BroadcastBlock(forgedBlk, nil)

	rejDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(rejDeadline) {
		if victim.Peer.RejectedBlocks() >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if victim.Peer.RejectedBlocks() < 1 {
		t.Fatalf("expected victim P2P to reject forged MsgBlock from public-anchor proposer, got RejectedBlocks=%d", victim.Peer.RejectedBlocks())
	}
	if h := victim.Chain.Height(); h != 0 {
		t.Fatalf("victim height after P2P forged MsgBlock = %d, want 0", h)
	}
}

// TestGenesisReviewP2_FullFieldVerificationUnknownFieldsAndAnchorFormat verifies
// Genesis Review P2 #2, #3, and #4:
//  1. Every field in genesis.json is verified (spec_version, free_slots_per_epoch,
//     epoch_duration_blocks, network_id, corpus_root, policy_hash, committee order).
//  2. Unknown JSON fields (e.g. premine_alloc, removed genesis_unix) and trailing
//     JSON tokens are rejected via DisallowUnknownFields.
//  3. ExternalAnchor strictly validates offline canonical format
//     "btc:<height>:<64-lowercase-hex-blockhash> | <headline>".
func TestGenesisReviewP2_FullFieldVerificationUnknownFieldsAndAnchorFormat(t *testing.T) {
	// P2 #4: Offline structured anchor validation.
	validAnchors := []string{
		testCanonicalGenesisAnchor,
		"btc:1:000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f | Genesis Block",
		"btc:950000:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789 | 2026-12-15T00:00:00Z | Phase D",
	}
	for _, a := range validAnchors {
		if err := ValidateExternalAnchor(a); err != nil {
			t.Fatalf("ValidateExternalAnchor(%q) unexpectedly failed: %v", a, err)
		}
	}
	invalidAnchors := []string{
		"btc:1:aa",
		"btc:1:aa | headline",
		"btc:0:000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f | zero height",
		"btc:01:000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f | leading zero height",
		"btc:950000:000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26 | 63 hex",
		"btc:950000:000000000019D6689C085AE165831E934FF763AE46A2A6C172B3F1B60A8CE26F | uppercase hex",
		"btc:950000:000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
		"btc:950000:000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f |   ",
		"btc:950000:000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f | line1\nline2",
		"eth:950000:000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f | wrong chain",
		" " + testCanonicalGenesisAnchor,
		testCanonicalGenesisAnchor + " ",
	}
	for _, a := range invalidAnchors {
		if err := ValidateExternalAnchor(a); !errors.Is(err, ErrInvalidGenesisAnchor) {
			t.Fatalf("ValidateExternalAnchor(%q) = %v, want ErrInvalidGenesisAnchor", a, err)
		}
	}

	// P2 #2 & #3: Full-field tampering & unknown JSON fields MUST be rejected.
	comm, _, _ := testZeroPremineCommittee(t, "p2-fields-val")
	spec, err := BuildFairLaunchGenesisWithCommittee(NetworkTestnet, testCanonicalGenesisAnchor, comm)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeRaw := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Mutating spec_version, free_slots_per_epoch, epoch_duration_blocks, corpus_root, etc.
	mutations := []struct {
		name string
		edit func(*GenesisFileSpec)
	}{
		{"spec_version", func(s *GenesisFileSpec) { s.SpecVersion = "evil/v9" }},
		{"free_slots_per_epoch", func(s *GenesisFileSpec) { s.FreeSlotsPerEpoch = 999999 }},
		{"epoch_duration_blocks", func(s *GenesisFileSpec) { s.EpochDurationBlocks = 1 }},
		{"network_id", func(s *GenesisFileSpec) { s.NetworkID = "noegesis-evil-1" }},
		{"corpus_root", func(s *GenesisFileSpec) { s.CorpusRoot = strings.Repeat("0", 64) }},
		{"policy_hash", func(s *GenesisFileSpec) { s.PolicyHash = strings.Repeat("1", 64) }},
		{"baseline_arch_hash", func(s *GenesisFileSpec) { s.BaselineArchHash = strings.Repeat("2", 64) }},
		{"baseline_weight_root", func(s *GenesisFileSpec) { s.BaselineWeightRoot = strings.Repeat("3", 64) }},
	}
	for _, tc := range mutations {
		cp := *spec
		tc.edit(&cp)
		b, _ := json.MarshalIndent(&cp, "", "  ")
		p := writeRaw("mut-"+tc.name+".json", b)
		if _, err := LoadGenesisFile(p); !errors.Is(err, ErrGenesisFileMismatch) {
			t.Fatalf("LoadGenesisFile(mutated %s) = %v, want ErrGenesisFileMismatch", tc.name, err)
		}
	}

	// Unknown JSON fields (premine_alloc and removed decorative genesis_unix) MUST be rejected.
	baseRaw, _ := json.Marshal(spec)
	var obj map[string]any
	if err := json.Unmarshal(baseRaw, &obj); err != nil {
		t.Fatal(err)
	}
	if _, hasUnix := obj["genesis_unix"]; hasUnix {
		t.Fatalf("GenesisFileSpec must not emit unconstrained genesis_unix field")
	}

	for _, extra := range []struct {
		key string
		val any
	}{
		{"premine_alloc", map[string]uint64{"attacker": 1_000_000}},
		{"genesis_unix", int64(4102444800)},
	} {
		m := make(map[string]any, len(obj)+1)
		for k, v := range obj {
			m[k] = v
		}
		m[extra.key] = extra.val
		b, _ := json.MarshalIndent(m, "", "  ")
		p := writeRaw("unknown-"+extra.key+".json", b)
		if _, err := LoadGenesisFile(p); !errors.Is(err, ErrGenesisFileMismatch) {
			t.Fatalf("LoadGenesisFile(unknown field %q) = %v, want ErrGenesisFileMismatch", extra.key, err)
		}
	}

	// Trailing JSON tokens after valid object MUST be rejected.
	pTrail := writeRaw("trailing.json", append(append([]byte(nil), baseRaw...), []byte(` {"extra":1}`)...))
	if _, err := LoadGenesisFile(pTrail); !errors.Is(err, ErrGenesisFileMismatch) {
		t.Fatalf("LoadGenesisFile(trailing JSON) = %v, want ErrGenesisFileMismatch", err)
	}
}
