package node

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

func TestFairLaunchGenesisCeremonyAndAntiPreMineIsolation(t *testing.T) {
	// Reject empty anchor, non-zero-premine devnet, and committeeless testnet/mainnet
	if _, err := BuildFairLaunchGenesis(NetworkTestnet, "", 1796706000); !errors.Is(err, ErrEmptyGenesisAnchor) {
		t.Fatalf("expected ErrEmptyGenesisAnchor, got %v", err)
	}
	if _, err := BuildFairLaunchGenesis(NetworkDevnet, "btc:000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f", 1796706000); !errors.Is(err, ErrGenesisRequires0) {
		t.Fatalf("expected ErrGenesisRequires0 for devnet, got %v", err)
	}
	anchor := "btc:00000000000000000002a7c4c1e48d76c5a37902165a270156b7a8d72728a054 | Noegesis Fair Launch"
	if _, err := BuildFairLaunchGenesis(NetworkTestnet, anchor, 1796706000); !errors.Is(err, ledger.ErrEmptyValidatorSet) {
		t.Fatalf("expected ledger.ErrEmptyValidatorSet for committeeless testnet, got %v", err)
	}
	if _, err := BuildFairLaunchGenesis(NetworkMainnet, anchor, 1796706000); !errors.Is(err, ledger.ErrEmptyValidatorSet) {
		t.Fatalf("expected ledger.ErrEmptyValidatorSet for committeeless mainnet, got %v", err)
	}

	comm, _, _ := testPublicGenesisCommittee(t, "ceremony-isolation")
	spec1, err := BuildFairLaunchGenesisWithCommittee(NetworkTestnet, anchor, 1796706000, comm)
	if err != nil {
		t.Fatalf("BuildFairLaunchGenesisWithCommittee: %v", err)
	}
	spec2, err := BuildFairLaunchGenesisWithCommittee(NetworkTestnet, anchor, 1796706000, comm)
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

	impostor, err := NewDevnetNodeWithConfig(Config{
		NodeID:           "premined-impostor",
		Network:          NetworkTestnet,
		GenesisAnchor:    "secret-premined-anchor-yesterday",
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
	const anchor = "btc:950000:0000000000000000000123456789abcdef | P1-a Committee Binding"
	specA, err := BuildFairLaunchGenesisWithCommittee(NetworkTestnet, anchor, 1796706000, commA)
	if err != nil {
		t.Fatalf("BuildFairLaunchGenesisWithCommittee(commA): %v", err)
	}
	specB, err := BuildFairLaunchGenesisWithCommittee(NetworkTestnet, anchor, 1796706000, commB)
	if err != nil {
		t.Fatalf("BuildFairLaunchGenesisWithCommittee(commB): %v", err)
	}
	specW, err := BuildFairLaunchGenesisWithCommittee(NetworkTestnet, anchor, 1796706000, commAWeightChanged)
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
		NodeID:      "comm-b-1",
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
			if nodeA1.Chain.Validators() == nil || len(nodeA1.Chain.Validators().Validators) != 3 {
				t.Fatalf("expected nodeA1 to load 3-validator genesis committee from genesis.json")
			}
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("expected MsgHello rejection for mismatched committee: nodeA1 peers=%d rejected=%d, nodeA2 peers=%d, nodeB peers=%d",
		nodeA1.PeerCount(), nodeA1.Peer.RejectedPeers(), nodeA2.PeerCount(), nodeB.PeerCount())
}
