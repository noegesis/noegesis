package node

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFairLaunchGenesisCeremonyAndAntiPreMineIsolation(t *testing.T) {
	// Reject empty anchor and non-zero-premine devnet
	if _, err := BuildFairLaunchGenesis(NetworkTestnet, "", 1796706000); !errors.Is(err, ErrEmptyGenesisAnchor) {
		t.Fatalf("expected ErrEmptyGenesisAnchor, got %v", err)
	}
	if _, err := BuildFairLaunchGenesis(NetworkDevnet, "btc:000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f", 1796706000); !errors.Is(err, ErrGenesisRequires0) {
		t.Fatalf("expected ErrGenesisRequires0 for devnet, got %v", err)
	}

	anchor := "btc:00000000000000000002a7c4c1e48d76c5a37902165a270156b7a8d72728a054 | Noegesis Fair Launch"
	spec1, err := BuildFairLaunchGenesis(NetworkTestnet, anchor, 1796706000)
	if err != nil {
		t.Fatalf("BuildFairLaunchGenesis: %v", err)
	}
	spec2, err := BuildFairLaunchGenesis(NetworkTestnet, anchor, 1796706000)
	if err != nil {
		t.Fatalf("BuildFairLaunchGenesis #2: %v", err)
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
		NodeID:        "operator-b",
		Network:       NetworkTestnet,
		GenesisAnchor: anchor, // independent derivation from same public anchor!
		P2PAddr:       "127.0.0.1:0",
		Peers:         []string{opA.P2PAddr()},
	})
	if err != nil {
		t.Fatalf("boot opB: %v", err)
	}
	defer opB.Close()

	impostor, err := NewDevnetNodeWithConfig(Config{
		NodeID:        "premined-impostor",
		Network:       NetworkTestnet,
		GenesisAnchor: "secret-premined-anchor-yesterday",
		P2PAddr:       "127.0.0.1:0",
		Peers:         []string{opA.P2PAddr()},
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
