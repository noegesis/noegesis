package node

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/legacytest/fixture"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
)

const p1ValidGenesisAnchor = "btc:950000:00000000000000000002a7c4c1e48d76c5a37902165a270156b7a8d72728a054 | probe"

func testPublicGenesisCommittee(t *testing.T, label string) ([]ValidatorPubEntry, *ncrypto.KeyPair, string) {
	t.Helper()
	kp, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("noegesis/test/public-committee", []byte(label)))
	if err != nil {
		t.Fatalf("derive committee key: %v", err)
	}
	keyPath := filepath.Join(t.TempDir(), "val.key")
	if err := os.WriteFile(keyPath, []byte(fmt.Sprintf("%x\n", kp.Seed())), 0o600); err != nil {
		t.Fatalf("write validator key: %v", err)
	}
	return []ValidatorPubEntry{FormatValidatorPubEntry(kp, 100*protocol.NoetsPerNOE)}, kp, keyPath
}

// TestP1_CommitteelessTestnetGenesisPublicProposerCannotForge verifies the
// P1 security fix: committeeless testnet/mainnet genesis and startup MUST be
// refused with ledger.ErrEmptyValidatorSet so that no attacker can derive the public
// fair-launch proposer private key and forge height-1 blocks.
// Reverse-verification: removing the len(committee)==0 / bootstrapVS==nil checks
// causes BuildFairLaunchGenesis and NewDevnetNodeWithConfig to succeed and the
// forged height-1 block to be ACCEPTED by victim.Chain.ApplyBlock -> FAIL.
func TestP1_CommitteelessTestnetGenesisPublicProposerCannotForge(t *testing.T) {
	anchor := p1ValidGenesisAnchor

	spec, err := BuildFairLaunchGenesis(NetworkTestnet, anchor, 1700000000)
	if err != nil {
		if !errors.Is(err, ledger.ErrEmptyValidatorSet) {
			t.Fatalf("BuildFairLaunchGenesis(testnet) failed with unexpected non-committee error: %v", err)
		}
	} else {
		// If the committee gate were ever removed, demonstrate the exact forgery
		// attack and FAIL loudly.
		attackerKey, kerr := fixture.PublicKeyPair(spec.NetworkID, spec.ExternalAnchor)
		if kerr != nil {
			t.Fatal(kerr)
		}
		src, serr := NewDevnetNodeWithConfig(Config{Network: NetworkTestnet, GenesisAnchor: anchor})
		if serr == nil {
			defer src.Close()
			victim, verr := NewDevnetNodeWithConfig(Config{Network: NetworkTestnet, GenesisAnchor: anchor})
			if verr != nil {
				t.Fatal(verr)
			}
			defer victim.Close()
			g := src.Chain.Tip().Header.TimestampUnix
			for _, dt := range []int64{1, 2, 5, 10, 30, 60, 120, 600, 3600} {
				blk, perr := src.Chain.ProduceBlock(attackerKey, g+dt)
				if perr != nil {
					continue
				}
				if err := victim.Chain.ApplyBlock(blk); err == nil {
					t.Fatalf("victim ACCEPTED block signed by key derived from public genesis fields (h=%d)", blk.Header.Height)
				}
				break
			}
		}
		t.Fatalf("BuildFairLaunchGenesis(testnet) succeeded without a committee (genesis=%s)", spec.GenesisHash)
	}

	// Mainnet must also reject committeeless genesis & startup with ledger.ErrEmptyValidatorSet.
	if _, err := BuildFairLaunchGenesis(NetworkMainnet, anchor, 1700000000); !errors.Is(err, ledger.ErrEmptyValidatorSet) {
		t.Fatalf("BuildFairLaunchGenesis(mainnet) err=%v, want ledger.ErrEmptyValidatorSet", err)
	}
	for _, mode := range []string{NetworkTestnet, NetworkMainnet} {
		for name, cfg := range map[string]Config{
			"network only":          {Network: mode},
			"network + anchor":      {Network: mode, GenesisAnchor: anchor},
			"empty committee slice": {Network: mode, GenesisAnchor: anchor, GenesisCommittee: []ValidatorPubEntry{}},
			"dynamic without comm":  {Network: mode, DynamicStakedBFT: true},
		} {
			n, err := NewDevnetNodeWithConfig(cfg)
			if n != nil {
				n.Close()
			}
			if !errors.Is(err, ledger.ErrEmptyValidatorSet) {
				t.Fatalf("%s / %s: err=%v, want ledger.ErrEmptyValidatorSet", mode, name, err)
			}
		}
	}
}

// TestP1_PublicGenesisP2PBlockForgeryRejectedWithProvenDelivery verifies over
// real TCP P2P that a forged height-1 block signed with the publicly-derivable
// genesis proposer key is actually delivered to a committee-governed testnet
// victim (proven via victim.Peer.RejectedBlocks() >= 1) and rejected with
// victim height remaining 0.
func TestP1_PublicGenesisP2PBlockForgeryRejectedWithProvenDelivery(t *testing.T) {
	comm, _, _ := testPublicGenesisCommittee(t, "p1-p2p-forgery")
	victim, err := NewDevnetNodeWithConfig(Config{
		NodeID:           "p1-victim",
		Network:          NetworkTestnet,
		GenesisAnchor:    p1ValidGenesisAnchor,
		GenesisCommittee: comm,
		P2PAddr:          "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("boot victim: %v", err)
	}
	defer victim.Close()

	if victim.Proposer != nil {
		t.Fatalf("testnet node retained non-nil Proposer private key")
	}

	// Attacker joins the same GenesisHash over real TCP P2P so MsgHello succeeds,
	// then crafts a height-1 block signed by the publicly-derivable genesis key
	// and sends it via BroadcastBlock (MsgBlock).
	attackerKey, err := fixture.PublicKeyPair(victim.Network.NetworkID, p1ValidGenesisAnchor)
	if err != nil {
		t.Fatal(err)
	}
	g0, ok := victim.Chain.BlockAt(0)
	if !ok {
		t.Fatal("missing block 0")
	}
	evilChain, err := ledger.NewChain(
		victim.Network.Schedule,
		victim.Chain.Policy(),
		attackerKey,
		map[ncrypto.Address]uint64{},
		victim.Lineage[0].Brain,
	)
	if err != nil {
		t.Fatalf("evil chain: %v", err)
	}
	forged, err := evilChain.ProduceBlock(attackerKey, 1_770_000_000)
	if err != nil {
		t.Fatalf("produce forged h=1: %v", err)
	}
	// Fix up PrevHash and validator hashes to match victim's Block #0 so the
	// block reaches full BFT proposer/QC enforcement on victim.
	forged.Header.PrevHash = g0.Hash()
	forged.Header.ValidatorsHash = g0.Header.NextValidatorsHash
	forged.Header.NextValidatorsHash = g0.Header.NextValidatorsHash
	forged.ProposerSig, err = attackerKey.SignDeterministic(ledger.ContextBlock, forged.Header.Encode())
	if err != nil {
		t.Fatal(err)
	}

	attackerNode, err := NewDevnetNodeWithConfig(Config{
		NodeID:           "p1-attacker",
		Network:          NetworkTestnet,
		GenesisAnchor:    p1ValidGenesisAnchor,
		GenesisCommittee: comm,
		P2PAddr:          "127.0.0.1:0",
		Peers:            []string{victim.P2PAddr()},
	})
	if err != nil {
		t.Fatalf("boot attacker peer: %v", err)
	}
	defer attackerNode.Close()

	// Wait for verified TCP handshake on both sides.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if victim.PeerCount() == 1 && attackerNode.PeerCount() == 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if victim.PeerCount() != 1 {
		t.Fatalf("victim did not complete P2P handshake with attacker peer (peers=%d)", victim.PeerCount())
	}

	beforeRejected := victim.Peer.RejectedBlocks()
	attackerNode.Peer.BroadcastBlock(forged, nil)

	// Wait for PROVEN delivery and rejection on victim (no fixed sleep).
	deliverDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deliverDeadline) {
		if victim.Peer.RejectedBlocks() > beforeRejected {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if victim.Peer.RejectedBlocks() <= beforeRejected {
		t.Fatalf("forged MsgBlock was not observed/rejected on victim (RejectedBlocks before=%d after=%d, height=%d)",
			beforeRejected, victim.Peer.RejectedBlocks(), victim.ChainHeight())
	}
	if victim.ChainHeight() != 0 {
		t.Fatalf("victim accepted forged P2P block! height=%d", victim.ChainHeight())
	}
}

// TestP1_PublicKeyOnCommitteeChainStaticAndDynamic verifies both static and
// dynamic committee testnet chains reject publicly-derived forged blocks, never
// retain node.Proposer, and refuse plain ProduceBlocks without ValidatorKey.
func TestP1_PublicKeyOnCommitteeChainStaticAndDynamic(t *testing.T) {
	comm, _, _ := testPublicGenesisCommittee(t, "p1-static-dynamic")
	for _, dyn := range []bool{false, true} {
		v, err := NewDevnetNodeWithConfig(Config{
			Network:          NetworkTestnet,
			GenesisAnchor:    p1ValidGenesisAnchor,
			GenesisCommittee: comm,
			DynamicStakedBFT: dyn,
		})
		if err != nil {
			t.Fatalf("dyn=%v boot: %v", dyn, err)
		}
		if v.Proposer != nil {
			v.Close()
			t.Fatalf("dyn=%v: public node retained non-nil Proposer", dyn)
		}
		key, err := fixture.PublicKeyPair(v.Network.NetworkID, p1ValidGenesisAnchor)
		if err != nil {
			v.Close()
			t.Fatal(err)
		}
		g0, _ := v.Chain.BlockAt(0)
		evil, err := ledger.NewChain(v.Network.Schedule, v.Chain.Policy(), key, map[ncrypto.Address]uint64{}, v.Lineage[0].Brain)
		if err != nil {
			v.Close()
			t.Fatal(err)
		}
		b, err := evil.ProduceBlock(key, 1_770_000_000)
		if err != nil {
			v.Close()
			t.Fatal(err)
		}
		for _, fix := range []bool{false, true} {
			x := b.Clone()
			if fix {
				x.Header.PrevHash = g0.Hash()
				x.Header.ValidatorsHash = g0.Header.NextValidatorsHash
				x.Header.NextValidatorsHash = g0.Header.NextValidatorsHash
				x.ProposerSig, _ = key.SignDeterministic(ledger.ContextBlock, x.Header.Encode())
			}
			if err := v.Chain.ApplyBlock(x); err == nil {
				v.Close()
				t.Fatalf("dyn=%v fix=%v: forgery accepted", dyn, fix)
			}
		}
		if _, err := v.ProduceBlocks(1); err == nil {
			v.Close()
			t.Fatalf("dyn=%v: plain follower node produced a block without ValidatorKey", dyn)
		}
		if !v.Chain.HasValidators() || v.Chain.Height() != 0 {
			v.Close()
			t.Fatalf("dyn=%v: validators=%v height=%d", dyn, v.Chain.HasValidators(), v.Chain.Height())
		}
		v.Close()
	}
}

// TestP1_NetworkLabelVariantsAndCommitteeGenesisCompatibility verifies:
//  1. No network label variant can reach a committeeless non-devnet chain or
//     silently fall back to devnet.
//  2. VerifyGenesisFile rejects case/mode mismatches and empty committees.
//  3. Committee genesis.json files written with the existing main JSON schema
//     (including genesis_unix) load cleanly with bit-identical GenesisHash.
//  4. Legacy committeeless data-dirs cannot be replayed under a committee genesis.
func TestP1_NetworkLabelVariantsAndCommitteeGenesisCompatibility(t *testing.T) {
	for _, m := range []string{
		"testnet", "Testnet", " TESTNET\n", "mainnet", "MainNet",
		"mainnet-1", "noegesis-testnet-1", "noegesis-mainnet-1",
		"prod", "te\u017ftnet", "main net", "testnet\x00",
		"", " ", "\t", "DEVNET",
	} {
		n, err := NewDevnetNodeWithConfig(Config{Network: m, GenesisAnchor: p1ValidGenesisAnchor})
		if err != nil {
			continue
		}
		if n.Network.Mode != NetworkDevnet && !n.Chain.HasValidators() {
			n.Close()
			t.Fatalf("%q booted committeeless public chain (mode=%s)", m, n.Network.Mode)
		}
		if strings.TrimSpace(m) != "" && n.Network.Mode == NetworkDevnet && !strings.EqualFold(strings.TrimSpace(m), "devnet") {
			n.Close()
			t.Fatalf("%q silently became devnet", m)
		}
		n.Close()
	}

	comm, _, _ := testPublicGenesisCommittee(t, "p1-compat-main")
	spec, err := BuildFairLaunchGenesisWithCommittee(NetworkTestnet, p1ValidGenesisAnchor, 1700000000, comm)
	if err != nil {
		t.Fatal(err)
	}
	// Verify main-written JSON schema (including genesis_unix, spec_version, free_slots_per_epoch) loads cleanly.
	raw, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	gPath := filepath.Join(t.TempDir(), "main-committee-genesis.json")
	if err := os.WriteFile(gPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadGenesisFile(gPath)
	if err != nil {
		t.Fatalf("main-format committee genesis.json failed LoadGenesisFile: %v", err)
	}
	if loaded.GenesisHash != spec.GenesisHash || loaded.GenesisUnix != 1700000000 {
		t.Fatalf("loaded genesis mismatch: %+v", loaded)
	}

	// Verify empty committee in genesis.json is rejected with ledger.ErrEmptyValidatorSet.
	noComm := *spec
	noComm.GenesisCommittee = nil
	noComm.GenesisCommitteeHash = ""
	if err := VerifyGenesisFile(&noComm); !errors.Is(err, ledger.ErrEmptyValidatorSet) {
		t.Fatalf("empty genesis_committee err=%v, want ledger.ErrEmptyValidatorSet", err)
	}

	// Verify non-canonical network / network_id fields in genesis.json are rejected.
	for _, m := range []string{"Testnet", "devnet", "", "mainnet", "noegesis-testnet-1"} {
		for _, f := range []string{"network", "network_id"} {
			s := *spec
			if f == "network" {
				s.Network = m
			} else {
				s.NetworkID = m
			}
			err := VerifyGenesisFile(&s)
			if err == nil && !(f == "network_id" && m == "noegesis-testnet-1") {
				t.Fatalf("VerifyGenesisFile unexpectedly accepted %s=%q", f, m)
			}
		}
	}

	// Verify a legacy committeeless blocks.log data-dir fails replay under a committee genesis.
	oldDir := t.TempDir()
	ds, err := OpenDiskStore(oldDir)
	if err != nil {
		t.Fatal(err)
	}
	netSpec, _ := ResolveNetwork(NetworkTestnet)
	pubKey, _ := fixture.PublicKeyPair(netSpec.NetworkID, p1ValidGenesisAnchor)
	oldChain, err := ledger.NewChain(netSpec.Schedule, netSpec.Policy, pubKey, map[ncrypto.Address]uint64{}, miner.NewByteUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	oldBlk1, err := oldChain.ProduceBlock(pubKey, 1_770_000_000)
	if err != nil {
		t.Fatal(err)
	}
	if err := ds.AppendBlock(oldBlk1); err != nil {
		t.Fatal(err)
	}

	if n, err := NewDevnetNodeWithConfig(Config{GenesisFile: gPath, DataDir: oldDir}); err == nil {
		n.Close()
		t.Fatalf("committee genesis unexpectedly booted on legacy committeeless blocks.log")
	}
}
