package node

import (
	"bytes"
	"strings"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

func TestV11_22_SoloGenesisBinding(t *testing.T) {
	const network = "noegesis-devnet-1"
	for _, anchor := range []string{
		"", "devnet:local", "devnet:solo:", "devnet:solo:" + strings.Repeat("0", 64),
		testSoloAnchorV11 + "0", testSoloAnchorV11[:len(testSoloAnchorV11)-1],
		"devnet:solo:" + strings.Repeat("A", 64), "devnet:solo:" + strings.Repeat("g", 64),
	} {
		if _, err := BuildNetworkGenesisV11(NetworkDevnet, anchor, 1700000000, nil); err == nil {
			t.Errorf("accepted unbound solo genesis %q", anchor)
		}
	}
	raw, err := BuildNetworkGenesisV11(NetworkDevnet, testSoloAnchorV11, 1700000000, nil)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := VerifyNetworkGenesisV11(raw, network)
	if err != nil {
		t.Fatal(err)
	}
	if spec.GenesisDocHash != "a6e1f0b9c66bff550cf3f2b59dd281a60db1114154c26bd313bd9efe2d2fd406" {
		t.Fatal("wrong genesis document hash")
	}
	null := bytes.Replace(raw, []byte(`"genesis_committee": []`), []byte(`"genesis_committee": null`), 1)
	if bytes.Equal(raw, null) {
		t.Fatal("fixture has no empty committee")
	}
	if _, err := VerifyNetworkGenesisV11(null, network); err == nil {
		t.Fatal("accepted null committee")
	}
	// Sign a valid gentx over the reserved anchor to isolate the mode check.
	p := v11TestGenesisParams{
		network: NetworkDevnet, networkID: network, externalAnchor: testSoloAnchorV11,
		genesisTimeUnix: 1700000000, policy: protocol.InterimDevnetDesktopPolicy(),
		sunset: protocol.TestnetSunsetPolicyParams(), keys: []*ncrypto.KeyPair{v11GenTestKey(t, "validator")},
		powers: []uint64{200 * protocol.NoetsPerNOE},
	}
	_, withCommittee := v11BuildTestGenesis(t, p)
	if _, err := VerifyNetworkGenesisV11(withCommittee, network); err == nil {
		t.Fatal("reserved anchor authorized a BFT genesis")
	}
}

func TestV11_22_SoloSignedExecution(t *testing.T) {
	const network = "noegesis-devnet-1"
	key := v11GenTestKey(t, "solo")
	other := v11GenTestKey(t, "other")
	load := func(when int64) *ledger.ExecutionStateV11 {
		t.Helper()
		raw, err := BuildNetworkGenesisV11(NetworkDevnet, "devnet:solo:"+key.Address.Hex(), when, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, state, err := LoadNetworkGenesisV11(raw, network)
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	state := load(1700000000)
	body := ledger.BlockBodyV11{}
	h, err := state.BuildProposalHeaderV11(key.Address, 0, 1700000001, body)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(k *ncrypto.KeyPair, header ledger.BlockHeaderV11) []byte {
		t.Helper()
		sig, err := k.SignDeterministic(ledger.ContextBlock, header.Encode())
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	sig := sign(key, h)
	for _, tc := range []struct {
		name   string
		mutate func(*ledger.BlockHeaderV11)
	}{
		{"nonzero round", func(h *ledger.BlockHeaderV11) { h.Round = 1 }},
		{"wrong signer", func(h *ledger.BlockHeaderV11) { h.Proposer = other.Address }},
		{"validator commitment", func(h *ledger.BlockHeaderV11) { h.ValidatorsHash[0] = 1 }},
		{"next validator commitment", func(h *ledger.BlockHeaderV11) { h.NextValidatorsHash[0] = 1 }},
		{"last commit", func(h *ledger.BlockHeaderV11) { h.LastCommitHash[0] ^= 1 }},
		{"wrong history", func(h *ledger.BlockHeaderV11) { h.HistoryRoot[0] ^= 1 }},
		{"wrong state", func(h *ledger.BlockHeaderV11) { h.StateRoot[0] ^= 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			forged := h
			tc.mutate(&forged)
			signer := key
			if forged.Proposer == other.Address {
				signer = other
			}
			if _, err := state.ApplyCertifiedBlockV11(forged, body, signer.PublicKeyBytes(), sign(signer, forged), nil); err == nil {
				t.Fatal("accepted invalid signed block")
			}
		})
	}
	for _, bad := range []struct {
		body ledger.BlockBodyV11
		qc   *ledger.QuorumCertificate
	}{
		{qc: &ledger.QuorumCertificate{}},
		{body: ledger.BlockBodyV11{Evidence: []*ledger.EquivocationEvidence{{}}}},
	} {
		if _, err := state.ApplyCertifiedBlockV11(h, bad.body, key.PublicKeyBytes(), sig, bad.qc); err == nil {
			t.Fatal("accepted committee data")
		}
	}
	if _, err := state.ApplyCertifiedBlockV11(h, body, key.PublicKeyBytes(), sig[:len(sig)-1], nil); err == nil {
		t.Fatal("accepted truncated signature")
	}
	if _, err := load(1699999999).ApplyCertifiedBlockV11(h, body, key.PublicKeyBytes(), sig, nil); err == nil {
		t.Fatal("accepted cross-genesis block")
	}
	for _, makeTx := range []func(*ncrypto.KeyPair, uint64, uint64, uint64) (*ledger.Tx, error){
		ledger.NewValidatorStakeTx, ledger.NewValidatorUnstakeTx,
	} {
		tx, err := makeTx(key, protocol.MinValidatorStakeNoets, 1000, 0)
		if err != nil {
			t.Fatal(err)
		}
		staking := ledger.BlockBodyV11{Txs: []*ledger.Tx{tx}}
		if _, err := state.BuildProposalHeaderV11(key.Address, 0, h.TimestampUnix, staking); err == nil {
			t.Fatal("built a staking block in single-proposer mode")
		}
		forged := h
		forged.TxCount = 1
		forged.TxRoot, err = ledger.ComputeTxRootV11(staking.Txs)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := state.ApplyCertifiedBlockV11(forged, staking, key.PublicKeyBytes(), sign(key, forged), nil); err == nil {
			t.Fatal("accepted a signed staking block")
		}
	}
	next, err := state.ApplyCertifiedBlockV11(h, body, key.PublicKeyBytes(), sig, nil)
	if err != nil {
		t.Fatal(err)
	}
	if next.Height() != 1 || next.History().Count() != 2 || state.Height() != 0 || state.History().Count() != 1 {
		t.Fatal("incorrect history or mutated predecessor")
	}
}

func TestV11_22_SoloEpochReplay(t *testing.T) {
	const network = "noegesis-devnet-1"
	key := v11GenTestKey(t, "solo-epoch")
	raw, err := BuildNetworkGenesisV11(NetworkDevnet, "devnet:solo:"+key.Address.Hex(), 1700000000, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, live, err := LoadNetworkGenesisV11(raw, network)
	if err != nil {
		t.Fatal(err)
	}
	_, replay, err := LoadNetworkGenesisV11(raw, network)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, _, final := live.Schedule().Bounds(1)
	for height := uint64(1); height <= final+1; height++ {
		body := ledger.BlockBodyV11{}
		if live.NextExamSlot() != nil {
			body.ExamPayload = &ledger.BlockExamPayload{Name: "solo", CanaryTokens: []uint32{1, 2}, FullTokens: []uint32{1, 2, 3, 4}}
		}
		header, err := live.BuildProposalHeaderV11(key.Address, 0, live.TipHeader().TimestampUnix+1, body)
		if err != nil {
			t.Fatalf("build height %d: %v", height, err)
		}
		sig, err := key.SignDeterministic(ledger.ContextBlock, header.Encode())
		if err != nil {
			t.Fatal(err)
		}
		live, err = live.ApplyCertifiedBlockV11(header, body, key.PublicKeyBytes(), sig, nil)
		if err != nil {
			t.Fatalf("apply height %d: %v", height, err)
		}
		replay, err = replay.ApplyCertifiedBlockV11(header, body, key.PublicKeyBytes(), sig, nil)
		if err != nil {
			t.Fatalf("replay height %d: %v", height, err)
		}
		com := replay.State.Committee
		if replay.TipHeader() != live.TipHeader() || replay.History().Root() != live.History().Root() ||
			replay.History().Count() != height+1 || com.Tip != height || com.Validators != nil ||
			com.NextValidators != nil || len(com.History) != 0 || com.SoloProposer != key.Address {
			t.Fatalf("divergent or non-solo state at height %d", height)
		}
	}
	if replay.Epoch.Epoch() != 2 {
		t.Fatal("failed to advance into epoch 2")
	}
}
