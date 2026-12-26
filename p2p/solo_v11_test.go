package p2p

import (
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
)

type soloHistoryFixtureV11 struct {
	*validatorStoreV11
	genesis *ledger.ExecutionStateV11
}

func (s *soloHistoryFixtureV11) SoloGenesisV11() *ledger.ExecutionStateV11 { return s.genesis }

func TestV11_22_SoloAuthenticatedFork(t *testing.T) {
	key := p2pSecKey(t, "solo-signer")
	policy := protocol.InterimDevnetDesktopPolicy()
	bond, err := ledger.NewBondingStateV11("devnet", ledger.DefaultTestnetSchedule(), policy, protocol.TestnetSunsetPolicyParams(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	brain := miner.NewByteUniformBrain()
	epoch, err := protocol.NewEpochEngineV11(1, policy, bond.Ledger, brain)
	if err != nil {
		t.Fatal(err)
	}
	input := ledger.StateRootInputV11{
		GenesisDocHash: ncrypto.Hash{1}, Bonding: bond, Committee: &ledger.CommitteeStateV11{SoloProposer: key.Address},
		BaselineArchHash: brain.ArchHash(), BaselineWeightRoot: brain.WeightRoot(),
	}
	genesis := ledger.BlockHeaderV11{
		StateRoot: ledger.ComputeStateRootV11(input), HistoryRoot: ncrypto.MMREmptyRoot(),
		BaselineArchHash: input.BaselineArchHash, BaselineWeightRoot: input.BaselineWeightRoot,
		LastCommitHash: ledger.EmptyLastCommitHashV11(), TxRoot: ncrypto.ComputeMerkleRoot(nil),
		EvidenceHash: ncrypto.ComputeMerkleRoot(nil), TimestampUnix: 1700000000,
	}
	state, err := ledger.NewExecutionStateV11(genesis, input, epoch)
	if err != nil {
		t.Fatal(err)
	}
	store := &soloHistoryFixtureV11{&validatorStoreV11{dir: t.TempDir(), pool: ledger.NewEvidencePoolV11()}, state}
	p, err := NewSyncPeerV11("noegesis-devnet-1", PeerConfigV11{Identity: p2pSecKey(t, "observer")}, state, store, store, NewCertifiedIndexV11(genesis))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	receive := func(s *ledger.ExecutionStateV11, delta int64, change func(*ledger.BlockHeaderV11), signer *ncrypto.KeyPair) []byte {
		t.Helper()
		body := ledger.BlockBodyV11{}
		h, err := s.BuildProposalHeaderV11(key.Address, 0, s.TipHeader().TimestampUnix+delta, body)
		if err != nil {
			t.Fatal(err)
		}
		if change != nil {
			change(&h)
		}
		sig, err := signer.SignDeterministic(ledger.ContextBlock, h.Encode())
		if err != nil {
			t.Fatal(err)
		}
		block, err := makeWireBlockV11(h, body, signer.PublicKeyBytes(), sig)
		if err != nil {
			t.Fatal(err)
		}
		frame, err := encodeWireFrame(MsgBlock, block)
		if err != nil {
			t.Fatal(err)
		}
		return frame[5:]
	}
	r := p.transport.blocks
	first := receive(state, 1, nil, key)
	if r.receive(nil, MsgBlock, append(first[:len(first):len(first)], 0)) || p.Height() != 0 {
		t.Fatal("accepted trailing bytes")
	}
	if r.receive(nil, MsgBlock, first) || p.Height() != 1 || r.receive(nil, MsgBlock, first) || p.Height() != 1 {
		t.Fatal("block was not applied exactly once")
	}
	atOne := r.runtime.state
	if r.receive(nil, MsgBlock, receive(atOne, 1, nil, key)) || p.Height() != 2 {
		t.Fatal("missing second block")
	}
	for _, bad := range [][]byte{
		receive(atOne, 2, nil, p2pSecKey(t, "impostor")),
		receive(atOne, 2, func(h *ledger.BlockHeaderV11) { h.StateRoot[0] ^= 1 }, key),
		receive(atOne, 2, func(h *ledger.BlockHeaderV11) { h.PrevHash[0] ^= 1 }, key),
	} {
		if r.receive(nil, MsgBlock, bad) || p.FatalError() != nil || p.Height() != 2 {
			t.Fatal("invalid alternative halted or advanced the node")
		}
	}
	if r.receive(nil, MsgBlock, receive(r.runtime.state, 1, nil, key)) || p.Height() != 3 {
		t.Fatal("missing third block")
	}
	tip := r.runtime.state.TipHeader().Hash()
	if !r.receive(nil, MsgBlock, receive(atOne, 2, nil, key)) || !errors.Is(p.FatalError(), ErrFatalConsensusCommit) ||
		p.Height() != 3 || r.runtime.state.TipHeader().Hash() != tip || p.BannedCount() != 0 {
		t.Fatalf("did not halt on authenticated historical fork: %v", p.FatalError())
	}
}
