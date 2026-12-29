package p2p

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
)

func proposalStateV11(t *testing.T) (*ledger.ExecutionStateV11, *ncrypto.KeyPair, map[ncrypto.Address]*ncrypto.KeyPair) {
	t.Helper()
	vs, keys := committee16(t, 4)
	var vals []ledger.BootstrapGenesisValidatorV11
	for _, v := range vs.Validators {
		vals = append(vals, ledger.BootstrapGenesisValidatorV11{Address: v.Address, PubKey: v.PubKey, VotingPower: 200 * protocol.NoetsPerNOE})
	}
	sched := ledger.DefaultTestnetSchedule()
	policy := protocol.InterimDevnetDesktopPolicy()
	bond, err := ledger.NewBondingStateV11("testnet", sched, policy, protocol.TestnetSunsetPolicyParams(), vals, nil)
	if err != nil {
		t.Fatal(err)
	}
	com, err := ledger.NewCommitteeStateV11(bond)
	if err != nil {
		t.Fatal(err)
	}
	brain := miner.NewByteUniformBrain()
	epoch, err := protocol.NewEpochEngineV11(1, policy, bond.Ledger, brain)
	if err != nil {
		t.Fatal(err)
	}
	input := ledger.StateRootInputV11{GenesisDocHash: ncrypto.Hash{22}, Bonding: bond, Committee: com,
		BaselineArchHash: brain.ArchHash(), BaselineWeightRoot: brain.WeightRoot()}
	gen := ledger.BlockHeaderV11{StateRoot: ledger.ComputeStateRootV11(input), HistoryRoot: ncrypto.MMREmptyRoot(),
		ValidatorsHash: com.Validators.Hash(), NextValidatorsHash: com.NextValidators.Hash(),
		BaselineArchHash: input.BaselineArchHash, BaselineWeightRoot: input.BaselineWeightRoot,
		LastCommitHash: ledger.EmptyLastCommitHashV11(), TxRoot: ncrypto.ComputeMerkleRoot(nil), EvidenceHash: ncrypto.ComputeMerkleRoot(nil),
		TimestampUnix: 1700000000}
	state, err := ledger.NewExecutionStateV11(gen, input, epoch)
	if err != nil {
		t.Fatal(err)
	}
	prop, err := com.Validators.ProposerForRound(1, 0, gen.Hash())
	if err != nil {
		t.Fatal(err)
	}
	return state, keys[prop.Address], keys
}

func TestV11_22_ProposalWALRecovery(t *testing.T) {
	state, key, keys := proposalStateV11(t)
	path := filepath.Join(t.TempDir(), "priv_validator_state.json")
	if _, err := InitSignStateStore(path, state.GenesisHash(), 0); err != nil {
		t.Fatal(err)
	}
	open := func() *SignStateStore {
		t.Helper()
		store, err := OpenSignStateStoreV11(path, state, key)
		if err != nil {
			t.Fatal(err)
		}
		return store
	}
	block := func(delta int64) *wireBlockV11 {
		t.Helper()
		body := ledger.BlockBodyV11{}
		h, err := state.BuildProposalHeaderV11(key.Address, 0, state.TipHeader().TimestampUnix+delta, body)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := signedBlock16(t, h, body, key)
		return b
	}
	first := block(1)
	store := open()
	proposal, err := store.signProposalV11(state, key, first, 0, -1, nil)
	if err != nil {
		t.Fatal(err)
	}
	h, _ := ledger.DecodeBlockHeaderV11(first.Header)
	if err := executionViewV11(state).verifyProposal(proposal, h); err != nil {
		t.Fatal(err)
	}
	store = open()
	replayed, err := store.signProposalV11(state, key, block(2), 0, -1, nil)
	if err != nil || !bytes.Equal(replayed.Block.Header, first.Header) || !bytes.Equal(replayed.ProposerSig, proposal.ProposerSig) {
		t.Fatalf("failed to recover original proposal: %v", err)
	}
	if _, err := OpenSignStateStore(path, state.GenesisHash()); !errors.Is(err, ErrSignStateCorrupt) {
		t.Fatalf("legacy decoder accepted v11 proposal: %v", err)
	}
	if _, err := OpenSignStateStoreV11(path, state, p2pSecKey(t, "wrong-validator")); !errors.Is(err, ErrSignStateCorrupt) {
		t.Fatalf("wrong validator accepted: %v", err)
	}
	if _, err := store.SignAndPersistVote(key, state.GenesisHash(), 1, 0, ledger.VoteTypePrevote, h.Hash()); err != nil {
		t.Fatal(err)
	}
	store = open()
	if _, err := store.SignAndPersistVote(key, state.GenesisHash(), 1, 0, ledger.VoteTypePrevote, ncrypto.Hash{99}); !errors.Is(err, ErrDoubleSignPrevented) {
		t.Fatalf("conflicting prevote accepted: %v", err)
	}
	if _, err := store.signProposalV11(state, key, first, 0, -1, nil); !errors.Is(err, ErrDoubleSignPrevented) {
		t.Fatalf("proposal after prevote accepted: %v", err)
	}
	pol := votes16(t, state.State.Committee.Validators, keys, state.GenesisHash(), h.Hash(), 1, 0, ledger.VoteTypePrevote)
	wire, err := (&walProposal{v11: first, header: h}).encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.PersistLockAndValid(1, true, 0, h.Hash(), wire, 0, h.Hash(), wire, pol); err != nil {
		t.Fatal(err)
	}
	store = open()
	st := store.State()
	if st.LockedBlockHex == "" || st.ValidBlockHex != "" || st.LockedBlockHash != st.ValidBlockHash {
		t.Fatal("restart lost the lock or stored duplicate block bodies")
	}
	corrupt := func(st ValidatorSignState) {
		t.Helper()
		raw, err := json.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenSignStateStoreV11(path, state, key); !errors.Is(err, ErrSignStateCorrupt) {
			t.Fatalf("corrupt WAL accepted: %v", err)
		}
	}
	bad := store.State()
	bad.ValidPOLPrevotes[0].Signature[0] ^= 1
	corrupt(bad)
	bad = store.State()
	bad.LockedBlockHex += "00"
	corrupt(bad)
	st.LastProposalBlockHex += "00"
	corrupt(st)
}

func (s *SignStateStore) signProposalV11(state *ledger.ExecutionStateV11, key *ncrypto.KeyPair, b *wireBlockV11, round uint32, validRound int64, pol []ledger.CommitVote) (*proposalMsgV11, error) {
	prepared, err := s.prepareProposalV11(state, key, b, round, validRound, pol)
	if err != nil {
		return nil, err
	}
	return s.signPreparedProposalV11(state, key, prepared, round, validRound, pol)
}
