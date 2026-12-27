package node

import (
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
)

// GenesisBlockV11 holds the canonical header and its independently derived
// initial state. Only tests use this path until the item 22 cutover.
type GenesisBlockV11 struct {
	Header ledger.BlockHeaderV11
	State  ledger.StateRootInputV11
}

// AssembleGenesisBlockV11 verifies the canonical file, including all gentx
// signatures and derived commitments, before returning any initial state.
func AssembleGenesisBlockV11(raw []byte, local protocol.NichePolicy, sunset protocol.SunsetPolicyParams) (*GenesisBlockV11, error) {
	verified, err := verifyGenesisV11(raw, local, sunset, nil)
	if err != nil {
		return nil, err
	}
	return verified.block, nil
}

// LoadNetworkGenesisV11 binds the first epoch to the same ledger as the
// verified bonding state. A self-consistent document cannot substitute a
// different incumbent for the executable baseline shipped with the node.
func LoadNetworkGenesisV11(raw []byte, networkID string) (*GenesisBlockV11, *ledger.ExecutionStateV11, error) {
	verified, err := verifyNetworkGenesisV11(raw, networkID)
	if err != nil {
		return nil, nil, err
	}
	block := verified.block
	baseline := miner.NewByteUniformBrain()
	if baseline.ArchHash() != block.Header.BaselineArchHash || baseline.WeightRoot() != block.Header.BaselineWeightRoot {
		return nil, nil, fmt.Errorf("%w: genesis baseline does not match the local model", ErrGenesisFileMismatch)
	}
	bonding := block.State.Bonding
	epoch, err := protocol.NewEpochEngineV11(1, bonding.Policy, bonding.Ledger, baseline)
	if err != nil {
		return nil, nil, err
	}
	execution, err := ledger.NewNetworkExecutionStateV11(networkID, block.Header, block.State, epoch)
	if err != nil {
		return nil, nil, err
	}
	return block, execution, nil
}

// buildGenesisBlockV11 uses only validated inputs. The policy commits the
// schedule, so no external clock, network default or claimed root is needed.
func buildGenesisBlockV11(spec *GenesisFileSpecV11, docHash ncrypto.Hash, vals []ledger.Validator, proposer ncrypto.Address, local protocol.NichePolicy, sunset protocol.SunsetPolicyParams) (*GenesisBlockV11, error) {
	arch, err := decodeHash32(spec.BaselineArchHash)
	if err != nil {
		return nil, err
	}
	weights, err := decodeHash32(spec.BaselineWeightRoot)
	if err != nil {
		return nil, err
	}
	bootstrap := make([]ledger.BootstrapGenesisValidatorV11, len(vals))
	for i, v := range vals {
		bootstrap[i] = ledger.BootstrapGenesisValidatorV11{
			Address: v.Address, PubKey: v.PubKey, VotingPower: v.VotingPower,
		}
	}
	_, _, balances, err := genesisAccounts(spec.ZeroPremine)
	if err != nil {
		return nil, err
	}
	bonding, err := ledger.NewBondingStateV11(spec.Network, ledger.EpochSchedule(local.PhaseDurations), local, sunset, bootstrap, balances)
	if err != nil {
		return nil, err
	}
	// A single-proposer devnet has two empty validator lists in StateRoot_v1
	// and zero validator hashes in the header. BFT always has a real set.
	committee := &ledger.CommitteeStateV11{SoloProposer: proposer}
	var validatorsHash, nextValidatorsHash ncrypto.Hash
	if len(bootstrap) != 0 {
		committee, err = ledger.NewCommitteeStateV11(bonding)
		if err != nil {
			return nil, err
		}
		validatorsHash = committee.Validators.Hash()
		nextValidatorsHash = committee.NextValidators.Hash()
	}
	state := ledger.StateRootInputV11{
		GenesisDocHash: docHash, BaselineArchHash: arch, BaselineWeightRoot: weights,
		Bonding: bonding, Committee: committee,
	}
	empty := ncrypto.ComputeMerkleRoot(nil)
	header := ledger.BlockHeaderV11{
		TimestampUnix: spec.GenesisTimeUnix,
		TxRoot:        empty, EvidenceHash: empty, LastCommitHash: ledger.EmptyLastCommitHashV11(),
		StateRoot: ledger.ComputeStateRootV11(state), HistoryRoot: ncrypto.MMREmptyRoot(),
		ValidatorsHash: validatorsHash, NextValidatorsHash: nextValidatorsHash,
		BaselineArchHash: arch, BaselineWeightRoot: weights,
	}
	return &GenesisBlockV11{Header: header, State: state}, nil
}

// VerifyCandidate checks an untrusted genesis header and body against the
// verified file. Genesis has no proposer signature, QC or prior commit. The
// exact header comparison also binds fields outside the commitment helpers.
func (g *GenesisBlockV11) VerifyCandidate(header ledger.BlockHeaderV11, body ledger.BlockBodyV11) error {
	if err := ledger.VerifyBodyCommitmentsV11(header, body, nil); err != nil {
		return err
	}
	if g.State.Committee.Validators != nil {
		if err := ledger.VerifyChainCommitmentsV11(header, ncrypto.NewHistoryMMR(), g.State.Committee); err != nil {
			return err
		}
	}
	// In single-proposer mode the exact comparison below also checks the
	// empty history root and both zero validator hashes.
	if err := ledger.ValidateLastCommitForHeaderV11(header, ledger.BlockHeaderV11{}, g.Header.Hash(), nil, body.LastCommit); err != nil {
		return err
	}
	if header != g.Header {
		return fmt.Errorf("%w: %w: genesis header differs from canonical file", ledger.ErrInvalidBlock, ledger.ErrChainCommitmentMismatch)
	}
	return nil
}
