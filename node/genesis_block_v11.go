package node

import (
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

// GenesisBlockV11 holds the canonical BFT header and its independently derived
// initial state. Only tests use this path until the item 22 cutover.
type GenesisBlockV11 struct {
	Header ledger.BlockHeaderV11
	State  ledger.StateRootInputV11
}

// AssembleGenesisBlockV11 verifies the canonical file, including all gentx
// signatures and derived commitments, before returning any initial state.
func AssembleGenesisBlockV11(raw []byte, local protocol.NichePolicy, sunset protocol.SunsetPolicyParams) (*GenesisBlockV11, error) {
	verified, err := verifyGenesisV11(raw, local, sunset)
	if err != nil {
		return nil, err
	}
	if verified.block == nil {
		return nil, ledger.ErrEmptyValidatorSet
	}
	return verified.block, nil
}

// buildGenesisBlockV11 uses only validated inputs. The policy commits the
// schedule, so no external clock, network default or claimed root is needed.
func buildGenesisBlockV11(spec *GenesisFileSpecV11, docHash ncrypto.Hash, vals []ledger.Validator, local protocol.NichePolicy, sunset protocol.SunsetPolicyParams) (*GenesisBlockV11, error) {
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
	bonding, err := ledger.NewBondingStateV11(spec.Network, ledger.EpochSchedule(local.PhaseDurations), local, sunset, bootstrap, nil)
	if err != nil {
		return nil, err
	}
	committee, err := ledger.NewCommitteeStateV11(bonding)
	if err != nil {
		return nil, err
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
		ValidatorsHash: committee.Validators.Hash(), NextValidatorsHash: committee.NextValidators.Hash(),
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
	if err := ledger.VerifyChainCommitmentsV11(header, ncrypto.NewHistoryMMR(), g.State.Committee); err != nil {
		return err
	}
	if err := ledger.ValidateLastCommitForHeaderV11(header, ledger.BlockHeaderV11{}, g.Header.Hash(), nil, body.LastCommit); err != nil {
		return err
	}
	if header != g.Header {
		return fmt.Errorf("%w: %w: genesis header differs from canonical file", ledger.ErrInvalidBlock, ledger.ErrChainCommitmentMismatch)
	}
	return nil
}
