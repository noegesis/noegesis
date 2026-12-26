package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/node"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
)

type checkpointTrustV11 struct {
	genesis ncrypto.Hash
	height  uint64
	hash    ncrypto.Hash
	period  uint64
	now     int64
}

func periodV11(networkID string, seconds *uint64) (uint64, error) {
	var def, limit uint64
	switch networkID {
	case "noegesis-mainnet-1":
		def, limit = 172800, 201600
	case "noegesis-techtest-1":
		def, limit = 900, 1200
	case "", "noegesis-testnet-1", "noegesis-devnet-1":
		// With just a hash there is no authenticated network label. Do not let
		// the proof select a longer window by claiming to be on another network.
		def, limit = 5, 6
	default:
		return 0, fmt.Errorf("unknown trusted network %q", networkID)
	}
	if seconds != nil {
		def = *seconds
	}
	if def == 0 || def >= limit {
		return 0, fmt.Errorf("trusting period must be in (0, %d) seconds", limit)
	}
	return def, nil
}

func (t checkpointTrustV11) check(h ledger.BlockHeaderV11) error {
	if t.height != h.Height || t.hash != h.Hash() {
		return fmt.Errorf("trusted checkpoint mismatch")
	}
	// Ordered unsigned differences avoid signed overflow at either Unix limit.
	if h.TimestampUnix > t.now {
		if uint64(h.TimestampUnix)-uint64(t.now) > 600 {
			return fmt.Errorf("checkpoint too far in the future")
		}
	} else if uint64(t.now)-uint64(h.TimestampUnix) > t.period {
		return fmt.Errorf("stale checkpoint")
	}
	return nil
}

func decodeHeaderV11(encoded string) (ledger.BlockHeaderV11, error) {
	if len(encoded) > 2*(ledger.BlockHeaderV11BaseLen+37) {
		return ledger.BlockHeaderV11{}, fmt.Errorf("oversized header")
	}
	raw, err := hex.DecodeString(encoded)
	if err != nil {
		return ledger.BlockHeaderV11{}, err
	}
	return ledger.DecodeBlockHeaderV11(raw)
}

func checkHistoryV11(checkpoint ledger.BlockHeaderV11, height uint64, hash ncrypto.Hash, path *node.ProvenanceMMRV11) error {
	if height == checkpoint.Height {
		if path != nil || hash != checkpoint.Hash() {
			return fmt.Errorf("checkpoint header mismatch or unexpected MMR proof")
		}
		return nil
	}
	if path == nil || height > checkpoint.Height {
		return fmt.Errorf("missing or out-of-range MMR proof")
	}
	var proof ncrypto.MMRInclusionProof
	for _, part := range []struct {
		src []string
		dst *[]ncrypto.Hash
	}{
		{path.PeakSiblings, &proof.PeakSiblings}, {path.LeftPeaks, &proof.LeftPeaks}, {path.RightPeaks, &proof.RightPeaks},
	} {
		if len(part.src) > 64 {
			return fmt.Errorf("oversized MMR proof")
		}
		for _, s := range part.src {
			h, err := parseHashHex(s, "MMR hash")
			if err != nil {
				return err
			}
			*part.dst = append(*part.dst, h)
		}
	}
	if !ncrypto.VerifyMMRInclusionProof(checkpoint.HistoryRoot, checkpoint.Height, height, hash, &proof) {
		return fmt.Errorf("invalid MMR proof at height %d", height)
	}
	return nil
}

func checkCommitteeV11(p *node.ProvenanceV11, h ledger.BlockHeaderV11, genesis ncrypto.Hash) error {
	entries := p.CheckpointValidators
	if len(entries) == 0 || len(entries) > protocol.MaxActiveValidators || p.CheckpointQC == nil || len(p.CheckpointQC.Votes) > len(entries) {
		return fmt.Errorf("invalid checkpoint committee or vote count")
	}
	for _, v := range entries {
		if v.Address == "" || v.VotingPower == 0 || len(v.PubKeyHex) != 2*ncrypto.PublicKeySize {
			return fmt.Errorf("invalid checkpoint validator")
		}
	}
	vs, err := node.ParseBFTCommittee(entries)
	if err != nil {
		return err
	}
	if vs.TotalPower > protocol.MaxTotalVotingPower || vs.Hash() != h.ValidatorsHash {
		return fmt.Errorf("checkpoint committee power or hash mismatch")
	}
	for _, vote := range p.CheckpointQC.Votes {
		if len(vote.SignatureHex) != 2*ncrypto.SignatureSize {
			return fmt.Errorf("invalid checkpoint signature length")
		}
	}
	qc, err := parseQC(p.CheckpointQC, "checkpoint_qc")
	if err != nil {
		return err
	}
	return ledger.VerifyQuorumCertificateV11(vs, genesis, h, qc)
}

func checkTxV11(h ledger.BlockHeaderV11, encoded string, path *node.ProofMerkle) (*ledger.Tx, error) {
	if h.TxCount == 0 || h.TxCount > ledger.MaxBlockTxs || path == nil || path.LeafCount != int(h.TxCount) || len(path.Siblings) > 64 ||
		len(encoded) > base64.StdEncoding.EncodedLen(p2p.MaxFrameBytes) {
		return nil, fmt.Errorf("invalid transaction count or proof size")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	tx, err := p2p.DecodeTx(raw)
	if err != nil {
		return nil, err
	}
	if err := ledger.VerifyTxV11(tx); err != nil {
		return nil, err
	}
	id, err := tx.WTxID()
	if err != nil {
		return nil, err
	}
	proof, err := parseMerkleProof(path, "transaction")
	if err != nil {
		return nil, err
	}
	if !ncrypto.VerifyMerkleProofAt(h.TxRoot, id, path.Index, int(h.TxCount), proof) {
		return nil, fmt.Errorf("invalid WTxID inclusion")
	}
	return tx, nil
}

func verifyProvenanceV11(p *node.ProvenanceV11, model []byte, trust checkpointTrustV11) (string, error) {
	if trust.genesis.IsZero() || p.GenesisHash != trust.genesis.Hex() {
		return "", fmt.Errorf("genesis mismatch")
	}
	checkpoint, err := decodeHeaderV11(p.CheckpointHeaderHex)
	if err != nil {
		return "", err
	}
	if checkpoint.Height == 0 || checkpoint.Height != p.CheckpointHeight || checkpoint.Hash().Hex() != p.CheckpointBlockHash {
		return "", fmt.Errorf("checkpoint identity mismatch")
	}
	status := "unverified_long_range"
	if trust.height != 0 || !trust.hash.IsZero() {
		if err := trust.check(checkpoint); err != nil {
			return "", err
		}
		status = "verified"
	}
	if err := checkCommitteeV11(p, checkpoint, trust.genesis); err != nil {
		return "", err
	}
	if err := checkHistoryV11(checkpoint, 0, trust.genesis, p.GenesisMMRProof); err != nil {
		return "", err
	}
	brain, err := miner.DecodeBrainV11(model)
	if err != nil {
		return "", err
	}
	arch, weights := brain.ArchHash(), brain.WeightRoot()
	if p.ArchHash != arch.Hex() || p.WeightRoot != weights.Hex() {
		return "", fmt.Errorf("model roots mismatch")
	}
	var commit, reveal, final ledger.BlockHeaderV11
	for _, item := range []struct {
		encoded string
		path    *node.ProvenanceMMRV11
		header  *ledger.BlockHeaderV11
	}{
		{p.CommitHeaderHex, p.CommitMMRProof, &commit}, {p.RevealHeaderHex, p.RevealMMRProof, &reveal}, {p.FinalizedHeaderHex, p.FinalizedMMRProof, &final},
	} {
		h, err := decodeHeaderV11(item.encoded)
		if err != nil {
			return "", err
		}
		if err := checkHistoryV11(checkpoint, h.Height, h.Hash(), item.path); err != nil {
			return "", err
		}
		*item.header = h
	}
	if p.Generation <= 0 || p.Epoch == 0 || commit.Height == 0 || commit.Height >= reveal.Height || reveal.Height > final.Height ||
		final.Height != p.FinalizedBlockHeight || final.Hash().Hex() != p.FinalizedBlockHash ||
		final.BaselineArchHash != arch || final.BaselineWeightRoot != weights || final.Epoch < p.Epoch ||
		commit.Epoch != p.Epoch || reveal.Epoch != p.Epoch {
		return "", fmt.Errorf("inconsistent winning headers, roots or epochs")
	}
	c, err := checkTxV11(commit, p.CommitTxBase64, p.CommitTxProof)
	if err != nil {
		return "", err
	}
	r, err := checkTxV11(reveal, p.RevealTxBase64, p.RevealTxProof)
	if err != nil {
		return "", err
	}
	if (c.Type != ledger.TxCommit && c.Type != ledger.TxBootstrapCommit) || r.Type != ledger.TxReveal ||
		c.Sender != r.Sender || c.Commitment.Epoch != p.Epoch || r.Reveal.Epoch != p.Epoch ||
		c.Commitment.Tier != r.Reveal.Tier || r.Reveal.Brain.ArchHash() != arch || r.Reveal.Brain.WeightRoot() != weights {
		return "", fmt.Errorf("inconsistent commit and reveal")
	}
	expected := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr: r.Sender, Tier: r.Reveal.Tier, Epoch: p.Epoch, ArchHash: arch, WeightRoot: weights, Nonce: r.Reveal.Nonce,
	})
	if expected != c.Commitment.Commitment {
		return "", fmt.Errorf("blind commitment mismatch")
	}
	return status, nil
}

// Only the locally supplied file can determine the network and policy for a
// file anchor. A proof's labels are never inputs to the local trust policy.
func genesisV11(raw []byte, p *node.ProvenanceV11) (string, error) {
	var identity node.GenesisFileSpecV11
	if err := json.Unmarshal(raw, &identity); err != nil {
		return "", err
	}
	policy, ok := protocol.PolicyForNetwork(identity.NetworkID)
	if !ok {
		return "", fmt.Errorf("no local genesis policy for %q", identity.NetworkID)
	}
	sunset := protocol.TestnetSunsetPolicyParams()
	if identity.NetworkID == "noegesis-mainnet-1" {
		sunset = protocol.MainnetSunsetPolicyParams()
	}
	spec, err := node.VerifyGenesisFileV11(raw, policy, sunset)
	if err != nil {
		return "", err
	}
	if spec.NetworkID != p.NetworkID || spec.Network != p.Network || spec.PolicyHash != p.PolicyHash || spec.GenesisHash != p.GenesisHash {
		return "", fmt.Errorf("genesis file identity mismatch")
	}
	return spec.NetworkID, nil
}

func parseSecondsV11(raw string) (uint64, error) {
	value, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || strconv.FormatUint(value, 10) != raw {
		return 0, fmt.Errorf("invalid unsigned decimal %q", raw)
	}
	return value, nil
}
