package node

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
)

// ProvenanceSnapshotV11 is an immutable view for isolated v11 construction.
// Blocks are indexed by height, including genesis. No live v10 route uses it.
type ProvenanceSnapshotV11 struct {
	Network, NetworkID, PolicyHash string
	Blocks                         []ProvenanceBlockV11
	Generations                    []ProvenanceGenerationV11
}

// LoadProvenanceSnapshotV11 builds an offline export from a stopped node's
// verified history. Ordinary sync does not retain historical block bodies.
func LoadProvenanceSnapshotV11(dataDir, networkID string, genesis []byte) (*ProvenanceSnapshotV11, error) {
	_, state, err := LoadNetworkGenesisV11(genesis, networkID)
	if err != nil {
		return nil, err
	}
	if state.State.Committee.Validators == nil {
		return nil, ledger.ErrEmptyValidatorSet
	}
	lock, err := AcquireDataDirLock(dataDir)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	s := newProvenanceSnapshotV11(networkID, state)
	store := &certifiedHistoryV11{dir: filepath.Join(dataDir, "blocks-v11"), snapshot: s}
	if _, err := store.restore(state); err != nil {
		return nil, err
	}
	return s, nil
}

func newProvenanceSnapshotV11(networkID string, state *ledger.ExecutionStateV11) *ProvenanceSnapshotV11 {
	header := state.TipHeader()
	bond := state.State.Bonding
	baseline := state.Epoch.Baseline()
	return &ProvenanceSnapshotV11{
		Network: state.State.Bonding.Network, NetworkID: networkID,
		PolicyHash: protocol.PolicyHashV3(bond.Policy, bond.SunsetParams).Hex(),
		Blocks:     []ProvenanceBlockV11{{Header: header}},
		Generations: []ProvenanceGenerationV11{{BrainGeneration: BrainGeneration{
			Brain: baseline, Name: baseline.Name,
			ArchHash: header.BaselineArchHash.Hex(), WeightRoot: header.BaselineWeightRoot.Hex(),
		}}},
	}
}

func (s *ProvenanceSnapshotV11) appendCertified(before *ledger.ExecutionStateV11, record *p2p.CertifiedRecordV11) error {
	h := record.State.TipHeader()
	s.Blocks = append(s.Blocks, ProvenanceBlockV11{
		Header: h, Txs: record.Body.Txs, Committee: before.State.Committee.Validators, QC: record.QC,
	})
	winner := record.State.FinalizedWinner()
	if winner == nil {
		return nil
	}
	if winner.WinnerAddr == nil || winner.Epoch != h.Epoch {
		return fmt.Errorf("inconsistent finalized winner")
	}
	brain := record.State.Epoch.Baseline()
	g := ProvenanceGenerationV11{
		BrainGeneration: BrainGeneration{
			Generation: len(s.Generations), Epoch: winner.Epoch, Winner: winner.WinnerAddr.String(),
			Brain: brain, Name: brain.Name, ArchHash: h.BaselineArchHash.Hex(), WeightRoot: h.BaselineWeightRoot.Hex(),
			IncumbentLossMicroNats: winner.BaselineFullLoss, LossMicroNats: winner.WinnerFullLoss,
			DeltaLMicroNats: winner.DeltaLMicroNats,
		},
		FinalizedHeight: h.Height,
	}
	start, _, _, _, _ := before.Schedule().Bounds(h.Epoch)
	for height := start; height <= h.Height; height++ {
		for i, tx := range s.Blocks[height].Txs {
			if tx.Sender != *winner.WinnerAddr {
				continue
			}
			switch tx.Type {
			case ledger.TxCommit, ledger.TxBootstrapCommit:
				g.CommitHeight, g.CommitIndex = height, i
			case ledger.TxReveal:
				g.RevealHeight, g.RevealIndex = height, i
			}
		}
	}
	if g.CommitHeight == 0 || g.CommitHeight >= g.RevealHeight {
		return fmt.Errorf("missing winning submission")
	}
	s.Generations = append(s.Generations, g)
	return nil
}

// EncodeGenerationV11 exports the same model authenticated by the proof.
func (s *ProvenanceSnapshotV11) EncodeGenerationV11(index int) ([]byte, error) {
	if index < 0 || index >= len(s.Generations) || s.Generations[index].Generation != index {
		return nil, fmt.Errorf("unknown generation")
	}
	return miner.EncodeBrainV11(s.Generations[index].Brain)
}

// ExportWinnerV11 pairs a finalized model with its proof at the certified tip.
func (s *ProvenanceSnapshotV11) ExportWinnerV11(index int) ([]byte, *ProvenanceV11, error) {
	if index <= 0 || index >= len(s.Generations) || len(s.Blocks) == 0 {
		return nil, nil, fmt.Errorf("unknown winning generation")
	}
	model, err := s.EncodeGenerationV11(index)
	if err != nil {
		return nil, nil, err
	}
	proof, err := s.proof(s.Generations[index], uint64(len(s.Blocks)-1))
	if err != nil {
		return nil, nil, err
	}
	return model, proof, nil
}

type ProvenanceBlockV11 struct {
	Header    ledger.BlockHeaderV11
	Txs       []*ledger.Tx
	Committee *ledger.ValidatorSet
	QC        *ledger.QuorumCertificate
}

type ProvenanceGenerationV11 struct {
	BrainGeneration
	CommitHeight, RevealHeight, FinalizedHeight uint64
	CommitIndex, RevealIndex                    int
}

type ProvenanceMMRV11 struct {
	PeakSiblings []string `json:"peak_siblings"`
	LeftPeaks    []string `json:"left_peaks"`
	RightPeaks   []string `json:"right_peaks"`
}

// ProvenanceV11 carries only the checkpoint committee and QC. Historical
// headers are authenticated by the checkpoint's HistoryRoot (SPEC-003 `5.3).
type ProvenanceV11 struct {
	Network              string              `json:"network"`
	NetworkID            string              `json:"network_id"`
	GenesisHash          string              `json:"genesis_hash"`
	PolicyHash           string              `json:"policy_hash"`
	VerificationStatus   string              `json:"verification_status"`
	CheckpointHeight     uint64              `json:"checkpoint_height"`
	CheckpointBlockHash  string              `json:"checkpoint_block_hash"`
	CheckpointHeaderHex  string              `json:"checkpoint_header_hex"`
	CheckpointValidators []ValidatorPubEntry `json:"checkpoint_validators"`
	CheckpointQC         *ProofQC            `json:"checkpoint_qc"`
	GenesisMMRProof      *ProvenanceMMRV11   `json:"genesis_mmr_proof"`
	Generation           int                 `json:"generation"`
	Epoch                uint64              `json:"epoch"`
	ArchHash             string              `json:"arch_hash"`
	WeightRoot           string              `json:"weight_root"`
	LossMicroNats        int64               `json:"loss_micro_nats"`
	CommitHeaderHex      string              `json:"commit_header_hex"`
	CommitTxBase64       string              `json:"commit_tx_base64"`
	CommitTxProof        *ProofMerkle        `json:"commit_tx_proof"`
	CommitMMRProof       *ProvenanceMMRV11   `json:"commit_mmr_proof,omitempty"`
	RevealHeaderHex      string              `json:"reveal_header_hex"`
	RevealTxBase64       string              `json:"reveal_tx_base64"`
	RevealTxProof        *ProofMerkle        `json:"reveal_tx_proof"`
	RevealMMRProof       *ProvenanceMMRV11   `json:"reveal_mmr_proof,omitempty"`
	FinalizedBlockHeight uint64              `json:"finalized_block_height"`
	FinalizedBlockHash   string              `json:"finalized_block_hash"`
	FinalizedHeaderHex   string              `json:"finalized_header_hex"`
	FinalizedMMRProof    *ProvenanceMMRV11   `json:"finalized_mmr_proof,omitempty"`
}

func (s *ProvenanceSnapshotV11) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeErr(w, http.StatusMethodNotAllowed, fmt.Errorf("GET required"))
		return
	}
	if len(s.Blocks) == 0 || len(s.Generations) == 0 {
		writeErr(w, http.StatusNotFound, fmt.Errorf("no provenance available"))
		return
	}
	index, err := brainGenerationIndex(r, len(s.Generations))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	generation := s.Generations[index]
	if generation.Generation != index {
		writeErr(w, http.StatusInternalServerError, fmt.Errorf("inconsistent generation index"))
		return
	}
	if index == 0 {
		writeErr(w, http.StatusNotFound, fmt.Errorf("genesis has no winning submission"))
		return
	}
	tip := uint64(len(s.Blocks) - 1)
	height := tip
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if values, ok := query["checkpoint_height"]; ok {
		if len(values) != 1 {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("expected one checkpoint_height"))
			return
		}
		height, err = strconv.ParseUint(values[0], 10, 64)
		if err != nil || strconv.FormatUint(height, 10) != values[0] || height < generation.FinalizedHeight {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid checkpoint_height"))
			return
		}
	}
	if height > tip {
		writeErr(w, http.StatusNotFound, fmt.Errorf("checkpoint above tip"))
		return
	}
	proof, err := s.proof(generation, height)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, proof)
}

func (s *ProvenanceSnapshotV11) proof(g ProvenanceGenerationV11, height uint64) (*ProvenanceV11, error) {
	if g.Epoch == 0 || g.CommitHeight == 0 || g.CommitHeight >= g.RevealHeight || g.RevealHeight > g.FinalizedHeight || g.FinalizedHeight > height {
		return nil, fmt.Errorf("inconsistent provenance heights")
	}
	checkpoint := s.Blocks[height]
	h := checkpoint.Header
	if h.Height != height || checkpoint.Committee == nil || checkpoint.QC == nil || len(checkpoint.Committee.Validators) == 0 || checkpoint.Committee.Hash() != h.ValidatorsHash {
		return nil, fmt.Errorf("missing checkpoint committee or QC")
	}
	hashes := make([]ncrypto.Hash, height)
	for i := range hashes {
		header := s.Blocks[i].Header
		if header.Height != uint64(i) {
			return nil, fmt.Errorf("noncontiguous history")
		}
		hashes[i] = header.Hash()
	}
	if ncrypto.ComputeHistoryMMRRoot(hashes) != h.HistoryRoot {
		return nil, fmt.Errorf("inconsistent checkpoint history root")
	}
	commit, reveal, final := s.Blocks[g.CommitHeight], s.Blocks[g.RevealHeight], s.Blocks[g.FinalizedHeight].Header
	p := &ProvenanceV11{
		Network: s.Network, NetworkID: s.NetworkID, PolicyHash: s.PolicyHash, GenesisHash: hashes[0].Hex(),
		VerificationStatus: "unverified_node_response", CheckpointHeight: height, CheckpointBlockHash: h.Hash().Hex(),
		CheckpointHeaderHex: hex.EncodeToString(h.Encode()), CheckpointQC: buildQCDTO(checkpoint.QC),
		Generation: g.Generation, Epoch: g.Epoch, ArchHash: g.ArchHash, WeightRoot: g.WeightRoot, LossMicroNats: g.LossMicroNats,
		CommitHeaderHex: hex.EncodeToString(commit.Header.Encode()), RevealHeaderHex: hex.EncodeToString(reveal.Header.Encode()),
		FinalizedBlockHeight: final.Height, FinalizedBlockHash: final.Hash().Hex(), FinalizedHeaderHex: hex.EncodeToString(final.Encode()),
	}
	for _, v := range checkpoint.Committee.Validators {
		p.CheckpointValidators = append(p.CheckpointValidators, ValidatorPubEntry{Address: v.Address.String(), PubKeyHex: hex.EncodeToString(v.PubKey), VotingPower: v.VotingPower})
	}
	var err error
	p.CommitTxBase64, p.CommitTxProof, err = commit.transaction(g.CommitIndex)
	if err != nil {
		return nil, err
	}
	p.RevealTxBase64, p.RevealTxProof, err = reveal.transaction(g.RevealIndex)
	if err != nil {
		return nil, err
	}
	for _, item := range []struct {
		height uint64
		dst    **ProvenanceMMRV11
	}{
		{0, &p.GenesisMMRProof}, {g.CommitHeight, &p.CommitMMRProof}, {g.RevealHeight, &p.RevealMMRProof}, {g.FinalizedHeight, &p.FinalizedMMRProof},
	} {
		if item.height == height {
			continue
		}
		path, err := ncrypto.BuildMMRInclusionProof(hashes, item.height)
		if err != nil {
			return nil, err
		}
		*item.dst = &ProvenanceMMRV11{hashStrings(path.PeakSiblings), hashStrings(path.LeftPeaks), hashStrings(path.RightPeaks)}
	}
	return p, nil
}

func hashStrings(hashes []ncrypto.Hash) []string {
	out := make([]string, len(hashes))
	for i, h := range hashes {
		out[i] = h.Hex()
	}
	return out
}

func (b ProvenanceBlockV11) transaction(index int) (string, *ProofMerkle, error) {
	if index < 0 || index >= len(b.Txs) || len(b.Txs) > ledger.MaxBlockTxs || int(b.Header.TxCount) != len(b.Txs) {
		return "", nil, fmt.Errorf("inconsistent transaction index or count")
	}
	leaves := make([]ncrypto.Hash, len(b.Txs))
	for i, tx := range b.Txs {
		if tx == nil {
			return "", nil, fmt.Errorf("missing transaction")
		}
		id, err := tx.WTxID()
		if err != nil {
			return "", nil, err
		}
		leaves[i] = id
	}
	proof := buildMerkleProofDTO(leaves, index)
	if proof == nil || ncrypto.ComputeMerkleRoot(leaves) != b.Header.TxRoot {
		return "", nil, fmt.Errorf("inconsistent transaction root")
	}
	raw, err := p2p.EncodeTx(b.Txs[index])
	if err != nil {
		return "", nil, err
	}
	return base64.StdEncoding.EncodeToString(raw), proof, nil
}
