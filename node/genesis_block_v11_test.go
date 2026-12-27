package node

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

func genesisFixture15c(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "spec", "testdata", "spec003_v11_genesis_golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func assemble15c(t *testing.T, raw []byte) *GenesisBlockV11 {
	t.Helper()
	g, err := AssembleGenesisBlockV11(raw, protocol.InterimDevnetDesktopPolicy(), protocol.TestnetSunsetPolicyParams())
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestV11_15c_GenesisGolden(t *testing.T) {
	g := assemble15c(t, genesisFixture15c(t))
	h := g.Header
	if got := h.StateRoot.Hex(); got != "e5fe778686a659e89df034dfe0d3bf1bbf3271fd703966294a0ae5e53e4a5428" {
		t.Fatalf("StateRoot_v1 = %s", got)
	}
	if got := h.Hash().Hex(); got != "b61f33b68d1975968ab2736ebf2727f0ebce018face3be4b22ecee7b08d9d3a3" {
		t.Fatalf("GenesisHash = %s", got)
	}
	if got := g.State.GenesisDocHash.Hex(); got != "9095f52a2b81c42cd0a66f33061e92973699fe31147e5a53ee778631379f039e" {
		t.Fatalf("GenesisDocHash = %s", got)
	}
	raw := h.Encode()
	if len(raw) != 380 || fmt.Sprintf("%x", sha256.Sum256(raw)) != "c222bb4a4ec5a42ad1e6acd18395dbb585d8b38c6b891354f258175b3cf8456a" {
		t.Fatalf("canonical header: length %d, SHA-256 %x", len(raw), sha256.Sum256(raw))
	}
	decoded, err := ledger.DecodeBlockHeaderV11(raw)
	if err != nil || decoded != h {
		t.Fatalf("decode genesis: %v, match %t", err, decoded == h)
	}
	if err := g.VerifyCandidate(decoded, ledger.BlockBodyV11{}); err != nil {
		t.Fatal(err)
	}
	bond, com := g.State.Bonding, g.State.Committee
	if bond.Ledger.TotalGenesis() != 0 || bond.Ledger.TotalMinted() != 0 || bond.Ledger.TotalBurned() != 0 ||
		com.Tip != 0 || len(com.History) != 0 || len(com.Validators.Validators) != 2 ||
		com.Validators.TotalPower != 35_000_000_000 || com.Validators.Hash() != h.ValidatorsHash ||
		com.NextValidators.Hash() != h.NextValidatorsHash || h.ValidatorsHash != h.NextValidatorsHash {
		t.Fatal("unexpected initial supply or committee")
	}
}

func TestV11_15c_RejectForgedGenesis(t *testing.T) {
	raw := genesisFixture15c(t)
	policy, sunset := protocol.InterimDevnetDesktopPolicy(), protocol.TestnetSunsetPolicyParams()
	spec, err := VerifyGenesisFileV11(raw, policy, sunset)
	if err != nil {
		t.Fatal(err)
	}
	badSig := *spec
	badSig.GenesisCommittee = append([]GenesisValidatorTx(nil), spec.GenesisCommittee...)
	badSig.GenesisCommittee[0].GentxSigHex = flipFirstHexByte(badSig.GenesisCommittee[0].GentxSigHex)
	if g, err := AssembleGenesisBlockV11(v11RecomputeDocHashAndEncode(t, &badSig), policy, sunset); g != nil || !errors.Is(err, ErrGenesisGentxSigInvalidV11) {
		t.Fatalf("invalid gentx: got %v, %v", g, err)
	}
	forged := assemble15c(t, raw).Header
	forged.StateRoot[0] ^= 1
	for _, tc := range []struct {
		name   string
		mutate func(*GenesisFileSpecV11)
	}{
		{"state", func(s *GenesisFileSpecV11) { s.GenesisStateRoot = forged.StateRoot.Hex() }},
		{"hash", func(s *GenesisFileSpecV11) { s.GenesisHash = flipFirstHexByte(s.GenesisHash) }},
		{"consistent forged pair", func(s *GenesisFileSpecV11) {
			s.GenesisStateRoot = forged.StateRoot.Hex()
			s.GenesisHash = forged.Hash().Hex()
		}},
		{"changed document with fresh doc hash", func(s *GenesisFileSpecV11) {
			s.BaselineWeightRoot = flipFirstHexByte(s.BaselineWeightRoot)
			v11RecomputeDocHashAndEncode(t, s)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := *spec
			tc.mutate(&changed)
			encoded, err := CanonicalJSONV11(&changed)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := VerifyGenesisFileV11(encoded, policy, sunset); got != nil || !errors.Is(err, ErrGenesisDerivedMismatchV11) {
				t.Fatalf("file verification returned %v, %v", got, err)
			}
			if got, err := AssembleGenesisBlockV11(encoded, policy, sunset); got != nil || !errors.Is(err, ErrGenesisDerivedMismatchV11) {
				t.Fatalf("assembly returned %v, %v", got, err)
			}
		})
	}
}

func TestV11_22_EmptyDevnetGenesis(t *testing.T) {
	for _, zeroPremine := range []bool{false, true} {
		t.Run(fmt.Sprintf("zero_premine_%t", zeroPremine), func(t *testing.T) {
			p := v11TestGenesisParams{
				network: NetworkDevnet, networkID: "noegesis-devnet-1", externalAnchor: testSoloAnchorV11, genesisTimeUnix: 1700000000,
				policy: protocol.InterimDevnetDesktopPolicy(), sunset: protocol.TestnetSunsetPolicyParams(),
				zeroPremine: zeroPremine,
			}
			var raw []byte
			if zeroPremine {
				_, raw = v11BuildTestGenesis(t, p)
			} else {
				var err error
				raw, err = BuildNetworkGenesisV11(p.network, p.externalAnchor, p.genesisTimeUnix, nil)
				if err != nil {
					t.Fatal(err)
				}
			}
			spec, err := VerifyNetworkGenesisV11(raw, p.networkID)
			if err != nil {
				t.Fatal(err)
			}
			g, err := AssembleGenesisBlockV11(raw, p.policy, p.sunset)
			if err != nil {
				t.Fatal(err)
			}
			h := g.Header
			if h.ValidatorsHash != (ncrypto.Hash{}) || h.NextValidatorsHash != (ncrypto.Hash{}) ||
				h.HistoryRoot != ncrypto.MMREmptyRoot() || h.LastCommitHash != ledger.EmptyLastCommitHashV11() ||
				g.State.Committee.Validators != nil || g.State.Committee.NextValidators != nil {
				t.Fatal("unexpected non-BFT genesis commitments")
			}
			bond := g.State.Bonding
			// Independent Python SHA-256 vectors over the canonical document,
			// sorted account records, empty staking sections and 380-byte header.
			wantSupply := uint64(5000 * protocol.NoetsPerNOE)
			wantRoot := "fe088b7791bb426f042cbc7cb27567aa8bf76627c523421e65635c69b536dd4a"
			wantHash := "bb499c29b63fce0246311d2f3267317ca1b2e8db8b7d48ff843bbb371ba7a4f3"
			if zeroPremine {
				wantSupply = 0
				wantRoot = "0044ac37c5c2600efe0a2fea9663b09e0f07b33be1bcdf7eacd2f9cae68a32f4"
				wantHash = "b00be13c4a6b747ca8832c5dbd5f224ba4f055df1ceb2ba1d5043d6ef41c9d15"
			}
			if h.StateRoot.Hex() != wantRoot || h.Hash().Hex() != wantHash {
				t.Fatalf("unexpected solo genesis: state=%s hash=%s", h.StateRoot.Hex(), h.Hash().Hex())
			}
			if bond.Ledger.TotalGenesis() != wantSupply || bond.InitialBootstrapWeight != 0 {
				t.Fatal("unexpected genesis supply or bootstrap weight")
			}
			if err := bond.CheckDualConservation(); err != nil {
				t.Fatal(err)
			}
			if _, err := ledger.NewCommitteeStateV11(bond); !errors.Is(err, ledger.ErrEmptyValidatorSet) {
				t.Fatalf("empty committee admitted to BFT: %v", err)
			}
			if err := g.VerifyCandidate(h, ledger.BlockBodyV11{}); err != nil {
				t.Fatal(err)
			}
			for _, mutate := range []func(*ledger.BlockHeaderV11){
				func(h *ledger.BlockHeaderV11) { h.ValidatorsHash = h.StateRoot },
				func(h *ledger.BlockHeaderV11) { h.NextValidatorsHash = h.StateRoot },
				func(h *ledger.BlockHeaderV11) { h.HistoryRoot = h.StateRoot },
			} {
				forged := h
				mutate(&forged)
				if err := g.VerifyCandidate(forged, ledger.BlockBodyV11{}); !errors.Is(err, ledger.ErrChainCommitmentMismatch) {
					t.Fatalf("accepted forged non-BFT header: %v", err)
				}
			}
			for _, mutate := range []func(*GenesisFileSpecV11){
				func(s *GenesisFileSpecV11) { s.GenesisStateRoot = flipFirstHexByte(s.GenesisStateRoot) },
				func(s *GenesisFileSpecV11) { s.GenesisHash = flipFirstHexByte(s.GenesisHash) },
			} {
				forged := *spec
				mutate(&forged)
				data, err := CanonicalJSONV11(&forged)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := VerifyNetworkGenesisV11(data, p.networkID); !errors.Is(err, ErrGenesisDerivedMismatchV11) {
					t.Fatalf("accepted forged genesis document: %v", err)
				}
			}
		})
	}
}

func TestV11_15c_RejectCandidate(t *testing.T) {
	g := assemble15c(t, genesisFixture15c(t))
	for _, tc := range []struct {
		name   string
		mutate func(*ledger.BlockHeaderV11)
	}{
		{"height", func(h *ledger.BlockHeaderV11) { h.Height++ }},
		{"previous", func(h *ledger.BlockHeaderV11) { h.PrevHash[0]++ }},
		{"epoch", func(h *ledger.BlockHeaderV11) { h.Epoch++ }},
		{"timestamp", func(h *ledger.BlockHeaderV11) { h.TimestampUnix++ }},
		{"tx root", func(h *ledger.BlockHeaderV11) { h.TxRoot[0]++ }},
		{"tx count", func(h *ledger.BlockHeaderV11) { h.TxCount++ }},
		{"evidence", func(h *ledger.BlockHeaderV11) { h.EvidenceHash[0]++ }},
		{"last commit", func(h *ledger.BlockHeaderV11) { h.LastCommitHash[0]++ }},
		{"state", func(h *ledger.BlockHeaderV11) { h.StateRoot[0]++ }},
		{"history", func(h *ledger.BlockHeaderV11) { h.HistoryRoot[0]++ }},
		{"validators", func(h *ledger.BlockHeaderV11) { h.ValidatorsHash[0]++ }},
		{"next validators", func(h *ledger.BlockHeaderV11) { h.NextValidatorsHash[0]++ }},
		{"architecture", func(h *ledger.BlockHeaderV11) { h.BaselineArchHash[0]++ }},
		{"weights", func(h *ledger.BlockHeaderV11) { h.BaselineWeightRoot[0]++ }},
		{"proposer", func(h *ledger.BlockHeaderV11) { h.Proposer[0]++ }},
		{"exam", func(h *ledger.BlockHeaderV11) { h.ExamRoot[0]++ }},
		{"round", func(h *ledger.BlockHeaderV11) { h.Round++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := g.Header
			tc.mutate(&h)
			if err := g.VerifyCandidate(h, ledger.BlockBodyV11{}); !errors.Is(err, ledger.ErrInvalidBlock) {
				t.Fatalf("candidate error = %v", err)
			}
		})
	}
	for _, body := range []ledger.BlockBodyV11{
		{Txs: []*ledger.Tx{nil}}, {Evidence: []*ledger.EquivocationEvidence{nil}},
		{LastCommit: &ledger.QuorumCertificate{}}, {ExamPayload: &ledger.BlockExamPayload{}},
	} {
		if err := g.VerifyCandidate(g.Header, body); !errors.Is(err, ledger.ErrBodyCommitmentMismatch) {
			t.Fatalf("body error = %v", err)
		}
	}
	if err := g.VerifyCandidate(g.Header, ledger.BlockBodyV11{}); err != nil {
		t.Fatal(err)
	}
	if ledger.ComputeStateRootV11(g.State) != g.Header.StateRoot || g.State.Committee.Tip != 0 || len(g.State.Committee.History) != 0 {
		t.Fatal("rejected candidates changed the initial state")
	}
}

// replayRecord15c is a test fixture, not a node persistence format. Reopening
// the files must recreate every state transition without a cached committee.
type replayRecord15c struct {
	Header     []byte
	LastCommit *ledger.QuorumCertificate
}

func signedCommit15c(t *testing.T, genesis ncrypto.Hash, prev ledger.BlockHeaderV11) *ledger.QuorumCertificate {
	t.Helper()
	var votes []ledger.CommitVote
	for i := 0; i < 2; i++ {
		seed := sha256.Sum256([]byte(fmt.Sprintf("noegesis/v11/spec-golden-validator-%d", i)))
		key, err := ncrypto.KeyPairFromSeed(seed)
		if err != nil {
			t.Fatal(err)
		}
		vote, err := ledger.SignPrecommit(key, genesis, prev.Height, prev.Round, prev.Hash())
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, vote)
	}
	lc, err := ledger.NewLastCommitV11(prev.Height, prev.Round, prev.Hash(), votes)
	if err != nil {
		t.Fatal(err)
	}
	return lc
}

func writeReplay15c(t *testing.T, dir string) {
	t.Helper()
	raw := genesisFixture15c(t)
	g := assemble15c(t, raw)
	prev := g.Header
	history := ncrypto.NewHistoryMMR()
	records := []replayRecord15c{{Header: prev.Encode()}}
	for height := uint64(1); height <= 3; height++ {
		if err := history.Append(prev.Hash()); err != nil {
			t.Fatal(err)
		}
		com := g.State.Committee
		proposer, err := com.Validators.ProposerForRound(height, 0, g.Header.Hash())
		if err != nil {
			t.Fatal(err)
		}
		var lc *ledger.QuorumCertificate
		if height >= 2 {
			lc = signedCommit15c(t, g.Header.Hash(), prev)
		}
		h := ledger.BlockHeaderV11{
			Height: height, Epoch: 1, PrevHash: prev.Hash(), TimestampUnix: prev.TimestampUnix + 10,
			TxRoot: g.Header.TxRoot, EvidenceHash: g.Header.EvidenceHash,
			LastCommitHash: ledger.ComputeLastCommitHashV11(lc), HistoryRoot: history.Root(),
			ValidatorsHash: com.Validators.Hash(), NextValidatorsHash: com.NextValidators.Hash(),
			BaselineArchHash: g.Header.BaselineArchHash, BaselineWeightRoot: g.Header.BaselineWeightRoot,
			Proposer: proposer.Address,
		}
		if _, err := ledger.ExecuteBlockV11(g.State.Bonding, com, height, h.Proposer, lc, nil, nil); err != nil {
			t.Fatal(err)
		}
		h.StateRoot = ledger.ComputeStateRootV11(g.State)
		records = append(records, replayRecord15c{Header: h.Encode(), LastCommit: lc})
		prev = h
	}
	data, err := json.Marshal(records)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "genesis.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "history.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func replay15c(t *testing.T, dir string) ([]ledger.BlockHeaderV11, error) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "genesis.json"))
	if err != nil {
		t.Fatal(err)
	}
	g := assemble15c(t, raw)
	data, err := os.ReadFile(filepath.Join(dir, "history.json"))
	if err != nil {
		t.Fatal(err)
	}
	var records []replayRecord15c
	if err := json.Unmarshal(data, &records); err != nil {
		t.Fatal(err)
	}
	history := ncrypto.NewHistoryMMR()
	var headers []ledger.BlockHeaderV11
	for i, record := range records {
		h, err := ledger.DecodeBlockHeaderV11(record.Header)
		if err != nil {
			return nil, err
		}
		body := ledger.BlockBodyV11{LastCommit: record.LastCommit}
		if i == 0 {
			if err := g.VerifyCandidate(h, body); err != nil {
				return nil, err
			}
		} else {
			com := g.State.Committee
			if err := ledger.VerifyBodyCommitmentsV11(h, body, nil); err != nil {
				return nil, err
			}
			if err := ledger.VerifyChainCommitmentsV11(h, history, com); err != nil {
				return nil, err
			}
			prev := headers[i-1]
			vPrev, _ := com.ValidatorSetAtHeight(prev.Height) // nil at H=1, as required.
			if err := ledger.ValidateLastCommitForHeaderV11(h, prev, g.Header.Hash(), vPrev, record.LastCommit); err != nil {
				return nil, err
			}
			proposer, err := com.Validators.ProposerForRound(h.Height, h.Round, g.Header.Hash())
			if err != nil || proposer.Address != h.Proposer {
				return nil, fmt.Errorf("height %d: wrong proposer", h.Height)
			}
			if _, err := ledger.ExecuteBlockV11(g.State.Bonding, com, h.Height, h.Proposer, record.LastCommit, nil, nil); err != nil {
				return nil, err
			}
			if ledger.ComputeStateRootV11(g.State) != h.StateRoot {
				return nil, fmt.Errorf("height %d: %w: state root mismatch", h.Height, ledger.ErrChainCommitmentMismatch)
			}
		}
		if err := history.Append(h.Hash()); err != nil {
			return nil, err
		}
		headers = append(headers, h)
	}
	return headers, nil
}

func TestV11_15c_CrossPlatformGenesisReplay(t *testing.T) {
	dir := t.TempDir()
	writeReplay15c(t, dir)
	headers, err := replay15c(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	// All five replay runners check the same per-height roots and hashes.
	want := []struct{ state, block string }{
		{"e5fe778686a659e89df034dfe0d3bf1bbf3271fd703966294a0ae5e53e4a5428", "b61f33b68d1975968ab2736ebf2727f0ebce018face3be4b22ecee7b08d9d3a3"},
		{"2a08bc0907b7031fe4dcf35f2acf92bdb03c53d94ea30f19f141b6ca668245e8", "4ba928ee28e9c034d690d7d5753b8e315b836206e4021d7430a50388062395b6"},
		{"d4466eafc3462442d4f20da55b358e498ab09c1886c9a4e2d80d3b03cc88d2d4", "c496fee97a1ac021d37beae5cddaef416d89debf4b5ead123ad8ac65fa88f78e"},
		{"51c8ca7984197bbb4d37b29ca527d9f6858ad4ad952a0acbcc132a39bf343886", "adaa16b39b3cf3c2e6cf8398d67aaf5c89877888144bfa4c7d52ee708f9e4977"},
	}
	if len(headers) != len(want) {
		t.Fatalf("replayed %d headers, want %d", len(headers), len(want))
	}
	for i, h := range headers {
		t.Logf("height %d: state %s block %s", h.Height, h.StateRoot.Hex(), h.Hash().Hex())
		if h.Height != uint64(i) || h.StateRoot.Hex() != want[i].state || h.Hash().Hex() != want[i].block {
			t.Fatalf("replay diverged at height %d", i)
		}
	}
}

func TestV11_15c_RejectCorruptedRestart(t *testing.T) {
	dir := t.TempDir()
	writeReplay15c(t, dir)
	path := filepath.Join(dir, "history.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		index  int
		mutate func(*ledger.BlockHeaderV11, *ledger.QuorumCertificate)
	}{
		{"genesis", 0, func(h *ledger.BlockHeaderV11, _ *ledger.QuorumCertificate) { h.TimestampUnix++ }},
		{"link", 1, func(h *ledger.BlockHeaderV11, _ *ledger.QuorumCertificate) { h.PrevHash[0]++ }},
		{"history", 2, func(h *ledger.BlockHeaderV11, _ *ledger.QuorumCertificate) { h.HistoryRoot[0]++ }},
		{"state", 3, func(h *ledger.BlockHeaderV11, _ *ledger.QuorumCertificate) { h.StateRoot[0]++ }},
		{"forged vote with matching commitment", 3, func(h *ledger.BlockHeaderV11, lc *ledger.QuorumCertificate) {
			lc.Votes[0].Signature[0] ^= 1
			h.LastCommitHash = ledger.ComputeLastCommitHashV11(lc)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var records []replayRecord15c
			if err := json.Unmarshal(data, &records); err != nil {
				t.Fatal(err)
			}
			h, err := ledger.DecodeBlockHeaderV11(records[tc.index].Header)
			if err != nil {
				t.Fatal(err)
			}
			tc.mutate(&h, records[tc.index].LastCommit)
			records[tc.index].Header = h.Encode()
			changed, err := json.Marshal(records)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, changed, 0600); err != nil {
				t.Fatal(err)
			}
			if got, err := replay15c(t, dir); err == nil || got != nil {
				t.Fatalf("corrupted history accepted: %v, %v", got, err)
			}
		})
	}
}
