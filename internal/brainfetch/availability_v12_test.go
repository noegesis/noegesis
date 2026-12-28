package brainfetch

import (
	"encoding/binary"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/node"
	"github.com/noegesis/noegesis/protocol"
)

type epochFixtureV12 struct {
	validator *ncrypto.KeyPair
	committee *ledger.CommitteeStateV11
	original  *evalvm.Brain
	source    *fixture
	key       ncrypto.Hash
	tx        *ledger.ManifestRevealTxV12
	state     *ledger.AvailabilityStateV12
	policy    ledger.ManifestPolicyV12
}

func newEpochFixtureV12(t *testing.T) epochFixtureV12 {
	t.Helper()
	validator, err := ncrypto.KeyPairFromSeed([ncrypto.SeedSize]byte{6, 1})
	if err != nil {
		t.Fatal(err)
	}
	miner, err := ncrypto.KeyPairFromSeed([ncrypto.SeedSize]byte{6, 2})
	if err != nil {
		t.Fatal(err)
	}
	schedule := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(schedule.ToPhaseDurations())
	sunset := protocol.TestnetSunsetPolicyParams()
	vals := []ledger.BootstrapGenesisValidatorV11{{Address: validator.Address, PubKey: validator.PublicKeyBytes(), VotingPower: 200 * protocol.NoetsPerNOE}}
	bond, err := ledger.NewBondingStateV11("testnet", schedule, policy, sunset, vals, nil)
	if err != nil {
		t.Fatal(err)
	}
	com, err := ledger.NewCommitteeStateV11(bond)
	if err != nil {
		t.Fatal(err)
	}
	bond.Ledger.Mint(miner.Address, policy.MinBondNoets+500)
	base := testfixtures.NewGenesisUniformBrain()
	epoch, err := protocol.NewEpochEngineV11(1, policy, bond.Ledger, base)
	if err != nil {
		t.Fatal(err)
	}
	original := testfixtures.NewBigramBrain()
	source := newFixture(original.Weights.Tensors...)
	m := &ledger.BrainManifestV1{TierID: policy.Tier.TierID, Name: original.Name, Program: original.Program.Encode(), NumTensors: source.m.NumTensors, TotalPayloadBytes: source.m.TotalPayloadBytes, TotalChunks: source.m.TotalChunks, WeightRoot: source.m.WeightRoot}
	claim := protocol.RevealSubmission{Tier: m.TierID, Epoch: 1, Nonce: [32]byte{7}}
	commitment := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{MinerAddr: miner.Address, Epoch: 1, Tier: m.TierID, Nonce: claim.Nonce, WeightRoot: m.WeightRoot, ArchHash: original.ArchHash()})
	signed, err := ncrypto.SignCommitment(miner, m.TierID, 1, policy.MinBondNoets, commitment)
	if err != nil {
		t.Fatal(err)
	}
	if err = epoch.SubmitCommitment(signed); err != nil {
		t.Fatal(err)
	}
	exam := &ledger.BlockExamPayload{Name: "D6", CanaryTokens: []uint32{0, 1, 2, 3, 0}, FullTokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3, 0}}
	if err = epoch.FinalizeFutureRealityV11(ncrypto.Hash{1}, exam.CanaryExam(), exam.FullExam()); err != nil {
		t.Fatal(err)
	}
	can, err := evalvm.EvaluateV11(original, exam.CanaryExam(), policy.Tier)
	if err != nil {
		t.Fatal(err)
	}
	full, err := evalvm.EvaluateV11(original, exam.FullExam(), policy.Tier)
	if err != nil {
		t.Fatal(err)
	}
	claim.ClaimedCanaryLoss, claim.ClaimedFullLoss, claim.ClaimedTraceRoot = can.LossInt64, full.LossInt64, full.TraceRoot
	tx, err := ledger.SignManifestRevealV12(miner, m, claim, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	id := ledger.CandidateKeyV12(1, miner.Address, ncrypto.DomainHash("noegesis/v1/brain-manifest", tx.Manifest))
	state := ledger.StateRootInputV11{Bonding: bond, Committee: com, BaselineArchHash: base.ArchHash(), BaselineWeightRoot: base.WeightRoot()}
	limits := ledger.ManifestPolicyV12{TierID: m.TierID, MaxWeightBytes: 65536, MaxRegisterBytes: 65536, MaxProgramOps: 100, MaxCandidatesPerEpoch: 16, MaxEpochWeightBytes: 1 << 20, AvailabilityFeeNoetsPerMiB: 1}
	window := ledger.AvailabilityWindowV12{Exam: 5, Reveal: 6, Avail: 8, Canary: 10, Final: 12, MinAvailability: 2, MinCanary: 2, MinChallenge: 2}
	s, err := ledger.NewAvailabilityV12(state, epoch, limits, window, 5)
	if err != nil {
		t.Fatal(err)
	}
	return epochFixtureV12{validator, com, original, source, id, tx, s, limits}
}

// Real D3 storage and D4 response verification feed the inactive D5/D6
// transition. Only the source is a fixture. No network activation is needed.
func TestD6DownloadedCandidateThroughSettlement(t *testing.T) {
	f := newEpochFixtureV12(t)
	validator, com, original, source, id, tx, s := f.validator, f.committee, f.original, f.source, f.key, f.tx, f.state
	m, err := ledger.DecodeBrainManifestV1(tx.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	store, err := node.OpenBrainChunkStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var job *node.DistributionEvaluationV12
	var inputs map[ncrypto.Hash]*evalvm.Brain
	for h := uint64(6); h <= 12; h++ {
		b := ledger.DistributionBlockV12{Height: h, Timestamp: int64(h), Proposer: validator.Address}
		var committee *ledger.CommitteeStateV11
		var result *ledger.PreparedEvaluationV12
		switch h {
		case 6:
			com.Tip = 5
			committee = com
			b.Reveals = []*ledger.ManifestRevealTxV12{tx}
		case 7:
			before := s.StateRoot()
			table, err := Fetch(t.Context(), source.m, store, []Peer{{Source: source}}, Config{})
			if err != nil {
				t.Fatal(err)
			}
			local := &evalvm.Brain{Name: m.Name, Program: original.Program.Clone(), Weights: &evalvm.Weights{}}
			for _, entry := range table {
				tensor := evalvm.WeightTensor{Rows: entry.Rows, Cols: entry.Cols, Format: entry.Format}
				for i := uint64(0); i < entry.count(); i++ {
					chunk, err := store.Get(m.WeightRoot, entry.Index, i)
					if err != nil {
						t.Fatal(err)
					}
					for j := 0; j < len(chunk); j += 4 {
						tensor.Values = append(tensor.Values, int32(binary.LittleEndian.Uint32(chunk[j:])))
					}
				}
				local.Weights.Tensors = append(local.Weights.Tensors, tensor)
			}
			inputs = map[ncrypto.Hash]*evalvm.Brain{id: local}
			vote, err := s.SignAttestation(validator, []ncrypto.Hash{id}, inputs, 0)
			if err != nil {
				t.Fatal(err)
			}
			if before != s.StateRoot() {
				t.Fatal("local data mutated consensus")
			}
			b.Attestations = []*ledger.AttestationTxV12{vote}
		case 10, 12:
			<-job.Done()
			result, err = job.Result()
			if err != nil {
				t.Fatal(err)
			}
			if again, err := job.Result(); err != nil || again != result {
				t.Fatal("not repeatable")
			}
		}
		s, err = s.ApplyBlock(b, committee, result)
		if err != nil {
			t.Fatal(h, err)
		}
		if h == 8 || h == 10 {
			if !s.Eligible(id) {
				t.Fatal("not eligible")
			}
			job = node.StartDistributionEvaluationV12(s, inputs)
			inputs = nil
		}
	}
	if s.Settlement() == nil || s.Settlement().Epoch != 1 || s.Eligible(id) {
		t.Fatal("settlement not consumed")
	}
}
