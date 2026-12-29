package p2p

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

func reveal16(t *testing.T, key *ncrypto.KeyPair, count int, pad int) *ledger.Tx {
	t.Helper()
	brain := testfixtures.NewBigramBrain()
	brain.Name += strings.Repeat("x", pad)
	steps := make([]ncrypto.Hash, count)
	var dense ncrypto.Hash
	for i := range dense {
		dense[i] = 0xff
	}
	for i := range steps {
		steps[i] = dense
	}
	rev, err := protocol.SignRevealV11(key, protocol.DefaultEdgePolicy().Tier.TierID, 1, brain, ncrypto.Hash{}, 0, 0, dense, steps)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := ledger.NewRevealTx(key, rev, ledger.DefaultMinMempoolFeeNoets, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.VerifyTxV11(tx); err != nil {
		t.Fatal(err)
	}
	return tx
}

func committee16(t *testing.T, count int) (*ledger.ValidatorSet, map[ncrypto.Address]*ncrypto.KeyPair) {
	t.Helper()
	vals := make([]ledger.Validator, count)
	keys := make(map[ncrypto.Address]*ncrypto.KeyPair, count)
	for i := range vals {
		key := p2pSecKey(t, fmt.Sprintf("packing-16-%d", i))
		keys[key.Address] = key
		vals[i] = ledger.Validator{Address: key.Address, PubKey: key.PublicKeyBytes(), VotingPower: protocol.NoetsPerNOE}
	}
	vs, err := ledger.NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	return vs, keys
}

func votes16(t *testing.T, vs *ledger.ValidatorSet, keys map[ncrypto.Address]*ncrypto.KeyPair, genesis, hash ncrypto.Hash, height uint64, round uint32, typ ledger.VoteType) []ledger.CommitVote {
	t.Helper()
	votes := make([]ledger.CommitVote, len(vs.Validators))
	for i, v := range vs.Validators {
		vote, err := ledger.SignBFTVote(keys[v.Address], genesis, height, round, typ, hash)
		if err != nil {
			t.Fatal(err)
		}
		votes[i] = vote
	}
	return votes
}

func fullPayload16(t *testing.T, genesis ncrypto.Hash) ledger.BlockBodyV11 {
	t.Helper()
	tokens := make([]uint32, ledger.MaxBlockExamBytes/4)
	for i := range tokens {
		tokens[i] = ^uint32(0)
	}
	exam := &ledger.BlockExamPayload{Name: strings.Repeat("x", 256), CanaryTokens: tokens[:2], FullTokens: tokens[2:]}
	if err := exam.ValidateV11(); err != nil {
		t.Fatal(err)
	}
	body := ledger.BlockBodyV11{ExamPayload: exam}
	for i := range ledger.MaxBlockEvidenceCount {
		key := p2pSecKey(t, fmt.Sprintf("equivocation-16-%d", i))
		a, b := ncrypto.Hash{1}, ncrypto.Hash{2}
		va, err := ledger.SignPrevote(key, genesis, 1, 0, a)
		if err != nil {
			t.Fatal(err)
		}
		vb, err := ledger.SignPrevote(key, genesis, 1, 0, b)
		if err != nil {
			t.Fatal(err)
		}
		body.Evidence = append(body.Evidence, &ledger.EquivocationEvidence{
			GenesisHash: genesis, Height: 1, VoteType: ledger.VoteTypePrevote,
			BlockHashA: a, BlockHashB: b, OffenderPubKey: key.PublicKeyBytes(), VoteA: va, VoteB: vb,
		})
	}
	return body
}

func signedBlock16(t *testing.T, h ledger.BlockHeaderV11, body ledger.BlockBodyV11, key *ncrypto.KeyPair) (*wireBlockV11, ncrypto.Hash) {
	t.Helper()
	h.TxCount = uint32(len(body.Txs))
	var err error
	h.TxRoot, err = ledger.ComputeTxRootV11(body.Txs)
	if err != nil {
		t.Fatal(err)
	}
	h.EvidenceHash = ledger.ComputeEvidenceRootV11(body.Evidence)
	h.LastCommitHash = ledger.ComputeLastCommitHashV11(body.LastCommit)
	var slot *ledger.ExamSlotV11
	if body.ExamPayload != nil {
		slot = &ledger.ExamSlotV11{Epoch: h.Epoch, FutureBlockHash: h.PrevHash}
	}
	if err := ledger.VerifyBodyCommitmentsV11(h, body, slot); err != nil {
		t.Fatal(err)
	}
	sig, err := key.SignDeterministic(ledger.ContextBlock, h.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if err := ncrypto.Verify(key.PublicKeyBytes(), ledger.ContextBlock, h.Encode(), sig); err != nil {
		t.Fatal(err)
	}
	b, err := makeWireBlockV11(h, body, key.PublicKeyBytes(), sig)
	if err != nil {
		t.Fatal(err)
	}
	return b, h.Hash()
}

func TestV11_16_ProposalFrames(t *testing.T) {
	genesis := ncrypto.Hash{7}
	key := p2pSecKey(t, "packing-16-reveal")
	empty, err := ledger.EstimateTxBytesV11(reveal16(t, key, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	remaining := int(ledger.MaxBlockTxBytes - empty)
	full := reveal16(t, key, remaining/32, remaining%32)
	n, err := ledger.CheckBlockTxBytesV11([]*ledger.Tx{full})
	if err != nil || n != ledger.MaxBlockTxBytes {
		t.Fatalf("canonical reveal %d: %v", n, err)
	}
	body := fullPayload16(t, genesis)
	vs, keys := committee16(t, 256)
	for _, pair := range [][2]int{{4, 4}, {4, 64}, {256, 4}, {64, 256}} {
		prevCount, count := pair[0], pair[1]
		t.Run(fmt.Sprintf("%d_to_%d", prevCount, count), func(t *testing.T) {
			prev, err := ledger.NewValidatorSet(vs.Validators[:prevCount])
			if err != nil {
				t.Fatal(err)
			}
			current, err := ledger.NewValidatorSet(vs.Validators[:count])
			if err != nil {
				t.Fatal(err)
			}
			h := ledger.BlockHeaderV11{Height: 2, Epoch: 1, PrevHash: ncrypto.Hash{1}, Round: 1, Proposer: current.Validators[0].Address}
			h.ExamRoot, err = body.ExamPayload.CanonicalExamRootV11(1, h.PrevHash)
			if err != nil {
				t.Fatal(err)
			}
			body.LastCommit = &ledger.QuorumCertificate{Height: 1, BlockHash: h.PrevHash,
				Votes: votes16(t, prev, keys, genesis, h.PrevHash, 1, 0, ledger.VoteTypeCommit)}
			com := &ledger.CommitteeStateV11{Tip: 1, EpochDuration: 10, Validators: current, History: map[uint64]*ledger.ValidatorSet{1: prev}}
			budget, err := newProposalBudgetV11(h, body, com)
			if err != nil || budget.previous != prevCount || budget.current != count {
				t.Fatalf("committee sizes: %d/%d, %v", budget.previous, budget.current, err)
			}
			if err := ledger.ValidateLastCommitV11(h.Height, h.PrevHash, 0, genesis, prev, body.LastCommit); err != nil {
				t.Fatal(err)
			}
			body.Txs = []*ledger.Tx{full}
			b, _ := signedBlock16(t, h, body, keys[h.Proposer])
			oversized, err := b.checkProposal(count)
			if !errors.Is(err, ErrBlockEncodedTooLarge) || budget.fits(body.Evidence, body.Txs) {
				t.Fatal("canonical maximum with dense steps bypassed the independent frame limit")
			}
			// A dense 32-byte step adds 64 gob value bytes and a length byte. Measure the
			// actual envelope, keeping a small allowance for length prefixes.
			body.Txs = nil
			base, _ := signedBlock16(t, h, body, keys[h.Proposer])
			meta := *base.LastCommit
			meta.Votes = nil
			base.LastCommit = &meta
			fixed, err := base.measure()
			if err != nil {
				t.Fatal(err)
			}
			steps := (ProposalBlockLimit(count) - fixed - prevCount*proposalVoteBytes - int(empty) - 1024) / 65
			body.Txs = []*ledger.Tx{reveal16(t, key, steps, 0)}
			if !budget.fits(body.Evidence, body.Txs) {
				t.Fatal("fitting reveal was skipped")
			}
			b, hash := signedBlock16(t, h, body, keys[h.Proposer])
			size, err := b.checkProposal(count)
			if err != nil {
				t.Fatal(err)
			}
			pol := votes16(t, current, keys, genesis, hash, h.Height, 1, ledger.VoteTypePrevote)
			msg, err := b.signProposal(count, keys[h.Proposer], genesis, 2, 1, pol)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ledger.VerifyProposal(current, genesis, h.Height, 2, 1, hash, msg.Proposer, msg.ProposerSig); err != nil {
				t.Fatal(err)
			}
			if err := ledger.VerifyPOLPrevotes(current, genesis, h.Height, 1, hash, msg.POLPrevotes); err != nil {
				t.Fatal(err)
			}
			proposal, err := encodeWireFrame(MsgProposal, msg)
			if err != nil {
				t.Fatal(err)
			}
			b.QC = &ledger.QuorumCertificate{Height: h.Height, Round: 2, BlockHash: hash,
				Votes: votes16(t, current, keys, genesis, hash, h.Height, 2, ledger.VoteTypeCommit)}
			if err := ledger.ValidateLastCommitV11(h.Height+1, hash, h.Round, genesis, current, b.QC); err != nil {
				t.Fatal(err)
			}
			final, err := encodeWireFrame(MsgBlock, b)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("previous=%d current=%d full=%d steps=%d body=%d proposal=%d finalized=%d", prevCount, count, oversized, steps, size, len(proposal)-4, len(final)-4)
		})
	}
}

func TestV11_16_ProposalHistory(t *testing.T) {
	if mode := os.Getenv("NOEGESIS_16_HISTORY"); mode != "" {
		src, _, _, _ := buildLargeValidHistory(t, 1, 1)
		node := NewPeerNode("history", src)
		defer node.Close()
		enable19(t, node)
		if mode == "busy" {
			for _, msg := range []any{HelloMsg{}, GetBlocksMsg{}, BlocksEndMsg{}, PeersMsg{}, ExamBundleMsg{}, BFTVoteMsg{}, ledger.Block{}} {
				if err := writeFrame(io.Discard, MsgHello, msg); err != nil {
					t.Fatal(err)
				}
			}
		}
		key := p2pSecKey(t, "packing-16-history")
		body := ledger.BlockBodyV11{Txs: []*ledger.Tx{reveal16(t, key, 100, 0)}}
		b, _ := signedBlock16(t, ledger.BlockHeaderV11{Height: 1, Proposer: key.Address}, body, key)
		raw, err := encodeWireFrame(MsgProposal, proposalMsgV11{Block: b})
		if err != nil {
			t.Fatal(err)
		}
		size, err := b.checkProposal(4)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("BODY %d FRAME %d %x\n", size, len(raw), ncrypto.DomainHash("packing-16", raw))
		return
	}
	var reference []byte
	for _, mode := range []string{"fresh", "busy"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestV11_16_ProposalHistory$")
		cmd.Env = append(os.Environ(), "NOEGESIS_16_HISTORY="+mode)
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v: %s", mode, err, output)
		}
		if reference != nil && !bytes.Equal(reference, output) {
			t.Fatalf("gob history changed the proposal: %s vs %s", reference, output)
		}
		reference = output
	}
}

func TestV11_16_Assembly(t *testing.T) {
	sched := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	prop := p2pSecKey(t, "assembly-16-proposer")
	val := ledger.BootstrapGenesisValidatorV11{Address: prop.Address, PubKey: prop.PublicKeyBytes(), VotingPower: 200 * protocol.NoetsPerNOE}
	sender := p2pSecKey(t, "assembly-16-sender")
	bond, err := ledger.NewBondingStateV11("devnet", sched, policy, protocol.TestnetSunsetPolicyParams(), []ledger.BootstrapGenesisValidatorV11{val}, map[ncrypto.Address]uint64{sender.Address: 500 * protocol.NoetsPerNOE})
	if err != nil {
		t.Fatal(err)
	}
	com, err := ledger.NewCommitteeStateV11(bond)
	if err != nil {
		t.Fatal(err)
	}
	genesis := ncrypto.Hash{4}
	oversized := reveal16(t, sender, 260000, 0)
	var prev ncrypto.Hash
	var lc *ledger.QuorumCertificate
	for height := uint64(1); height <= 3; height++ {
		tx, err := ledger.NewTransferTx(sender, prop.Address, protocol.NoetsPerNOE, 1000, height-1)
		if err != nil {
			t.Fatal(err)
		}
		h := ledger.BlockHeaderV11{Height: height, PrevHash: prev, Proposer: prop.Address}
		budget, err := newProposalBudgetV11(h, ledger.BlockBodyV11{LastCommit: lc}, com)
		if err != nil {
			t.Fatal(err)
		}
		if budget.fits(nil, []*ledger.Tx{oversized}) {
			t.Fatal("oversized candidate fits")
		}
		body, _ := budget.assemble(bond, com, nil, []*ledger.Tx{oversized, tx})
		if !slices.Equal(body.Txs, []*ledger.Tx{tx}) || com.Tip != height-1 {
			t.Fatal("assembly stopped at an oversized candidate or mutated the parent")
		}
		vs, ok := com.ValidatorSetAtHeight(height)
		if !ok {
			t.Fatal("missing active committee")
		}
		if err := ledger.ValidateLastCommitV11(height, prev, 0, genesis, vs, lc); err != nil {
			t.Fatal(err)
		}
		if _, err := ledger.ExecuteBlockV11(bond, com, height, prop.Address, lc, nil, body.Txs); err != nil {
			t.Fatal(err)
		}
		h.StateRoot = ledger.ComputeStateRootV11(ledger.StateRootInputV11{Bonding: bond, Committee: com})
		b, hash := signedBlock16(t, h, body, prop)
		msg, err := b.signProposal(1, prop, genesis, 0, -1, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ledger.VerifyProposal(vs, genesis, height, 0, -1, hash, prop.Address, msg.ProposerSig); err != nil {
			t.Fatal(err)
		}
		for _, step := range []ledger.VoteType{ledger.VoteTypePrevote, ledger.VoteTypeCommit} {
			vote, err := b.signVote(1, prop, genesis, 0, step)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ledger.VerifyBFTVote(vs, genesis, height, 0, step, hash, vote); err != nil {
				t.Fatal(err)
			}
			if step == ledger.VoteTypeCommit {
				lc, err = ledger.NewLastCommitV11(height, 0, hash, []ledger.CommitVote{vote})
				if err != nil {
					t.Fatal(err)
				}
			}
		}
		b.QC = lc
		if _, err := encodeWireFrame(MsgBlock, b); err != nil {
			t.Fatal(err)
		}
		prev = hash
	}
}

func TestV11_16_VotingGate(t *testing.T) {
	key := p2pSecKey(t, "packing-16-gate")
	genesis := ncrypto.Hash{3}
	h := ledger.BlockHeaderV11{Height: 1, Proposer: key.Address}
	b, _ := signedBlock16(t, h, ledger.BlockBodyV11{}, key)
	// Isolate the exact wire boundary from the signature verifier. The
	// signed, semantically checked cases are in ProposalFrames.
	limit := ProposalBlockLimit(4)
	b.ProposerSig = make([]byte, limit)
	n, err := b.measure()
	if err != nil {
		t.Fatal(err)
	}
	b.ProposerSig = b.ProposerSig[:limit-(n-limit)]
	if size, err := b.checkProposal(4); err != nil || size != limit {
		t.Fatalf("exact limit: %d, %v", size, err)
	}
	b.ProposerSig = b.ProposerSig[:len(b.ProposerSig)+1]
	for _, validRound := range []int64{-1, 0} {
		msg, err := b.signProposal(4, key, genesis, 1, validRound, nil)
		if !errors.Is(err, ErrBlockEncodedTooLarge) || msg.ProposerSig != nil {
			t.Fatalf("proposal validRound %d: %v", validRound, err)
		}
	}
	for _, step := range []ledger.VoteType{ledger.VoteTypePrevote, ledger.VoteTypeCommit} {
		vote, err := b.signVote(4, key, genesis, 0, step)
		if !errors.Is(err, ErrBlockEncodedTooLarge) || vote.Signature != nil {
			t.Fatalf("vote %d: %v", step, err)
		}
	}
	// Sync uses the ordinary frame limit even for a block a new
	// proposer would be forbidden to produce.
	b.QC = &ledger.QuorumCertificate{Height: 1, BlockHash: h.Hash()}
	raw, err := encodeWireFrame(MsgBlock, b)
	if err != nil || len(raw)-4 > MaxFrameBytes {
		t.Fatalf("final frame: %d, %v", len(raw), err)
	}
}
