package node

import (
	"errors"
	"strings"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
)

// Exercise each public producer with the same signed workload. Use both
// reveal heights before screening, so this tests packing independently of VM work.
func TestR17LocalProducersDrainLargeReveals(t *testing.T) {
	for _, mode := range []string{"ProduceBlocks", "ProduceAndBroadcast", "final-assertion", "admission"} {
		t.Run(mode, func(t *testing.T) {
			n, err := NewDevnetNode()
			if err != nil {
				t.Fatal(err)
			}
			defer n.Close()
			sched := ledger.DefaultTestnetSchedule()
			pol := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
			users := make([]*ncrypto.KeyPair, 5)
			balances := map[ncrypto.Address]uint64{}
			for i := range users {
				users[i], err = ncrypto.KeyPairFromSeed(ncrypto.DomainHash("packing-test", []byte{byte(i)}))
				if err != nil {
					t.Fatal(err)
				}
				balances[users[i].Address] = 5000 * protocol.NoetsPerNOE
			}
			proposer := users[4]
			c, err := ledger.NewChain(sched, pol, proposer, balances, testfixtures.NewGenesisUniformBrain())
			if err != nil {
				t.Fatal(err)
			}
			n.Chain = c
			n.Proposer = proposer
			var peer *p2p.PeerNode
			if mode == "ProduceAndBroadcast" {
				peer = p2p.NewPeerNode("drain", c)
				defer peer.Close()
				peer.BuildExamPayload = func(uint64, int64, ncrypto.Hash) (*ledger.BlockExamPayload, error) {
					return &ledger.BlockExamPayload{Name: "test", CanaryTokens: []uint32{1, 2, 3}, FullTokens: []uint32{1, 2, 3, 1}}, nil
				}
			} else if mode != "final-assertion" {
				// Leave packing disabled only in the assertion test, forcing an
				// oversized prepared block through the real final producer guard.
				c.InstallPackingPolicy(p2p.WirePackingPolicy{})
			}
			produce := func() (*ledger.Block, error) {
				if peer != nil {
					return peer.ProduceAndBroadcast(proposer, 1770000001+int64(c.Height()))
				}
				blocks, err := n.ProduceBlocks(1)
				if err != nil {
					return nil, err
				}
				return blocks[0], nil
			}
			submit := func(tx *ledger.Tx, err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
				if err := c.SubmitTx(tx); err != nil {
					t.Fatal(err)
				}
			}
			brain := testfixtures.NewBigramBrain()
			brain.Program.StateRegs = make([]uint16, (4<<20-4096)/2)
			if mode == "admission" {
				brain.Program.StateRegs = make([]uint16, p2p.MaxFrameBytes/2)
			}
			nonce := ncrypto.DomainHash("packing-test", []byte("nonce"))
			tier := pol.Tier.TierID
			const fee = ledger.DefaultMinMempoolFeeNoets
			for _, kp := range users[:4] {
				com := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{MinerAddr: kp.Address, Tier: tier, Epoch: 1, ArchHash: brain.ArchHash(), WeightRoot: brain.WeightRoot(), Nonce: nonce})
				sc, err := ncrypto.SignCommitment(kp, tier, 1, pol.MinBondNoets, com)
				if err != nil {
					t.Fatal(err)
				}
				submit(ledger.NewCommitTx(kp, sc, fee, 0))
			}
			for i := 0; i < 5; i++ {
				if _, err := produce(); err != nil {
					t.Fatal(err)
				}
			}
			for _, kp := range users[:4] {
				rev, err := protocol.SignReveal(kp, tier, 1, brain, nonce, 0, 0, ncrypto.Hash{}, nil)
				if err != nil {
					t.Fatal(err)
				}
				tx, err := ledger.NewRevealTx(kp, rev, fee*10, 1)
				if err != nil {
					t.Fatal(err)
				}
				if mode == "admission" {
					if err := c.SubmitTx(tx); err == nil || !strings.Contains(err.Error(), "empty proposal budget") || c.PendingMempoolCount() != 0 {
						t.Fatalf("oversize admission: %v", err)
					}
					return
				}
				submit(tx, nil)
			}
			// This lower-priority transfer follows the deferred fourth reveal.
			submit(ledger.NewTransferTx(proposer, users[0].Address, 1, fee, 0))
			first, err := produce()
			if mode == "final-assertion" {
				if !errors.Is(err, p2p.ErrBlockEncodedTooLarge) || c.Height() != 5 || c.PendingMempoolCount() != 5 {
					t.Fatalf("guard: h=%d pending=%d err=%v", c.Height(), c.PendingMempoolCount(), err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(first.Txs) != 4 || first.Txs[3].Type != ledger.TxTransfer || c.PendingMempoolCount() != 1 {
				t.Fatalf("first block txs=%d pending=%d", len(first.Txs), c.PendingMempoolCount())
			}
			second, err := produce()
			if err != nil {
				t.Fatal(err)
			}
			if len(second.Txs) != 1 || second.Txs[0].Type != ledger.TxReveal || c.PendingMempoolCount() != 0 || c.Height() != 7 {
				t.Fatalf("second block txs=%d pending=%d height=%d", len(second.Txs), c.PendingMempoolCount(), c.Height())
			}
		})
	}
}
