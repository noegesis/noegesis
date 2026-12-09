package p2p

import (
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/noegesis/noegesis/ledger"
)

// TestR8_P2_12_PEXAddrmanSourceBucketingDefeatsSingleSourceFlooding verifies
// Round-8 P2 #12: a single malicious peer (or /16 IPv4 / /32 IPv6 source subnet)
// flooding thousands of synthetic addresses cannot fill more than
// PEXMaxBucketsPerSource * PEXBucketSize (32) slots of the 256-slot PEX address
// book, and cannot evict addresses learned from honest diverse sources.
func TestR8_P2_12_PEXAddrmanSourceBucketingDefeatsSingleSourceFlooding(t *testing.T) {
	book := newPEXAddrBook("node-victim")

	// Seed 40 honest addresses from 40 distinct /16 subnets.
	honestAddrs := make([]string, 0, 40)
	for i := 1; i <= 40; i++ {
		addr := fmt.Sprintf("10.%d.1.1:19090", i)
		src := pexNetGroup(fmt.Sprintf("10.%d.9.9:40000", i))
		book.Add(addr, src)
		honestAddrs = append(honestAddrs, addr)
	}
	if book.Len() != 40 {
		t.Fatalf("expected 40 honest addrs seeded, got %d", book.Len())
	}

	// Single attacker /16 subnet (203.0.0.0/16) floods 1,000 synthetic addresses
	// across 200 different target /16s from 20 different attacker IPs in the same /16.
	attackerMaxSlots := PEXMaxBucketsPerSource * PEXBucketSize
	for i := 0; i < 1000; i++ {
		attackerSrc := pexNetGroup(fmt.Sprintf("203.0.%d.%d:%d", (i%20)+1, (i%200)+1, 30000+i))
		fakeAddr := fmt.Sprintf("198.%d.%d.%d:19090", (i/200)+1, (i%200)+1, (i%250)+1)
		book.Add(fakeAddr, attackerSrc)
	}

	// Count how many slots belong to the attacker vs surviving honest addresses.
	attackerCount := 0
	for _, a := range book.All() {
		if len(a) >= 4 && a[:4] == "198." {
			attackerCount++
		}
	}
	if attackerCount > attackerMaxSlots {
		t.Fatalf("single /16 source captured %d PEX slots, exceeds cap %d (4 buckets * 8)", attackerCount, attackerMaxSlots)
	}
	honestSurvived := 0
	for _, a := range honestAddrs {
		if book.Has(a) {
			honestSurvived++
		}
	}
	// Attacker can touch at most 4 of 32 buckets (12.5%), so the vast majority of
	// honest addresses (at least 25 of 40) must survive untouched.
	if honestSurvived < 25 {
		t.Fatalf("too few honest addresses survived single-source flood: %d/40 (attacker=%d)", honestSurvived, attackerCount)
	}

	// Live TCP MsgPeers flood from a single connected peer must also remain capped at <= 32 slots.
	c := newA5Cluster(t, "r8-p2-12-pex-tcp", ledger.DefaultTestnetSchedule(), 1_800_000_000, false, true)
	target := c.nodes[0]
	conn, err := net.DialTimeout("tcp", target.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial target: %v", err)
	}
	defer conn.Close()

	hello := HelloMsg{
		PeerID:          "attacker-pex-flood",
		NetworkID:       target.NetworkID,
		ProtocolVersion: CurrentProtocolVersion,
		MinPeerVersion:  DefaultMinPeerVersion,
		ClientVersion:   CurrentClientVersion,
		PolicyHash:      target.Chain.Policy().PolicyHash(),
		GenesisHash:     target.Chain.GenesisHash(),
		Height:          0,
	}
	if err := writeFrame(conn, MsgHello, hello); err != nil {
		t.Fatalf("send hello: %v", err)
	}
	waitExamCond(t, 2*time.Second, func() bool {
		return target.PeerCount() == 1
	}, "attacker handshaked")

	// Send 10 MsgPeers batches of 32 distinct unreachable loopback ports = 320 addrs
	// from the single attacker connection (instant ECONNREFUSED; same sourceGroup).
	for batch := 0; batch < 10; batch++ {
		addrs := make([]string, 0, MaxPEXShare)
		for j := 0; j < MaxPEXShare; j++ {
			addrs = append(addrs, fmt.Sprintf("127.0.0.1:%d", 41000+batch*MaxPEXShare+j))
		}
		if err := writeFrame(conn, MsgPeers, PeersMsg{Addrs: addrs}); err != nil {
			t.Fatalf("send MsgPeers batch %d: %v", batch, err)
		}
	}
	// FIFO barrier: send MsgGetPeers and wait for MsgPeers reply so all 10 prior
	// MsgPeers batches have been processed sequentially by readLoop.
	if err := writeFrame(conn, MsgGetPeers, GetPeersMsg{MaxCount: 1}); err != nil {
		t.Fatalf("send MsgGetPeers barrier: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		mt, _, err := readFrame(conn)
		if err != nil {
			t.Fatalf("wait for MsgPeers barrier reply: %v", err)
		}
		if mt == MsgPeers {
			break
		}
	}

	if got := len(target.KnownPeers()); got > attackerMaxSlots {
		t.Fatalf("single TCP attacker filled %d PEX slots, want <= %d", got, attackerMaxSlots)
	}
}

// TestR8_P2_12_ValidatorSetCacheSingleFlightUnderConcurrentLoad verifies
// Round-8 P2 #12: concurrent calls to activeConsensusContext() at the same
// height/tip serialize cache fill via single-flight so Chain.Validators() is
// cloned at most ONCE instead of racing with background vote gossip.
func TestR8_P2_12_ValidatorSetCacheSingleFlightUnderConcurrentLoad(t *testing.T) {
	c := newA5Cluster(t, "r8-p2-12-singleflight", ledger.DefaultTestnetSchedule(), 1_800_000_000, false, true)
	node := c.nodes[0]

	const workers = 32
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			<-start
			vs, curH, _, _ := node.activeConsensusContext()
			if vs == nil || curH != 0 {
				t.Errorf("unexpected activeConsensusContext result: vs=%v curH=%d", vs, curH)
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := node.ValidatorSetFetches(); got != 1 {
		t.Fatalf("single-flight cache fill violated under %d concurrent callers: ValidatorSetFetches() = %d, want 1", workers, got)
	}
}
