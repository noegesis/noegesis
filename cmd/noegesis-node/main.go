package main

import (
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/noegesis/noegesis/node"
	"github.com/noegesis/noegesis/p2p"
)

func main() {
	network := flag.String("network", node.NetworkDevnet, "Network mode: devnet (local demo accounts), testnet (zero-premine, 10-block epoch), or mainnet (zero-premine, 7-day epoch)")
	addr := flag.String("addr", "127.0.0.1:8090", "HTTP listen address for Noegesis Superintelligence Studio")
	dataDir := flag.String("data-dir", "", "Optional directory for persistent blocks.log WAL and open-source brains/*.noe exports")
	p2pAddr := flag.String("p2p-addr", "", "Optional TCP P2P listen address for multi-node sync (e.g. 0.0.0.0:9090)")
	peersCSV := flag.String("peers", "", "Optional comma-separated remote P2P peer addresses (e.g. 127.0.0.1:9090)")
	nodeID := flag.String("node-id", "noegesis-node", "Human-readable P2P peer identifier")
	flag.Parse()

	var peers []string
	for _, p := range strings.Split(*peersCSV, ",") {
		if p = strings.TrimSpace(p); p != "" {
			peers = append(peers, p)
		}
	}

	dn, err := node.NewDevnetNodeWithConfig(node.Config{
		Network: *network,
		NodeID:  *nodeID,
		DataDir: *dataDir,
		P2PAddr: *p2pAddr,
		Peers:   peers,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "noegesis-node init error: %v\n", err)
		os.Exit(1)
	}
	defer dn.Close()

	fmt.Printf("Noegesis Living Open Superintelligence Studio listening on http://%s\n", *addr)
	fmt.Printf("Network   : %s (%s) | zero_premine=%v | genesis=%s | proto=v%d (%s)\n",
		dn.Network.Mode, dn.Network.NetworkID, dn.Network.ZeroPremine,
		dn.Chain.Blocks[0].Hash().Hex()[:16], p2p.CurrentProtocolVersion, p2p.CurrentClientVersion)
	if *dataDir != "" {
		fmt.Printf("Data Dir  : %s (replayed height #%d, Gen #%d)\n", *dataDir, dn.Chain.Height(), len(dn.Lineage)-1)
	}
	if dn.P2PAddr() != "" {
		fmt.Printf("P2P TCP   : %s (peers connected: %d)\n", dn.P2PAddr(), dn.PeerCount())
	}
	fmt.Println("Studio UI : GET /")
	fmt.Println("OpenAI API: GET /v1/models         | POST /v1/chat/completions")
	fmt.Println("Brain API : GET /api/brain/lineage | GET /api/brain/download | POST /api/brain/infer")
	fmt.Println("Miner API : GET /api/exam/current  | POST /api/miner/commit  | POST /api/miner/bootstrap_commit | POST /api/miner/reveal")
	fmt.Println("Bounty API: GET /api/bounties      | POST /api/bounties/create | POST /api/bounties/settle")
	fmt.Println("RSI Agent : python3 sdk/python/rsi_agent.py --node http://" + *addr + " --rounds 3 --auto-advance")

	if err := http.ListenAndServe(*addr, dn.Handler()); err != nil {
		fmt.Fprintf(os.Stderr, "server error: %v\n", err)
		os.Exit(1)
	}
}
