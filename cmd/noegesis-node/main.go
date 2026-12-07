package main

import (
	"flag"
	"fmt"
	"net/http"
	"os"

	"github.com/noegesis/noegesis/node"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8090", "HTTP listen address for Noegesis Superintelligence Studio")
	flag.Parse()

	dn, err := node.NewDevnetNode()
	if err != nil {
		fmt.Fprintf(os.Stderr, "noegesis-node init error: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Noegesis Living Open Superintelligence Studio listening on http://%s\n", *addr)
	fmt.Println("Studio UI : GET /")
	fmt.Println("Brain API : GET /api/brain/lineage | GET /api/brain/download | POST /api/brain/infer")
	fmt.Println("Miner API : GET /api/exam/current  | POST /api/miner/commit  | POST /api/miner/reveal")
	fmt.Println("Python SDK: python3 sdk/python/noegesis_miner.py --node http://" + *addr + " --auto-advance")

	if err := http.ListenAndServe(*addr, dn.Handler()); err != nil {
		fmt.Fprintf(os.Stderr, "server error: %v\n", err)
		os.Exit(1)
	}
}
