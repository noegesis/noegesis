package main

import (
	"flag"
	"fmt"
	"net/http"
	"os"

	"github.com/noegesis/noegesis/node"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8090", "HTTP listen address for local Noegesis devnet node")
	flag.Parse()

	dn, err := node.NewDevnetNode()
	if err != nil {
		fmt.Fprintf(os.Stderr, "noegesis-node init error: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Noegesis (NOE) local devnet node listening on http://%s\n", *addr)
	fmt.Println("Dashboard : GET /")
	fmt.Println("JSON API  : GET /api/status | /api/blocks | /api/epochs | /api/accounts")
	fmt.Println("Controls  : POST /api/block/produce | /api/tx/transfer | /api/demo/commit | /api/demo/reveal | /api/demo/challenge")

	if err := http.ListenAndServe(*addr, dn.Handler()); err != nil {
		fmt.Fprintf(os.Stderr, "server error: %v\n", err)
		os.Exit(1)
	}
}
