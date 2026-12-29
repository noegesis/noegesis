package main

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Read only the simple literal argument lists used by the checked-in examples.
// Never evaluate service files or pass their paths, listeners or URLs to run.
func operatorTemplateArgs(t *testing.T, name, genesis, hash, dir, key string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "examples", name))
	if err != nil {
		t.Fatal(err)
	}
	var argv []string
	config := "/etc/noegesis"
	data := "/var/lib/noegesis"
	if strings.HasSuffix(name, ".service") {
		unit := strings.ReplaceAll(string(raw), "\r\n", "\n")
		unit = strings.ReplaceAll(unit, "\\\n", " ")
		_, tail, ok := strings.Cut(unit, "\nExecStart=")
		if !ok {
			t.Fatal("missing ExecStart")
		}
		line, _, _ := strings.Cut(tail, "\n")
		argv = strings.Fields(line)
	} else {
		if !strings.Contains(string(raw), "<key>ProgramArguments</key>") {
			t.Fatal("missing ProgramArguments")
		}
		var plist struct {
			Arguments []string `xml:"dict>array>string"`
		}
		if err := xml.Unmarshal(raw, &plist); err != nil {
			t.Fatal(err)
		}
		argv = plist.Arguments
		config = "/Users/REPLACE_USER/.noegesis"
		data = config + "/data"
	}
	if len(argv) < 2 || argv[0] != "/usr/local/bin/noegesis-node" || argv[1] != "run" || len(argv)%2 != 0 {
		t.Fatalf("bad node invocation: %q", argv)
	}
	// Keep flag names and the network intact. Reject unexpected settings before
	// running the actual CLI, even if they would be accepted by the parser.
	values := map[string][2]string{
		"-network":       {"techtest", "techtest"},
		"-genesis-file":  {config + "/genesis.json", genesis},
		"-genesis-hash":  {"REPLACE_GENESIS_HASH", hash},
		"-data-dir":      {data, dir},
		"-validator-key": {config + "/validator-wallet.json", key},
		"-http-addr":     {"127.0.0.1:8090", "127.0.0.1:0"},
		"-p2p-addr":      {"0.0.0.0:9090", "127.0.0.1:0"},
		"-feed":          {"REPLACE_FEED", "github=http://127.0.0.1:1"},
		"-peer":          {"REPLACE_PEER_1", "127.0.0.1:1"},
	}
	for i := 2; i < len(argv); i += 2 {
		flag := argv[i]
		v, ok := values[flag]
		if !ok || argv[i+1] != v[0] {
			t.Fatalf("unexpected %s %q", flag, argv[i+1])
		}
		argv[i+1] = v[1]
		delete(values, flag)
		if flag == "-peer" && v[0] == "REPLACE_PEER_1" {
			values[flag] = [2]string{"REPLACE_PEER_2", "127.0.0.1:2"}
		}
	}
	for missing := range values {
		t.Fatalf("missing %s", missing)
	}
	return argv[1:]
}
