package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMinerCLIConventionsAndSimulatedLabel(t *testing.T) {
	var out, errBuf bytes.Buffer

	// No args -> usage on stderr, exit 2
	code := runMinerCLI(nil, &out, &errBuf)
	if code != 2 {
		t.Fatalf("no-args exit code = %d, want 2", code)
	}
	if !strings.Contains(errBuf.String(), "sdk/python/") || !strings.Contains(errBuf.String(), "noegesis-sim") {
		t.Fatalf("expected miner/sdk/sim positioning in usage:\n%s", errBuf.String())
	}

	// -h -> exit 0
	out.Reset()
	errBuf.Reset()
	code = runMinerCLI([]string{"-h"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("-h exit code = %d, want 0 (stderr=%s)", code, errBuf.String())
	}

	// Missing corpus file -> actionable hint with -train / -eval
	out.Reset()
	errBuf.Reset()
	code = runMinerCLI([]string{"-train", "/nonexistent/train.txt", "-eval", "/nonexistent/eval.txt"}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("missing corpus exit code = %d, want 1", code)
	}
	if !strings.Contains(errBuf.String(), "-train /path/to/train.txt -eval /path/to/eval.txt") {
		t.Fatalf("expected actionable flag hint on missing corpus, got:\n%s", errBuf.String())
	}

	// Run on small temp corpus and verify simulated reward wording + no misleading "Minted="
	dir := t.TempDir()
	trainFile := filepath.Join(dir, "train.txt")
	evalFile := filepath.Join(dir, "eval.txt")
	saveFile := filepath.Join(dir, "out.noe")
	corpus := strings.Repeat("Noegesis deterministic byte-level compression proof of intelligence test text.\n", 20)
	if err := os.WriteFile(trainFile, []byte(corpus), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(evalFile, []byte(corpus), 0o644); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	code = runMinerCLI([]string{"-train", trainFile, "-eval", evalFile, "-eval-bytes", "512", "-canary-bytes", "128", "-save", saveFile}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("miner run failed (code=%d): stderr=%s", code, errBuf.String())
	}
	stdout := out.String()
	if strings.Contains(stdout, "Minted=") {
		t.Fatalf("misleading Minted= output must not appear:\n%s", stdout)
	}
	if !strings.Contains(stdout, "OFFLINE SIMULATION ONLY") || !strings.Contains(stdout, "0 real NOE minted") {
		t.Fatalf("expected explicit offline simulation disclosure in stdout:\n%s", stdout)
	}
	if _, err := os.Stat(saveFile); err != nil {
		t.Fatalf("expected exported .noe file at %s: %v", saveFile, err)
	}
}
