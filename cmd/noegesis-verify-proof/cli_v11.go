package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/node"
)

// runV11 is the isolated offline entry point. Item 22 switches main to it.
func runV11(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("noegesis-verify-proof", flag.ContinueOnError)
	fs.SetOutput(stderr)
	proofPath := fs.String("proof", "", "Path to noegesis_proof.json")
	modelPath := fs.String("brain", "", "Path to model.noe (defaults to the proof directory)")
	genesisPath := fs.String("genesis-file", "", "Trusted canonical genesis.json")
	genesisHash := fs.String("genesis-hash", "", "Trusted genesis hash")
	networkID := fs.String("network-id", "", "Operator-selected network for a hash-only anchor")
	height := fs.String("trusted-checkpoint-height", "", "Trusted checkpoint height")
	hash := fs.String("trusted-checkpoint-hash", "", "Trusted checkpoint block hash")
	period := fs.String("trusting-period-sec", "", "Local trusting period in seconds")
	jsonOut := fs.Bool("json", false, "Emit a JSON verification report")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *proofPath == "" && fs.NArg() == 1 {
		*proofPath = fs.Arg(0)
	} else if *proofPath == "" || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "expected one proof path")
		return 2
	}
	supplied := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { supplied[f.Name] = true })
	if supplied["trusted-checkpoint-height"] != supplied["trusted-checkpoint-hash"] ||
		(!supplied["genesis-hash"] && !supplied["genesis-file"]) {
		fmt.Fprintln(stderr, "provide a genesis anchor and either both checkpoint flags or neither")
		return 2
	}
	if *modelPath == "" {
		*modelPath = filepath.Join(filepath.Dir(*proofPath), "model.noe")
	}
	status, err := verifyFilesV11(*proofPath, *modelPath, *genesisPath, *genesisHash, *networkID, *height, *hash, *period, supplied)
	if err != nil {
		fmt.Fprintf(stderr, "VERIFY FAILED: %v\n", err)
		return 1
	}
	if *jsonOut {
		err = json.NewEncoder(stdout).Encode(map[string]string{"verification_status": status})
	} else {
		_, err = fmt.Fprintln(stdout, status)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func readBoundedV11(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("file exceeds %d bytes: %s", limit, path)
	}
	return raw, nil
}

func verifyFilesV11(proofPath, modelPath, genesisPath, genesisHash, networkID, height, hash, period string, supplied map[string]bool) (string, error) {
	// Two maximum-size wire transactions in base64, plus committee and QC.
	raw, err := readBoundedV11(proofPath, 64<<20)
	if err != nil {
		return "", err
	}
	var p node.ProvenanceV11
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return "", err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return "", fmt.Errorf("trailing proof data")
	}
	if supplied["genesis-file"] {
		raw, err := readBoundedV11(genesisPath, node.MaxGenesisFileBytesV11)
		if err != nil {
			return "", err
		}
		id, err := genesisV11(raw, &p)
		if err != nil {
			return "", err
		}
		if supplied["network-id"] && id != networkID {
			return "", fmt.Errorf("trusted network mismatch")
		}
		networkID = id
	}
	if supplied["network-id"] && (networkID == "" || networkID != p.NetworkID) {
		return "", fmt.Errorf("trusted network mismatch")
	}
	if !supplied["genesis-hash"] {
		genesisHash = p.GenesisHash
	}
	var trust checkpointTrustV11
	trust.genesis, err = parseHashHex(genesisHash, "trusted genesis")
	if err != nil {
		return "", err
	}
	if supplied["trusted-checkpoint-height"] {
		trust.height, err = parseSecondsV11(height)
		if err != nil || trust.height == 0 {
			return "", fmt.Errorf("invalid checkpoint height")
		}
		trust.hash, err = parseHashHex(hash, "trusted checkpoint")
		if err != nil || trust.hash.IsZero() {
			return "", fmt.Errorf("invalid checkpoint hash")
		}
	}
	var seconds *uint64
	if supplied["trusting-period-sec"] {
		value, err := parseSecondsV11(period)
		if err != nil {
			return "", err
		}
		seconds = &value
	}
	trust.period, err = periodV11(networkID, seconds)
	if err != nil {
		return "", err
	}
	model, err := readBoundedV11(modelPath, miner.MaxBrainFileBytes)
	if err != nil {
		return "", err
	}
	trust.now = time.Now().Unix()
	return verifyProvenanceV11(&p, model, trust)
}
