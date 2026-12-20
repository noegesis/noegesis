package node

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

// NodeKeyFileV11 stores only the transport identity, never a validator key.
const NodeKeyFileV11 = "node_key.json"

const nodeKeyType = "noegesis/v1/node-key"

// LoadOrCreateNodeKeyV11 loads the persistent STS identity. An empty data
// directory explicitly selects a fresh, in-memory identity (SPEC-003 §4.2).
func LoadOrCreateNodeKeyV11(dataDir string) (*ncrypto.KeyPair, error) {
	if dataDir == "" {
		return ncrypto.GenerateKeyPair()
	}
	path := filepath.Join(dataDir, NodeKeyFileV11)
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return loadNodeKey(path)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	k, err := ncrypto.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	seed := k.Seed()
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(map[string]string{"type": nodeKeyType, "seed": hex.EncodeToString(seed[:])}); err != nil {
		return nil, err
	}
	created, err := createSecretFileNoReplace(dataDir, NodeKeyFileV11, buf.Bytes())
	if err != nil {
		return nil, err
	}
	if !created {
		return loadNodeKey(path)
	}
	return k, nil
}

func loadNodeKey(path string) (*ncrypto.KeyPair, error) {
	// Also reject dangling links on platforms without O_NOFOLLOW.
	if st, err := os.Lstat(path); err != nil {
		return nil, err
	} else if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrInsecureKeyFileOwner, path)
	}
	raw, err := readSecretKeyFile(path, 4096)
	if err != nil {
		return nil, err
	}
	// Tokenize field names: struct decoding accepts case variants and
	// duplicate keys. Never echo malformed secret material in diagnostics.
	invalid := errors.New("node: invalid node_key.json")
	d := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return nil, invalid
	}
	fields := make(map[string]string, 2)
	for d.More() {
		name, err := d.Token()
		if err != nil || (name != "seed" && name != "type") {
			return nil, invalid
		}
		key := name.(string)
		if _, exists := fields[key]; exists {
			return nil, invalid
		}
		var value string
		if err := d.Decode(&value); err != nil {
			return nil, invalid
		}
		fields[key] = value
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') || d.Decode(new(any)) != io.EOF {
		return nil, invalid
	}
	var seed [ncrypto.SeedSize]byte
	s := fields["seed"]
	if fields["type"] != nodeKeyType || len(s) != 2*len(seed) || strings.ToLower(s) != s {
		return nil, invalid
	}
	if _, err := hex.Decode(seed[:], []byte(s)); err != nil {
		return nil, invalid
	}
	return ncrypto.KeyPairFromSeed(seed)
}
