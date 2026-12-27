// Package fixture is imported exclusively from _test.go files. It reproduces
// the deliberately insecure public block-zero key for historical attack tests.
package fixture

import (
	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/legacytest"
)

func init() { legacytest.Signer = PublicKeyPair }

func PublicKeyPair(networkID, anchor string) (*ncrypto.KeyPair, error) {
	seed := ncrypto.DomainHashFields("noegesis/v0/fair-launch-genesis", []byte(networkID), []byte(anchor))
	return ncrypto.KeyPairFromSeed(seed)
}
