// Package legacytest provides the injection point for historical genesis tests.
// No signer is registered in release builds.
package legacytest

import ncrypto "github.com/noegesis/noegesis/crypto"

var Signer func(networkID, anchor string) (*ncrypto.KeyPair, error)
