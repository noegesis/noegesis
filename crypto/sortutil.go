package crypto

import (
	"bytes"
	"cmp"
	"slices"
)

// SentinelError is an immutable compile-time constant error type used across
// consensus packages so zero exported package-level `var`s exist on the
// consensus path (Architect P0 #6).
type SentinelError string

func (e SentinelError) Error() string { return string(e) }

// SortedKeys returns the keys of m in strictly deterministic natural ascending
// order. Together with SortedAddressKeys and SortedHashKeys, these hardcoded
// total-order helpers are the sole allowlisted map-range functions in consensus
// packages (Consensus Invariant #4, Architect P1 #11 / Round-5 #8).
func SortedKeys[K cmp.Ordered, V any](m map[K]V) []K {
	if len(m) == 0 {
		return nil
	}
	keys := make([]K, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// SortedAddressKeys returns all Address keys in m in canonical ascending byte order.
func SortedAddressKeys[V any](m map[Address]V) []Address {
	if len(m) == 0 {
		return nil
	}
	keys := make([]Address, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b Address) int {
		return bytes.Compare(a[:], b[:])
	})
	return keys
}

// SortedHashKeys returns all Hash keys in m in canonical ascending byte order.
func SortedHashKeys[V any](m map[Hash]V) []Hash {
	if len(m) == 0 {
		return nil
	}
	keys := make([]Hash, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b Hash) int {
		return bytes.Compare(a[:], b[:])
	})
	return keys
}
