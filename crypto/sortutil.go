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

// SortedKeys returns the keys of m in strictly deterministic ascending order.
// Together with SortedKeysFunc, this is the sole allowlisted map-range helper
// in consensus packages (Consensus Invariant #4, Architect P0 #6).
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

// SortedKeysFunc returns the keys of m in strictly deterministic order defined
// by cmpFn (negative if a < b, 0 if a == b, positive if a > b).
func SortedKeysFunc[K comparable, V any](m map[K]V, cmpFn func(a, b K) int) []K {
	if len(m) == 0 {
		return nil
	}
	keys := make([]K, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, cmpFn)
	return keys
}

// SortedAddressKeys returns all Address keys in m in canonical ascending byte order.
func SortedAddressKeys[V any](m map[Address]V) []Address {
	return SortedKeysFunc(m, func(a, b Address) int {
		return bytes.Compare(a[:], b[:])
	})
}

// SortedHashKeys returns all Hash keys in m in canonical ascending byte order.
func SortedHashKeys[V any](m map[Hash]V) []Hash {
	return SortedKeysFunc(m, func(a, b Hash) int {
		return bytes.Compare(a[:], b[:])
	})
}
