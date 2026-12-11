package counted

import (
	ncrypto "github.com/noegesis/noegesis/crypto"
)

// BlockLog encapsulates the finalized block slice so callers outside this
// package cannot range, index, alias, or slice the raw backing array directly
// (compiler-enforced complexity guard, Round-13 P0 #3).
// O(1) metadata/tip helpers (Len, Genesis, Last, Append, SetLast) do not charge
// scan steps; every indexed At(i) or ForEach step increments BlockIterStepCount
// at the real execution point.
type BlockLog[T any] struct {
	items []T
}

// NewBlockLog initializes an empty BlockLog with optional capacity hint.
func NewBlockLog[T any](capHint int) *BlockLog[T] {
	if capHint <= 0 {
		return &BlockLog[T]{}
	}
	return &BlockLog[T]{items: make([]T, 0, capHint)}
}

// Len returns the number of stored blocks in O(1).
func (b *BlockLog[T]) Len() int {
	if b == nil {
		return 0
	}
	return len(b.items)
}

// Genesis returns block 0 in O(1) without charging a scan step.
func (b *BlockLog[T]) Genesis() (T, bool) {
	if b == nil || len(b.items) == 0 {
		var zero T
		return zero, false
	}
	return b.items[0], true
}

// Last returns the latest tip block in O(1) without charging a scan step.
func (b *BlockLog[T]) Last() (T, bool) {
	if b == nil || len(b.items) == 0 {
		var zero T
		return zero, false
	}
	return b.items[len(b.items)-1], true
}

// At returns the block at index i and charges 1 real execution-point step so
// any indexed loop over blocks is immediately visible to work-counter gates.
func (b *BlockLog[T]) At(i int) T {
	ncrypto.AddBlockIterSteps(1)
	return b.items[i]
}

// Append appends a newly finalized block at tip+1 in O(1).
func (b *BlockLog[T]) Append(v T) {
	b.items = append(b.items, v)
}

// SetLast replaces the tip entry in place (e.g., attaching QC on genesis/tip).
func (b *BlockLog[T]) SetLast(v T) {
	b.items[len(b.items)-1] = v
}

// ForEach visits blocks starting at fromIdx in ascending height order and
// charges 1 BlockIterStep per visited block.
func (b *BlockLog[T]) ForEach(fromIdx int, fn func(i int, v T) bool) {
	if b == nil {
		return
	}
	if fromIdx < 0 {
		fromIdx = 0
	}
	var steps uint64
	for i := fromIdx; i < len(b.items); i++ {
		steps++
		if !fn(i, b.items[i]) {
			break
		}
	}
	ncrypto.AddBlockIterSteps(steps)
}

// Clone returns a shallow copy of the backing slice header/elements for
// isolated dry-run proposal clones.
func (b *BlockLog[T]) Clone() *BlockLog[T] {
	if b == nil {
		return NewBlockLog[T](0)
	}
	cp := make([]T, len(b.items))
	copy(cp, b.items)
	return &BlockLog[T]{items: cp}
}

// HashMap encapsulates a map[ncrypto.Hash]V so callers cannot directly range,
// alias, or return the raw map. O(1) point ops (Len, Get, Has, Set, Delete)
// charge 0 scan steps; full iteration via ForEachSorted visits keys in
// canonical sorted order and charges 1 step per visited entry.
type HashMap[V any] struct {
	m        map[ncrypto.Hash]V
	addSteps func(uint64)
}

// NewMempoolHashMap constructs a HashMap whose iteration charges MempoolIterSteps.
func NewMempoolHashMap[V any](capHint int) *HashMap[V] {
	return &HashMap[V]{
		m:        make(map[ncrypto.Hash]V, capHint),
		addSteps: ncrypto.AddMempoolIterSteps,
	}
}

// NewTxIndexHashMap constructs a HashMap whose iteration charges TxIndexIterSteps.
func NewTxIndexHashMap[V any](capHint int) *HashMap[V] {
	return &HashMap[V]{
		m:        make(map[ncrypto.Hash]V, capHint),
		addSteps: ncrypto.AddTxIndexIterSteps,
	}
}

func (h *HashMap[V]) Len() int {
	if h == nil {
		return 0
	}
	return len(h.m)
}

func (h *HashMap[V]) Get(k ncrypto.Hash) (V, bool) {
	if h == nil {
		var zero V
		return zero, false
	}
	v, ok := h.m[k]
	return v, ok
}

func (h *HashMap[V]) Has(k ncrypto.Hash) bool {
	if h == nil {
		return false
	}
	_, ok := h.m[k]
	return ok
}

func (h *HashMap[V]) Set(k ncrypto.Hash, v V) {
	h.m[k] = v
}

func (h *HashMap[V]) Delete(k ncrypto.Hash) {
	if h == nil {
		return
	}
	delete(h.m, k)
}

func (h *HashMap[V]) Clear() {
	if h == nil {
		return
	}
	clear(h.m)
}

// ForEachSorted visits all entries in canonical sorted hash order and charges
// 1 step per visited entry.
func (h *HashMap[V]) ForEachSorted(fn func(k ncrypto.Hash, v V) bool) {
	if h == nil || len(h.m) == 0 {
		return
	}
	var steps uint64
	for _, k := range ncrypto.SortedHashKeys(h.m) {
		steps++
		if !fn(k, h.m[k]) {
			break
		}
	}
	if h.addSteps != nil {
		h.addSteps(steps)
	}
}

// AccountNonceMap encapsulates a per-account nonce-indexed mempool table
// (map[ncrypto.Address]map[uint64]V) so callers cannot range all accounts
// directly. Single-account O(1)/bounded ops (Get, Set, Delete, AccountLen,
// ForEachAccountEntrySorted) do not charge global mempool scans; any full-table
// iteration (ForEachAllAccountsSorted) visits accounts and nonces in canonical
// sorted order and charges MempoolIterSteps for every visited entry.
type AccountNonceMap[V any] struct {
	m map[ncrypto.Address]map[uint64]V
}

// NewAccountNonceMap initializes an empty AccountNonceMap.
func NewAccountNonceMap[V any]() *AccountNonceMap[V] {
	return &AccountNonceMap[V]{
		m: make(map[ncrypto.Address]map[uint64]V),
	}
}

func (a *AccountNonceMap[V]) AccountCount() int {
	if a == nil {
		return 0
	}
	return len(a.m)
}

func (a *AccountNonceMap[V]) AccountLen(addr ncrypto.Address) int {
	if a == nil {
		return 0
	}
	return len(a.m[addr])
}

func (a *AccountNonceMap[V]) Get(addr ncrypto.Address, nonce uint64) (V, bool) {
	if a == nil {
		var zero V
		return zero, false
	}
	acct := a.m[addr]
	if acct == nil {
		var zero V
		return zero, false
	}
	v, ok := acct[nonce]
	return v, ok
}

func (a *AccountNonceMap[V]) Set(addr ncrypto.Address, nonce uint64, v V) {
	acct := a.m[addr]
	if acct == nil {
		acct = make(map[uint64]V)
		a.m[addr] = acct
	}
	acct[nonce] = v
}

func (a *AccountNonceMap[V]) Delete(addr ncrypto.Address, nonce uint64) {
	if a == nil {
		return
	}
	acct := a.m[addr]
	if acct == nil {
		return
	}
	delete(acct, nonce)
	if len(acct) == 0 {
		delete(a.m, addr)
	}
}

// SortedAccountNonces returns the sorted nonces for a single account (bounded
// by MaxTxsPerAccount = 64 in mempool).
func (a *AccountNonceMap[V]) SortedAccountNonces(addr ncrypto.Address) []uint64 {
	if a == nil {
		return nil
	}
	acct := a.m[addr]
	if len(acct) == 0 {
		return nil
	}
	nonces := ncrypto.SortedKeys(acct)
	return nonces
}

// ForEachAccountEntrySorted visits all entries for a single account in
// ascending nonce order.
func (a *AccountNonceMap[V]) ForEachAccountEntrySorted(addr ncrypto.Address, fn func(nonce uint64, v V) bool) {
	if a == nil {
		return
	}
	acct := a.m[addr]
	if len(acct) == 0 {
		return
	}
	for _, nonce := range ncrypto.SortedKeys(acct) {
		if !fn(nonce, acct[nonce]) {
			break
		}
	}
}

// SortedAccounts returns all distinct account addresses present in a in
// canonical sorted order and charges 1 MempoolIterStep per account scanned.
func (a *AccountNonceMap[V]) SortedAccounts() []ncrypto.Address {
	if a == nil || len(a.m) == 0 {
		return nil
	}
	addrs := ncrypto.SortedAddressKeys(a.m)
	ncrypto.AddMempoolIterSteps(uint64(len(addrs)))
	return addrs
}

// ForEachAllAccountsSorted visits every entry across all accounts in canonical
// sorted (address, nonce) order and charges 1 MempoolIterStep per visited entry.
func (a *AccountNonceMap[V]) ForEachAllAccountsSorted(fn func(addr ncrypto.Address, nonce uint64, v V) bool) {
	if a == nil || len(a.m) == 0 {
		return
	}
	var steps uint64
	addrs := ncrypto.SortedAddressKeys(a.m)
	for _, addr := range addrs {
		acct := a.m[addr]
		nonces := ncrypto.SortedKeys(acct)
		for _, nonce := range nonces {
			steps++
			if !fn(addr, nonce, acct[nonce]) {
				ncrypto.AddMempoolIterSteps(steps)
				return
			}
		}
	}
	ncrypto.AddMempoolIterSteps(steps)
}

// StateRootBuckets encapsulates the 256-bucket CoW serialized account-record
// table ([256][]byte) so callers cannot index, range, or take the address of
// the raw array directly. Every Get or ForEach step charges
// 1 + len(data)/56 AccountTableSteps at the real execution point.
type StateRootBuckets struct {
	buckets [256][]byte
}

// Get returns bucket idx's serialized bytes and charges 1 + len(data)/56
// AccountTableSteps so any loop over all 256 buckets is immediately counted.
func (s *StateRootBuckets) Get(idx byte) []byte {
	data := s.buckets[idx]
	ncrypto.AddAccountTableSteps(1 + uint64(len(data)/56))
	return data
}

// Set replaces bucket idx's serialized bytes (dirty-bucket incremental update).
func (s *StateRootBuckets) Set(idx byte, data []byte) {
	s.buckets[idx] = data
}

// CopyFrom shallow-copies the 256 immutable bucket slice headers into s without
// scanning account records (used for Copy-on-Write CloneForProposal).
func (s *StateRootBuckets) CopyFrom(src *StateRootBuckets) {
	if s == nil || src == nil {
		return
	}
	s.buckets = src.buckets
}

// ForEach iterates all 256 buckets in ascending byte order and charges
// 1 + len(data)/56 AccountTableSteps per bucket.
func (s *StateRootBuckets) ForEach(fn func(bucket int, data []byte) bool) {
	if s == nil {
		return
	}
	var steps uint64
	for b := 0; b < len(s.buckets); b++ {
		data := s.buckets[b]
		steps += 1 + uint64(len(data)/56)
		if !fn(b, data) {
			break
		}
	}
	ncrypto.AddAccountTableSteps(steps)
}
