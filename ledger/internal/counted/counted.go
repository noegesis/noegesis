package counted

import (
	ncrypto "github.com/noegesis/noegesis/crypto"
)

// BlockLog encapsulates the finalized block history so callers outside this
// package cannot range, index, alias, or slice the raw backing array directly
// (compiler-enforced complexity guard, Round-13/14 P0 #3).
//
// Clone returns an O(1) copy-on-write overlay sharing the read-only parent
// prefix (zero O(history) slice copy on CloneForProposal / PrepareBlock /
// ProduceBlockWithExam). CommitFromOverlay folds an overlay's tail/overrides
// back into the base BlockLog in O(len(tail)+len(overrides)) = O(1), keeping
// the live chain flat at overlay depth 0.
//
// O(1) metadata/tip helpers (Len, Genesis, Last, Append, SetLast, Clone,
// CommitFromOverlay) charge 0 scan steps; every indexed At(i) or ForEach step
// increments BlockIterStepCount at the real execution point.
type BlockLog[T any] struct {
	prefix    *BlockLog[T]
	prefixLen int
	overrides map[int]T
	tail      []T
}

// NewBlockLog initializes an empty BlockLog with optional capacity hint.
func NewBlockLog[T any](capHint int) *BlockLog[T] {
	if capHint <= 0 {
		return &BlockLog[T]{}
	}
	return &BlockLog[T]{tail: make([]T, 0, capHint)}
}

// Len returns the number of stored blocks in O(1).
func (b *BlockLog[T]) Len() int {
	if b == nil {
		return 0
	}
	return b.prefixLen + len(b.tail)
}

func (b *BlockLog[T]) getUncounted(i int) T {
	cur := b
	for cur != nil {
		if i >= cur.prefixLen {
			return cur.tail[i-cur.prefixLen]
		}
		if cur.overrides != nil {
			if v, ok := cur.overrides[i]; ok {
				return v
			}
		}
		cur = cur.prefix
	}
	var zero T
	return zero
}

// Genesis returns block 0 in O(1) without charging a scan step.
func (b *BlockLog[T]) Genesis() (T, bool) {
	if b == nil || b.Len() == 0 {
		var zero T
		return zero, false
	}
	return b.getUncounted(0), true
}

// Last returns the latest tip block in O(1) without charging a scan step.
func (b *BlockLog[T]) Last() (T, bool) {
	if b == nil {
		var zero T
		return zero, false
	}
	n := b.Len()
	if n == 0 {
		var zero T
		return zero, false
	}
	return b.getUncounted(n - 1), true
}

// At returns the block at index i and charges 1 real execution-point step so
// any indexed loop over blocks is immediately visible to work-counter gates.
func (b *BlockLog[T]) At(i int) T {
	ncrypto.AddBlockIterSteps(1)
	if i < 0 || i >= b.Len() {
		panic("counted.BlockLog: index out of range")
	}
	return b.getUncounted(i)
}

// Append appends a newly finalized block at tip+1 in O(1).
func (b *BlockLog[T]) Append(v T) {
	b.tail = append(b.tail, v)
}

// SetLast replaces the tip entry in place in O(1) (e.g., attaching QC on tip).
func (b *BlockLog[T]) SetLast(v T) {
	n := b.Len()
	if n == 0 {
		panic("counted.BlockLog: SetLast on empty log")
	}
	if len(b.tail) > 0 {
		b.tail[len(b.tail)-1] = v
		return
	}
	if b.overrides == nil {
		b.overrides = make(map[int]T, 1)
	}
	b.overrides[n-1] = v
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
	n := b.Len()
	var steps uint64
	defer func() {
		if steps > 0 {
			ncrypto.AddBlockIterSteps(steps)
		}
	}()
	for i := fromIdx; i < n; i++ {
		steps++
		if !fn(i, b.getUncounted(i)) {
			return
		}
	}
}

// Clone returns an O(1) isolated copy-on-write overlay sharing b as a read-only
// prefix (zero O(history) slice copying on CloneForProposal / dry-run paths,
// Round-14 P0 #3).
func (b *BlockLog[T]) Clone() *BlockLog[T] {
	if b == nil {
		return NewBlockLog[T](0)
	}
	if b.prefix != nil && len(b.tail) == 0 && len(b.overrides) == 0 {
		return &BlockLog[T]{
			prefix:    b.prefix,
			prefixLen: b.prefixLen,
		}
	}
	return &BlockLog[T]{
		prefix:    b,
		prefixLen: b.Len(),
	}
}

// CommitFromOverlay folds an overlay created by b.Clone() back into b in
// O(len(dry.tail) + len(dry.overrides)) = O(1), keeping the live chain's
// BlockLog flat (prefix == nil) without ever copying historical blocks.
// Returns true if dry was a direct overlay of b and folded in place.
func (b *BlockLog[T]) CommitFromOverlay(dry *BlockLog[T]) bool {
	if b == nil || dry == nil || dry.prefix != b || dry.prefixLen != b.Len() {
		return false
	}
	if len(dry.overrides) > 0 {
		for _, idx := range ncrypto.SortedKeys(dry.overrides) {
			v := dry.overrides[idx]
			if idx >= b.prefixLen {
				b.tail[idx-b.prefixLen] = v
			} else {
				if b.overrides == nil {
					b.overrides = make(map[int]T, len(dry.overrides))
				}
				b.overrides[idx] = v
			}
		}
	}
	if len(dry.tail) > 0 {
		b.tail = append(b.tail, dry.tail...)
	}
	return true
}

// HashMap encapsulates a map[ncrypto.Hash]V so callers cannot directly range,
// alias, or return the raw map. O(1) point ops (Len, Get, Has, Set, Delete)
// charge 0 scan steps; ForEachSorted sorts all N keys and charges the full N
// up-front before visiting so early-break calls cannot hide O(N log N) work
// (Round-14 P0 #3).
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
// the full len(h.m) key-sort work up-front so breaking after 1 item cannot
// undercount O(N log N) sorting (Round-14 P0 #3).
func (h *HashMap[V]) ForEachSorted(fn func(k ncrypto.Hash, v V) bool) {
	if h == nil || len(h.m) == 0 {
		return
	}
	if h.addSteps != nil {
		h.addSteps(uint64(len(h.m)))
	}
	for _, k := range ncrypto.SortedHashKeys(h.m) {
		if !fn(k, h.m[k]) {
			break
		}
	}
}

// AddressMap encapsulates a map[ncrypto.Address]V (e.g. mempool pendingTails
// and acctTotalCost) so callers cannot range, alias, or expose the raw map
// alongside counted containers (Round-14 P0 #3).
type AddressMap[V any] struct {
	m        map[ncrypto.Address]V
	addSteps func(uint64)
}

// NewMempoolAddressMap constructs an AddressMap whose iteration charges MempoolIterSteps.
func NewMempoolAddressMap[V any](capHint int) *AddressMap[V] {
	return &AddressMap[V]{
		m:        make(map[ncrypto.Address]V, capHint),
		addSteps: ncrypto.AddMempoolIterSteps,
	}
}

func (a *AddressMap[V]) Len() int {
	if a == nil {
		return 0
	}
	return len(a.m)
}

func (a *AddressMap[V]) Get(k ncrypto.Address) (V, bool) {
	if a == nil {
		var zero V
		return zero, false
	}
	v, ok := a.m[k]
	return v, ok
}

func (a *AddressMap[V]) Set(k ncrypto.Address, v V) {
	a.m[k] = v
}

func (a *AddressMap[V]) Delete(k ncrypto.Address) {
	if a == nil {
		return
	}
	delete(a.m, k)
}

func (a *AddressMap[V]) Clear() {
	if a == nil {
		return
	}
	clear(a.m)
}

// ForEachSorted visits all entries in canonical sorted address order and
// charges the full len(a.m) key-sort work up-front.
func (a *AddressMap[V]) ForEachSorted(fn func(k ncrypto.Address, v V) bool) {
	if a == nil || len(a.m) == 0 {
		return
	}
	if a.addSteps != nil {
		a.addSteps(uint64(len(a.m)))
	}
	for _, k := range ncrypto.SortedAddressKeys(a.m) {
		if !fn(k, a.m[k]) {
			break
		}
	}
}

// AccountNonceMap encapsulates a per-account nonce-indexed mempool table
// (map[ncrypto.Address]map[uint64]V) so callers cannot range all accounts
// directly. O(1) point ops (Get, Set, Delete, AccountCount, AccountLen) charge
// 0 scan steps; ALL sorting/iteration methods (SortedAccountNonces,
// ForEachAccountEntrySorted, SortedAccounts, ForEachAllAccountsSorted) charge
// MempoolAcctSteps up-front for the keys sorted (Round-14 P0 #3).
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

// SortedAccountNonces returns the sorted nonces for a single account and
// charges MempoolAcctSteps for all len(acct) nonces sorted (Round-14 P0 #3).
func (a *AccountNonceMap[V]) SortedAccountNonces(addr ncrypto.Address) []uint64 {
	if a == nil {
		return nil
	}
	acct := a.m[addr]
	if len(acct) == 0 {
		return nil
	}
	ncrypto.AddMempoolAcctSteps(uint64(len(acct)))
	return ncrypto.SortedKeys(acct)
}

// ForEachAccountEntrySorted visits all entries for a single account in
// ascending nonce order and charges MempoolAcctSteps for all len(acct) nonces
// sorted up-front (Round-14 P0 #3).
func (a *AccountNonceMap[V]) ForEachAccountEntrySorted(addr ncrypto.Address, fn func(nonce uint64, v V) bool) {
	if a == nil {
		return
	}
	acct := a.m[addr]
	if len(acct) == 0 {
		return
	}
	ncrypto.AddMempoolAcctSteps(uint64(len(acct)))
	for _, nonce := range ncrypto.SortedKeys(acct) {
		if !fn(nonce, acct[nonce]) {
			break
		}
	}
}

// SortedAccounts returns all distinct account addresses present in a in
// canonical sorted order and charges 1 MempoolAcctStep per account sorted.
func (a *AccountNonceMap[V]) SortedAccounts() []ncrypto.Address {
	if a == nil || len(a.m) == 0 {
		return nil
	}
	addrs := ncrypto.SortedAddressKeys(a.m)
	ncrypto.AddMempoolAcctSteps(uint64(len(addrs)))
	return addrs
}

// ForEachAllAccountsSorted visits every entry across all accounts in canonical
// sorted (address, nonce) order and charges MempoolAcctSteps up-front for the
// sorted accounts and each sorted account's nonce table.
func (a *AccountNonceMap[V]) ForEachAllAccountsSorted(fn func(addr ncrypto.Address, nonce uint64, v V) bool) {
	if a == nil || len(a.m) == 0 {
		return
	}
	addrs := ncrypto.SortedAddressKeys(a.m)
	ncrypto.AddMempoolAcctSteps(uint64(len(addrs)))
	for _, addr := range addrs {
		acct := a.m[addr]
		if len(acct) == 0 {
			continue
		}
		ncrypto.AddMempoolAcctSteps(uint64(len(acct)))
		nonces := ncrypto.SortedKeys(acct)
		for _, nonce := range nonces {
			if !fn(addr, nonce, acct[nonce]) {
				return
			}
		}
	}
}

// IndexedHeap encapsulates an indexed binary min-heap (such as mempool
// pendingTailHeap and queuedHeap) so callers cannot range, index, or alias the
// underlying slice (compiler-enforced encapsulation, Round-14 P0 #3).
type IndexedHeap[T comparable] struct {
	items    []T
	less     func(a, b T) bool
	getIndex func(v T) int
	setIndex func(v T, idx int)
	onStep   func()
}

// NewIndexedHeap constructs an IndexedHeap with comparator, index accessors,
// and optional per-comparison/swap step hook.
func NewIndexedHeap[T comparable](
	less func(a, b T) bool,
	getIndex func(v T) int,
	setIndex func(v T, idx int),
	onStep func(),
) *IndexedHeap[T] {
	return &IndexedHeap[T]{
		less:     less,
		getIndex: getIndex,
		setIndex: setIndex,
		onStep:   onStep,
	}
}

func (h *IndexedHeap[T]) step() {
	if h.onStep != nil {
		h.onStep()
	}
}

func (h *IndexedHeap[T]) Len() int {
	if h == nil {
		return 0
	}
	return len(h.items)
}

func (h *IndexedHeap[T]) Peek() (T, bool) {
	if h == nil || len(h.items) == 0 {
		var zero T
		return zero, false
	}
	h.step()
	return h.items[0], true
}

// PeekMinExcludingRoot returns the minimum element in O(1) assuming at most
// one element (the root) can match exclude(v) — specifically used by
// pendingTailHeap where each sender has at most one tail entry, so if root is
// excluded, the minimum is strictly min(items[1], items[2]).
func (h *IndexedHeap[T]) PeekMinExcludingRoot(exclude func(T) bool) (T, bool) {
	if h == nil || len(h.items) == 0 {
		var zero T
		return zero, false
	}
	h.step()
	root := h.items[0]
	if !exclude(root) {
		return root, true
	}
	var best T
	var hasBest bool
	if len(h.items) > 1 {
		h.step()
		best = h.items[1]
		hasBest = true
	}
	if len(h.items) > 2 {
		h.step()
		right := h.items[2]
		if !hasBest || h.less(right, best) {
			best = right
			hasBest = true
		}
	}
	return best, hasBest
}

func (h *IndexedHeap[T]) swap(i, j int) {
	h.items[i], h.items[j] = h.items[j], h.items[i]
	h.setIndex(h.items[i], i)
	h.setIndex(h.items[j], j)
	h.step()
}

func (h *IndexedHeap[T]) siftUp(i int) {
	for i > 0 {
		parent := (i - 1) / 2
		h.step()
		if !h.less(h.items[i], h.items[parent]) {
			break
		}
		h.swap(i, parent)
		i = parent
	}
}

func (h *IndexedHeap[T]) siftDown(i int) {
	n := len(h.items)
	for {
		left := 2*i + 1
		if left >= n {
			break
		}
		smallest := left
		right := left + 1
		if right < n {
			h.step()
			if h.less(h.items[right], h.items[left]) {
				smallest = right
			}
		}
		h.step()
		if !h.less(h.items[smallest], h.items[i]) {
			break
		}
		h.swap(i, smallest)
		i = smallest
	}
}

func (h *IndexedHeap[T]) Push(v T) {
	idx := len(h.items)
	h.items = append(h.items, v)
	h.setIndex(v, idx)
	h.step()
	h.siftUp(idx)
}

func (h *IndexedHeap[T]) Remove(v T) bool {
	if h == nil {
		return false
	}
	idx := h.getIndex(v)
	n := len(h.items)
	if idx < 0 || idx >= n || h.items[idx] != v {
		return false
	}
	last := n - 1
	if idx != last {
		h.swap(idx, last)
	}
	var zero T
	h.items[last] = zero
	h.items = h.items[:last]
	h.setIndex(v, -1)
	if idx < len(h.items) {
		h.siftDown(idx)
		h.siftUp(idx)
	}
	return true
}

// FIFOQueue encapsulates a strict FIFO ring/head queue (e.g. Chain.txIndexQueue)
// exposing ONLY O(1) Enqueue, Peek, Dequeue, Len, and Clear — zero raw slice
// iteration or random indexing (compiler-enforced encapsulation, Round-14 P0 #3).
type FIFOQueue[T any] struct {
	items []T
	head  int
}

func NewFIFOQueue[T any]() *FIFOQueue[T] {
	return &FIFOQueue[T]{}
}

func (q *FIFOQueue[T]) Len() int {
	if q == nil {
		return 0
	}
	return len(q.items) - q.head
}

func (q *FIFOQueue[T]) Enqueue(v T) {
	q.items = append(q.items, v)
}

func (q *FIFOQueue[T]) Peek() (T, bool) {
	if q == nil || q.head >= len(q.items) {
		var zero T
		return zero, false
	}
	return q.items[q.head], true
}

func (q *FIFOQueue[T]) Dequeue() (T, bool) {
	if q == nil || q.head >= len(q.items) {
		var zero T
		return zero, false
	}
	v := q.items[q.head]
	var zero T
	q.items[q.head] = zero
	q.head++
	if q.head == len(q.items) {
		q.items = q.items[:0]
		q.head = 0
	} else if q.head >= 64 && q.head*2 >= len(q.items) {
		n := copy(q.items, q.items[q.head:])
		clear(q.items[n:])
		q.items = q.items[:n]
		q.head = 0
	}
	return v, true
}

func (q *FIFOQueue[T]) Clear() {
	if q == nil {
		return
	}
	clear(q.items)
	q.items = q.items[:0]
	q.head = 0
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
	defer func() {
		if steps > 0 {
			ncrypto.AddAccountTableSteps(steps)
		}
	}()
	for b := 0; b < len(s.buckets); b++ {
		data := s.buckets[b]
		steps += 1 + uint64(len(data)/56)
		if !fn(b, data) {
			return
		}
	}
}
