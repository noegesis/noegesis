package crypto

import "sync"

// trie32WorkMetrics counts actual Trie32 node visits at the real execution
// points inside Get, Set, Delete, ForEachSorted, Iter, and Trie32Builder.Set
// (strictly non-consensus diagnostic telemetry for deterministic complexity
// gates, Round-12 P0 #3).
var trie32WorkMetrics struct {
	mu         sync.Mutex
	nodeVisits uint64
}

func addTrie32NodeVisits(n uint64) {
	if n == 0 {
		return
	}
	trie32WorkMetrics.mu.Lock()
	trie32WorkMetrics.nodeVisits += n
	trie32WorkMetrics.mu.Unlock()
}

// Trie32NodeVisitCount returns the cumulative number of Trie32 nodes visited
// across all Trie32 operations in this process.
func Trie32NodeVisitCount() uint64 {
	trie32WorkMetrics.mu.Lock()
	n := trie32WorkMetrics.nodeVisits
	trie32WorkMetrics.mu.Unlock()
	return n
}

// Trie32 is an immutable, structurally-shared persistent 16-way compressed
// radix trie keyed by 32-byte fixed keys (Address or Hash).
//
// Properties:
//   - Immutable / persistent: Set and Delete copy only nodes along the O(log16 N)
//     root-to-leaf path (typically 3-5 nodes for 2k-1M uniformly distributed keys),
//     sharing all untouched subtrees with previous snapshots.
//   - Lock-free concurrent reads: any published *Trie32[V] can be read safely by
//     unlimited goroutines with zero locks and zero data races.
//   - Deterministic sorted iteration: big-endian nibble branching (0..15) visits
//     all keys in exact ascending lexicographical byte order with zero sorting
//     and zero map iteration (Consensus Invariant #4).
type Trie32[V any] struct {
	root *trie32Node[V]
	size int
}

type trie32Node[V any] struct {
	isLeaf     bool
	childCount uint8
	key        [32]byte
	val        V
	children   [16]*trie32Node[V]
}

func trie32NibbleAt(key [32]byte, depth int) byte {
	b := key[depth>>1]
	if depth&1 == 0 {
		return b >> 4
	}
	return b & 0x0f
}

// Len returns the number of keys stored in t (0 for nil).
func (t *Trie32[V]) Len() int {
	if t == nil {
		return 0
	}
	return t.size
}

// Get looks up key in O(depth) with zero allocations. Safe on nil receiver.
func (t *Trie32[V]) Get(key [32]byte) (V, bool) {
	if t == nil {
		var zero V
		return zero, false
	}
	var visits uint64
	cur := t.root
	for depth := 0; cur != nil; depth++ {
		visits++
		if cur.isLeaf {
			addTrie32NodeVisits(visits)
			if cur.key == key {
				return cur.val, true
			}
			var zero V
			return zero, false
		}
		cur = cur.children[trie32NibbleAt(key, depth)]
	}
	addTrie32NodeVisits(visits)
	var zero V
	return zero, false
}

// Set returns a new *Trie32[V] with key mapped to val, leaving t untouched.
// Safe on nil receiver.
func (t *Trie32[V]) Set(key [32]byte, val V) *Trie32[V] {
	var oldRoot *trie32Node[V]
	oldSize := 0
	if t != nil {
		oldRoot = t.root
		oldSize = t.size
	}
	var visits uint64
	newRoot, added := trie32SetNode(oldRoot, 0, key, val, &visits)
	addTrie32NodeVisits(visits)
	newSize := oldSize
	if added {
		newSize++
	}
	return &Trie32[V]{
		root: newRoot,
		size: newSize,
	}
}

func trie32SetNode[V any](n *trie32Node[V], depth int, key [32]byte, val V, visits *uint64) (*trie32Node[V], bool) {
	*visits++
	if n == nil {
		return &trie32Node[V]{isLeaf: true, key: key, val: val}, true
	}
	if n.isLeaf {
		if n.key == key {
			return &trie32Node[V]{isLeaf: true, key: key, val: val}, false
		}
		br := &trie32Node[V]{}
		n1 := trie32NibbleAt(n.key, depth)
		n2 := trie32NibbleAt(key, depth)
		if n1 != n2 {
			br.children[n1] = n
			br.children[n2] = &trie32Node[V]{isLeaf: true, key: key, val: val}
			br.childCount = 2
			return br, true
		}
		child, added := trie32SetNode(n, depth+1, key, val, visits)
		br.children[n1] = child
		br.childCount = 1
		return br, added
	}
	nib := trie32NibbleAt(key, depth)
	newChild, added := trie32SetNode(n.children[nib], depth+1, key, val, visits)
	cp := *n
	if cp.children[nib] == nil {
		cp.childCount++
	}
	cp.children[nib] = newChild
	return &cp, added
}

// Delete returns a new *Trie32[V] without key, leaving t untouched.
// If key is absent, returns t unchanged with zero allocations.
func (t *Trie32[V]) Delete(key [32]byte) *Trie32[V] {
	if t == nil || t.root == nil {
		return t
	}
	var visits uint64
	newRoot, deleted := trie32DeleteNode(t.root, 0, key, &visits)
	addTrie32NodeVisits(visits)
	if !deleted {
		return t
	}
	if newRoot == nil {
		return nil
	}
	return &Trie32[V]{
		root: newRoot,
		size: t.size - 1,
	}
}

func trie32DeleteNode[V any](n *trie32Node[V], depth int, key [32]byte, visits *uint64) (*trie32Node[V], bool) {
	*visits++
	if n == nil {
		return nil, false
	}
	if n.isLeaf {
		if n.key == key {
			return nil, true
		}
		return n, false
	}
	nib := trie32NibbleAt(key, depth)
	oldChild := n.children[nib]
	if oldChild == nil {
		return n, false
	}
	newChild, deleted := trie32DeleteNode(oldChild, depth+1, key, visits)
	if !deleted {
		return n, false
	}
	cp := *n
	cp.children[nib] = newChild
	if newChild == nil {
		cp.childCount--
	}
	if cp.childCount == 0 {
		return nil, true
	}
	if cp.childCount == 1 {
		for i := 0; i < 16; i++ {
			if only := cp.children[i]; only != nil {
				if only.isLeaf {
					return only, true
				}
				break
			}
		}
	}
	return &cp, true
}

// ForEachSorted visits every (key, value) pair in ascending lexicographical
// byte order. Returning false from fn stops iteration early.
func (t *Trie32[V]) ForEachSorted(fn func(key [32]byte, val V) bool) {
	if t == nil || t.root == nil {
		return
	}
	var visits uint64
	trie32Walk(t.root, fn, &visits)
	addTrie32NodeVisits(visits)
}

func trie32Walk[V any](n *trie32Node[V], fn func(key [32]byte, val V) bool, visits *uint64) bool {
	if n == nil {
		return true
	}
	*visits++
	if n.isLeaf {
		return fn(n.key, n.val)
	}
	for i := 0; i < 16; i++ {
		if child := n.children[i]; child != nil {
			if !trie32Walk(child, fn, visits) {
				return false
			}
		}
	}
	return true
}

type trie32IterFrame[V any] struct {
	node *trie32Node[V]
	idx  int
}

// Trie32Iter iterates a *Trie32[V] in exact ascending [32]byte order without
// per-step heap allocations.
type Trie32Iter[V any] struct {
	stack  [65]trie32IterFrame[V]
	top    int
	key    [32]byte
	val    V
	valid  bool
	visits uint64
}

// Iter initializes a sorted iterator positioned before the first element.
// Call Next() to advance to the first element.
func (t *Trie32[V]) Iter() *Trie32Iter[V] {
	it := &Trie32Iter[V]{}
	if t != nil && t.root != nil {
		it.stack[0] = trie32IterFrame[V]{node: t.root, idx: 0}
		it.top = 1
	}
	return it
}

// IterPrefixByte initializes a sorted iterator visiting ONLY keys with
// key[0] == prefix in exact ascending [32]byte order (O(1) descent to the
// 1/256 subtree).
func (t *Trie32[V]) IterPrefixByte(prefix byte) *Trie32Iter[V] {
	it := &Trie32Iter[V]{}
	if t == nil || t.root == nil {
		return it
	}
	r := t.root
	if r.isLeaf {
		if r.key[0] == prefix {
			it.stack[0] = trie32IterFrame[V]{node: r, idx: 0}
			it.top = 1
		}
		return it
	}
	c1 := r.children[prefix>>4]
	if c1 == nil {
		return it
	}
	if c1.isLeaf {
		if c1.key[0] == prefix {
			it.stack[0] = trie32IterFrame[V]{node: c1, idx: 0}
			it.top = 1
		}
		return it
	}
	c2 := c1.children[prefix&0x0f]
	if c2 != nil {
		it.stack[0] = trie32IterFrame[V]{node: c2, idx: 0}
		it.top = 1
	}
	return it
}

// Next advances the iterator to the next key in ascending byte order.
func (it *Trie32Iter[V]) Next() bool {
	for it.top > 0 {
		f := &it.stack[it.top-1]
		n := f.node
		it.visits++
		if n.isLeaf {
			it.key = n.key
			it.val = n.val
			it.valid = true
			it.top--
			if it.visits >= 256 {
				addTrie32NodeVisits(it.visits)
				it.visits = 0
			}
			return true
		}
		advanced := false
		for f.idx < 16 {
			child := n.children[f.idx]
			f.idx++
			if child != nil {
				it.stack[it.top] = trie32IterFrame[V]{node: child, idx: 0}
				it.top++
				advanced = true
				break
			}
		}
		if !advanced {
			it.top--
		}
	}
	if it.visits > 0 {
		addTrie32NodeVisits(it.visits)
		it.visits = 0
	}
	it.valid = false
	return false
}

// Valid reports whether the iterator is currently positioned at an element.
func (it *Trie32Iter[V]) Valid() bool { return it.valid }

// Key returns the current element's 32-byte key.
func (it *Trie32Iter[V]) Key() [32]byte { return it.key }

// Value returns the current element's value.
func (it *Trie32Iter[V]) Value() V { return it.val }

// Trie32Builder constructs an immutable *Trie32[V] in bulk (e.g., genesis or
// startup seeding) by mutating private unshared nodes before sealing, avoiding
// O(N * depth) throwaway copy-on-write allocations during initial load.
type Trie32Builder[V any] struct {
	root   *trie32Node[V]
	size   int
	sealed bool
	visits uint64
}

// Set inserts or updates key inside the unsealed builder.
func (b *Trie32Builder[V]) Set(key [32]byte, val V) {
	if b.sealed {
		panic("crypto: Trie32Builder used after Build")
	}
	var added bool
	b.root, added = trie32SetNodeMut(b.root, 0, key, val, &b.visits)
	if added {
		b.size++
	}
}

// Build seals the builder and returns the resulting immutable *Trie32[V].
func (b *Trie32Builder[V]) Build() *Trie32[V] {
	b.sealed = true
	if b.visits > 0 {
		addTrie32NodeVisits(b.visits)
		b.visits = 0
	}
	if b.root == nil {
		return nil
	}
	return &Trie32[V]{
		root: b.root,
		size: b.size,
	}
}

func trie32SetNodeMut[V any](n *trie32Node[V], depth int, key [32]byte, val V, visits *uint64) (*trie32Node[V], bool) {
	*visits++
	if n == nil {
		return &trie32Node[V]{isLeaf: true, key: key, val: val}, true
	}
	if n.isLeaf {
		if n.key == key {
			n.val = val
			return n, false
		}
		br := &trie32Node[V]{}
		n1 := trie32NibbleAt(n.key, depth)
		n2 := trie32NibbleAt(key, depth)
		if n1 != n2 {
			br.children[n1] = n
			br.children[n2] = &trie32Node[V]{isLeaf: true, key: key, val: val}
			br.childCount = 2
			return br, true
		}
		child, added := trie32SetNodeMut(n, depth+1, key, val, visits)
		br.children[n1] = child
		br.childCount = 1
		return br, added
	}
	nib := trie32NibbleAt(key, depth)
	hadChild := n.children[nib] != nil
	newChild, added := trie32SetNodeMut(n.children[nib], depth+1, key, val, visits)
	if !hadChild {
		n.childCount++
	}
	n.children[nib] = newChild
	return n, added
}
