package evalvm

import (
	"math"
	"testing"
)

// A submitter can choose any byte, including -128, and try to make a
// negative low digit borrow into the dot or overflow the high digit.
// Use unit net scale, so even a one-bit error survives the final shift.
func TestPairedQ8HostileDigits(t *testing.T) {
	var x Q8Block32
	x.ScaleQ16 = 1 << 14
	var packed [Q8BlockWords]int32
	packed[0] = 1 << FracBits
	var prepared [1]pairedQ8
	for _, fill := range []int8{-128, 127, 0} {
		for lane := range x.Weights {
			for b := 0; b < 256; b++ {
				var want int32
				for i := range x.Weights {
					x.Weights[i] = fill
					w := int8(127)
					if fill == 0 {
						x.Weights[i] = int8(31*i - 123)
						w = int8(11*i - 128)
					}
					if i == lane {
						w = int8(b)
					}
					if i%4 == 0 {
						packed[1+i/4] = 0
					}
					packed[1+i/4] |= int32(uint8(w)) << (8 * (i % 4))
					want += int32(w) * int32(x.Weights[i])
				}
				prepared[0].prepare(x)
				if got := pairedRow(packed[:], prepared[:]); got != want {
					t.Fatalf("fill %d lane %d byte %d: got %d want %d", fill, lane, b, got, want)
				}
			}
		}
	}
}

// Compare the dispatch boundaries against the unpacked SPEC-002 operation.
// Include small non-saturating scales to expose per-block rounding changes.
func TestPairedQ8MatrixBoundaries(t *testing.T) {
	for _, rows := range []int{pairedQ8MinRows - 1, pairedQ8MinRows, pairedQ8MinRows + 1} {
		for _, n := range []int{1, 3, 28, pairedQ8MaxBlocks, pairedQ8MaxBlocks + 1} {
			x := make([]int32, n*BlockSize32)
			for i := range x {
				if i/BlockSize32%5 != 2 {
					x[i] = int32(i*1117%131071) - 65535
				}
			}
			blocks := make([]Q8Block32, rows*n)
			scales := [...]int32{0, 1, -1, 1337, -321, math.MinInt32, math.MaxInt32}
			for i := range blocks {
				blocks[i].ScaleQ16 = scales[(i/n+i%n)%len(scales)]
				if (i/n)%2 == 0 {
					blocks[i].ScaleQ16 = int32(i%8191) - 4095
				}
				for j := range blocks[i].Weights {
					blocks[i].Weights[j] = int8(i*29 + j*37 + 128)
				}
			}
			w, err := PackQ8Matrix(rows, len(x), blocks)
			if err != nil {
				t.Fatal(err)
			}
			got := make([]int32, rows)
			QMatVecQ8Packed(got, w.Values, rows, int(w.Cols), x)
			for r := range got {
				want, err := BDot32Q8(blocks[r*n:(r+1)*n], x)
				if err != nil || got[r] != want {
					t.Fatalf("rows %d blocks %d row %d: got %d want %d err %v", rows, n, r, got[r], want, err)
				}
			}
		}
	}
}

// Run both implementations on identical packed data in the same binary.
func BenchmarkQ8Projection(b *testing.B) {
	for _, shape := range []struct {
		name       string
		rows, cols int
	}{{"up", 4864, 896}, {"down", 896, 4864}} {
		stride := shape.cols / BlockSize32 * Q8BlockWords
		w := make([]int32, shape.rows*stride)
		x := make([]int32, shape.cols)
		y := make([]int32, shape.rows)
		for i := range x {
			x[i] = int32(i*1117%32768) - 16384
		}
		for i := range w {
			w[i] = int32(uint32(i) * 2654435761)
			if i%Q8BlockWords == 0 {
				w[i] = int32(i%4096) + 1
			}
		}
		b.Run(shape.name+"/scalar", func(b *testing.B) {
			for b.Loop() {
				blocks := quantizeActivationVectorQ8(x)
				for i := range y {
					y[i] = bdot32Q8PreQuantizedRow(w[i*stride:(i+1)*stride], blocks)
				}
			}
		})
		b.Run(shape.name+"/paired", func(b *testing.B) {
			for b.Loop() {
				QMatVecQ8Packed(y, w, shape.rows, stride, x)
			}
		})
	}
}
