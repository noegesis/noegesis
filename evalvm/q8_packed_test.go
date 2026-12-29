package evalvm

import (
	"math"
	"testing"
)

// A peer can put a high bit in any byte of a packed Q8 word, including
// -128. Verify every byte with its neighbours nonzero so that bits leaking
// across lanes cannot pass by accident.
func TestPackedQ8SignedBytes(t *testing.T) {
	for lane := 0; lane < 4; lane++ {
		for v := 0; v < 256; v++ {
			x := [4]int8{-128, 127, -101, 33}
			w := [4]int8{3, -128, 127, -13}
			w[lane] = int8(v)
			var want int32
			var word uint32
			for j, b := range w {
				word |= uint32(uint8(b)) << uint(8*j)
				want += int32(b) * int32(x[j])
			}
			if got := dot4Q8(int32(word), x[:]); got != want {
				t.Fatalf("lane %d byte %d got %d want %d", lane, v, got, want)
			}
		}
	}
}

func TestPackedQ8AdversarialRows(t *testing.T) {
	for _, cols := range []int{32, 96, 896, 4864} {
		const rows = 6
		n := cols / BlockSize32
		blocks := make([]Q8Block32, rows*n)
		scales := []int32{0, -1, 1337, math.MinInt32, math.MaxInt32, 65536, 18765}
		for i := range blocks {
			blocks[i].ScaleQ16 = scales[i%len(scales)]
			for j := range blocks[i].Weights {
				blocks[i].Weights[j] = int8(i*29 + j*37 + 128)
			}
		}
		w, err := PackQ8Matrix(rows, cols, blocks)
		if err != nil {
			t.Fatal(err)
		}
		x := make([]int32, cols)
		for trial := 0; trial < 3; trial++ {
			for i := range x {
				switch trial {
				case 1:
					x[i] = int32(i*1117%131071) - 65535
				case 2:
					x[i] = scales[(i+i/32)%len(scales)]
				}
			}
			got := make([]int32, rows)
			QMatVecQ8Packed(got, w.Values, rows, int(w.Cols), x)
			for r := range got {
				want, err := BDot32Q8(blocks[r*n:(r+1)*n], x)
				if err != nil || want != got[r] {
					t.Fatalf("cols %d trial %d row %d got %d want %d err %v", cols, trial, r, got[r], want, err)
				}
			}
		}
	}
}
