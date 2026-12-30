package evalvm

import (
	"math"
	"testing"
)

// A miner controls every nibble. Exercise both signs at every lane under
// extreme low-half sums. With unit net scale, a carry changes the result.
func TestPairedQ4HostileDigits(t *testing.T) {
	for _, fill := range []int8{-127, 127, 0} {
		for _, weight := range []int8{-8, 7} {
			for lane := 0; lane < BlockSize32; lane++ {
				for digit := int8(-8); digit <= 7; digit++ {
					var x Q8Block32
					x.ScaleQ16 = 1 << 10
					var vals [BlockSize32]int8
					var want int32
					for i := range vals {
						vals[i], x.Weights[i] = weight, fill
						if fill == 0 {
							x.Weights[i] = int8((37*i+19)%255 - 127)
						}
						if i == lane {
							vals[i] = digit
						}
						want += int32(vals[i]) * int32(x.Weights[i])
					}
					w, err := PackQ4Matrix(1, BlockSize32, []Q4Block32{PackQ4Block32(Scale, vals)})
					if err != nil {
						t.Fatal(err)
					}
					var prepared [1]pairedQ4
					prepared[0].prepare(x)
					if got := pairedQ4Row(w.Values, prepared[:]); got != want {
						t.Fatalf("fill=%d weight=%d lane=%d digit=%d got=%d want=%d", fill, weight, lane, digit, got, want)
					}
				}
			}
		}
	}
}

func TestPairedQ4MatrixBoundaries(t *testing.T) {
	for _, rows := range []int{pairedQ4MinRows - 1, pairedQ4MinRows, pairedQ4MinRows + 1} {
		for _, n := range []int{1, 3, 28, pairedQ4MaxBlocks, pairedQ4MaxBlocks + 1} {
			x := make([]int32, n*BlockSize32)
			for i := range x {
				if i/BlockSize32%5 != 2 {
					x[i] = int32(i*1117%131071) - 65535
				}
			}
			if n > 1 {
				x[BlockSize32] = math.MinInt32
				x[BlockSize32+1] = math.MaxInt32
			}
			blocks := make([]Q4Block32, rows*n)
			scales := [...]int32{0, 1, -1, 1337, -321, math.MinInt32, math.MaxInt32}
			for i := range blocks {
				blocks[i].ScaleQ16 = scales[(i/n+i%n)%len(scales)]
				if (i/n)%2 == 0 {
					blocks[i].ScaleQ16 = int32(i%8191) - 4095
				}
				for j := range blocks[i].Packed {
					blocks[i].Packed[j] = byte(i*29 + j*37 + 128)
				}
			}
			w, err := PackQ4Matrix(rows, len(x), blocks)
			if err != nil {
				t.Fatal(err)
			}
			got := make([]int32, rows)
			QMatVecQ4Packed(got, w.Values, rows, int(w.Cols), x)
			for r := range got {
				want, err := BDot32Q4(blocks[r*n:(r+1)*n], x)
				if err != nil || got[r] != want {
					t.Fatalf("rows %d blocks %d row %d: got %d want %d err %v", rows, n, r, got[r], want, err)
				}
			}
		}
	}
}

// Run both implementations on identical packed data in the same binary.
func BenchmarkQ4Projection(b *testing.B) {
	for _, shape := range []struct {
		name       string
		rows, cols int
	}{{"up", 4864, 896}, {"down", 896, 4864}} {
		stride := shape.cols / BlockSize32 * Q4BlockWords
		w := make([]int32, shape.rows*stride)
		x := make([]int32, shape.cols)
		y := make([]int32, shape.rows)
		for i := range x {
			x[i] = int32(i*1117%32768) - 16384
		}
		for i := range w {
			w[i] = int32(uint32(i) * 2654435761)
			if i%Q4BlockWords == 0 {
				w[i] = int32(i%4096) + 1
			}
		}
		b.Run(shape.name+"/scalar", func(b *testing.B) {
			for b.Loop() {
				blocks := quantizeActivationVectorQ8(x)
				for i := range y {
					y[i] = bdot32Q4PreQuantizedRow(w[i*stride:(i+1)*stride], blocks)
				}
			}
		})
		b.Run(shape.name+"/paired", func(b *testing.B) {
			for b.Loop() {
				QMatVecQ4Packed(y, w, shape.rows, stride, x)
			}
		})
	}
}

// Independently choose the sign of each packed digit. The lower three
// convolution coefficients can have different signs even when the true
// dot cancels, so a carry or borrow into digit 3 must be observable.
func TestPairedQ4CrossDigitCarries(t *testing.T) {
	for wm := 0; wm < 16; wm++ {
		var vals [BlockSize32]int8
		for j := range vals {
			vals[j] = -8
			if wm&(1<<((j/4)%4)) != 0 {
				vals[j] = 7
			}
		}
		w, err := PackQ4Matrix(1, BlockSize32, []Q4Block32{PackQ4Block32(Scale, vals)})
		if err != nil {
			t.Fatal(err)
		}
		for am := 0; am < 16; am++ {
			x := Q8Block32{ScaleQ16: 1 << 10}
			var want int32
			for j, v := range vals {
				x.Weights[j] = -127
				if am&(1<<((j/4)%4)) != 0 {
					x.Weights[j] = 127
				}
				want += int32(v) * int32(x.Weights[j])
			}
			var blocks [1]pairedQ4
			blocks[0].prepare(x)
			if got := pairedQ4Row(w.Values, blocks[:]); got != want {
				t.Fatalf("weight mask=%04b activation mask=%04b: got %d want %d", wm, am, got, want)
			}
		}
	}
}
