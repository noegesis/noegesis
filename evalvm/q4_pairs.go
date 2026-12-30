package evalvm

// Prepare once for many Q4 rows. 152 blocks cover 4864 input elements
// using 10,944 bytes of scratch space. Keep the scalar path for wider
// inputs and for matrices too small to amortize this preparation.
const (
	pairedQ4MaxBlocks = 152
	pairedQ4MinRows   = 64
)

type pairedQ4 struct {
	scale  int32
	offset uint32
	lanes  [4][4]uint32
}

// With B=2^16, (u + B*v)*(d + B*a) contributes u*a + v*d to
// the high half of a uint32. The B^2 term wraps away. Pair nibbles
// four positions apart so both weights can be extracted by one mask.
func (v *pairedQ4) prepare(x Q8Block32) {
	v.scale = x.ScaleQ16
	var sum int32
	for i := range v.lanes {
		for j := range v.lanes[i] {
			a, d := int32(x.Weights[8*i+j]), int32(x.Weights[8*i+j+4])
			v.lanes[i][j] = uint32((a << 16) + d)
			sum += a + d
		}
	}
	// XOR maps each signed nibble w to w+8. Remove the bias and
	// center the low half so it cannot borrow or carry into the dot.
	v.offset = 1<<15 - (uint32(sum*8) << 16)
}

func pairedQ4Product(w int32, x *[4]uint32) uint32 {
	u := uint32(w) ^ 0x88888888
	const mask = 0x000f000f
	return (u&mask)*x[0] + ((u>>4)&mask)*x[1] + ((u>>8)&mask)*x[2] + ((u>>12)&mask)*x[3]
}

func pairedQ4Row(w []int32, x []pairedQ4) int32 {
	var acc int64
	for i := range x {
		blk := w[i*Q4BlockWords : (i+1)*Q4BlockWords]
		xv := &x[i]
		if blk[0] == 0 || xv.scale == 0 {
			continue
		}
		pairs := &xv.lanes
		sum := pairedQ4Product(blk[1], &pairs[0]) + pairedQ4Product(blk[2], &pairs[1]) +
			pairedQ4Product(blk[3], &pairs[2]) + pairedQ4Product(blk[4], &pairs[3])
		// QuantizeActivationBlockQ8 emits only [-127,127]. Thus the low
		// sum is bounded by 16*15*127=30480, and the corrected signed
		// dot by 32*8*127=32512. Both are strictly below 2^15.
		dot := int64(int32(sum+xv.offset) >> 16)
		combinedScale := (int64(blk[0]) * int64(xv.scale)) >> FracBits
		acc += (dot * combinedScale) >> 10
	}
	return Sat32(acc)
}

func pairedQ4MatVec(dst, wVals []int32, rows, rowWords int, x []int32) {
	var blocks [pairedQ4MaxBlocks]pairedQ4
	xs := blocks[:len(x)/BlockSize32]
	for i := range xs {
		xs[i].prepare(QuantizeActivationBlockQ8(x[i*BlockSize32 : (i+1)*BlockSize32]))
	}
	for i := 0; i < rows; i++ {
		dst[i] = pairedQ4Row(wVals[i*rowWords:(i+1)*rowWords], xs)
	}
}
