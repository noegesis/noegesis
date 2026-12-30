package evalvm

// Prepare once for many Q4 rows. 152 blocks cover 4864 input elements
// using 12,160 bytes of scratch space. Keep the scalar path for wider
// inputs and for matrices too small to amortize this preparation.
const (
	pairedQ4MaxBlocks = 152
	pairedQ4MinRows   = 64
)

type pairedQ4 struct {
	scale  int32
	offset uint64
	lanes  [2][4]uint64
}

// With B=2^16, put weights four nibbles apart into the four base-B
// digits. Reverse the corresponding activations so the coefficient of
// B^3 in their product is the desired dot. All higher terms wrap away.
func (v *pairedQ4) prepare(x Q8Block32) {
	v.scale = x.ScaleQ16
	var sum uint64
	for i := range v.lanes {
		for j := range v.lanes[i] {
			k := 16*i + j
			lane := uint64(int64(x.Weights[k])<<48 + int64(x.Weights[k+4])<<32 +
				int64(x.Weights[k+8])<<16 + int64(x.Weights[k+12]))
			v.lanes[i][j] = lane
			sum += lane
		}
	}
	// XOR below biases every signed nibble by 8. Cancel the bias in
	// *all* digits before centering the lower three to prevent borrows.
	v.offset = 0x0000800080008000 - 0x0008000800080008*sum
}

func pairedQ4Product(lo, hi int32, x *[4]uint64) uint64 {
	u := (uint64(uint32(lo)) | uint64(uint32(hi))<<32) ^ 0x8888888888888888
	const mask = 0x000f000f000f000f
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
		sum := pairedQ4Product(blk[1], blk[2], &pairs[0]) + pairedQ4Product(blk[3], blk[4], &pairs[1])
		// Digit j=0..3 sums 8*(j+1) signed products. Each has magnitude
		// at most 8*127, so even the top digit fits (32512 < 2^15).
		// The centered lower digits stay in [0,65535] without carries.
		dot := int64(sum+xv.offset) >> 48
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
