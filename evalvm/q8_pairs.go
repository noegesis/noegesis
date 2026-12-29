package evalvm

import "math/bits"

// Prepare once for many output rows. Bound the temporary space independently
// of the model: 152 blocks cover the D2 model's widest projection (4864
// inputs), using 21,888 bytes on a 64-bit target. Other shapes can use the
// original scalar kernel with the same SPEC-002 block arithmetic.
const (
	pairedQ8MaxBlocks = 152
	pairedQ8MinRows   = 64
)

type pairedQ8 struct {
	scale  int32
	offset uint64
	lanes  [8][2]uint64
}

// Let B = 2^24. Multiplying (u + B*v) by (d + B*a) puts u*a + v*d
// in the middle digit. The weight word supplies byte pairs (0,3) and
// (2,1), so prepare the corresponding activation pairs in reverse order.
func (v *pairedQ8) prepare(x Q8Block32) {
	v.scale = x.ScaleQ16
	var sum int32
	for i := range v.lanes {
		a, b, c, d := int32(x.Weights[4*i]), int32(x.Weights[4*i+1]), int32(x.Weights[4*i+2]), int32(x.Weights[4*i+3])
		v.lanes[i][0] = uint64((int64(a) << 24) + int64(d))
		v.lanes[i][1] = uint64((int64(c) << 24) + int64(b))
		sum += a + b + c + d
	}
	// XOR below maps signed w to w+128. Cancel 128*sum in the middle
	// digit and center the low digit so a negative sum cannot borrow.
	v.offset = 1<<23 - (uint64(sum*128) << 24)
}

func pairedProduct(w int32, lanes *[2]uint64) uint64 {
	u := uint32(w) ^ 0x80808080
	return uint64(u&0xff0000ff)*lanes[0] + uint64(bits.RotateLeft32(u, 16)&0xff0000ff)*lanes[1]
}

func pairedRow(w []int32, x []pairedQ8) int32 {
	var acc int64
	for i := range x {
		wv := w[i*Q8BlockWords : (i+1)*Q8BlockWords]
		xv := &x[i]
		if wv[0] == 0 || xv.scale == 0 {
			continue
		}
		blk := wv[1:]
		pairs := &xv.lanes
		sum := pairedProduct(blk[0], &pairs[0]) + pairedProduct(blk[1], &pairs[1]) +
			pairedProduct(blk[2], &pairs[2]) + pairedProduct(blk[3], &pairs[3]) +
			pairedProduct(blk[4], &pairs[4]) + pairedProduct(blk[5], &pairs[5]) +
			pairedProduct(blk[6], &pairs[6]) + pairedProduct(blk[7], &pairs[7])
		// Even for -128, |low| <= 16*255*128 < B/2 and the corrected
		// |dot| <= 32*128*128 < B/2. The high digit starts at bit 48,
		// so uint64 wrap cannot affect the signed bits 24..47.
		dot := int64((sum+xv.offset)<<16) >> 40
		combinedScale := (int64(wv[0]) * int64(xv.scale)) >> FracBits
		acc += (dot * combinedScale) >> 14
	}
	return Sat32(acc)
}

func pairedMatVec(dst, wVals []int32, rows, rowWords int, x []int32) {
	var blocks [pairedQ8MaxBlocks]pairedQ8
	xs := blocks[:len(x)/BlockSize32]
	for i := range xs {
		xs[i].prepare(QuantizeActivationBlockQ8(x[i*BlockSize32 : (i+1)*BlockSize32]))
	}
	for i := 0; i < rows; i++ {
		dst[i] = pairedRow(wVals[i*rowWords:(i+1)*rowWords], xs)
	}
}
