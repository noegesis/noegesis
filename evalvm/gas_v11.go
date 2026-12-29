package evalvm

import (
	"fmt"
	"math/bits"
)

// stepOverheadGas runs after validation of the state register indices and
// uniqueness. A uint32 vocabulary times two fits in uint64.
func stepOverheadGas(p *Program) (uint64, error) {
	gas := 2 * uint64(p.VocabSize)
	for _, reg := range p.StateRegs {
		sum, ok := addCheckedU64(gas, uint64(p.RegisterDims[reg]))
		if !ok {
			return 0, fmt.Errorf("%w: step overhead gas overflow", ErrInvalidProgram)
		}
		gas = sum
	}
	return gas, nil
}

func checkedTotalGas(gasPerToken, steps uint64) (uint64, error) {
	hi, lo := bits.Mul64(gasPerToken, steps)
	if hi != 0 {
		return 0, fmt.Errorf("%w: total gas overflow", ErrInvalidProgram)
	}
	return lo, nil
}
