//go:build windows

package node

import "errors"

func createTestFIFO(_ string) error {
	return errors.New("FIFO not supported on Windows")
}
