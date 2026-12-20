//go:build !windows

package p2p

import (
	"errors"
	"syscall"
)

const handshakeReset = syscall.ECONNRESET

func isHandshakeReset(err error) bool {
	return errors.Is(err, handshakeReset) || errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.EPIPE)
}
