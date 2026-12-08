//go:build !unix

package main

import (
	"sync"
)

var walletProcessMu sync.Mutex

func lockWalletFile(_ string) (func(), error) {
	walletProcessMu.Lock()
	return func() { walletProcessMu.Unlock() }, nil
}
