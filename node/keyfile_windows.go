//go:build windows

package node

import "os"

func checkKeyFileUID(_ uint32, _ int, _ string) error {
	return nil
}

func checkKeyFileOwnershipAndPerms(_ os.FileInfo, _ string) error {
	return nil
}
