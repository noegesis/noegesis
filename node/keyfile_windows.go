//go:build windows

package node

import "os"

func openSecretKeyFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY, 0)
}

func checkKeyFileUID(_ uint32, _ int, _ string) error {
	return nil
}

func checkKeyFileOwnershipAndPerms(_ os.FileInfo, _ string) error {
	return nil
}
