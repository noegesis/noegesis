package main

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/noegesis/noegesis/evalvm"
)

func diskBench(weights *evalvm.Weights, parent, layout string) (any, error) {
	if layout != "chunks" && layout != "tensors" {
		return nil, fmt.Errorf("disk layout must be chunks or tensors")
	}
	root, err := os.MkdirTemp(parent, "d2-disk-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(root)

	start := time.Now()
	for index, t := range weights.Tensors {
		path := filepath.Join(root, strconv.Itoa(index))
		if layout == "chunks" {
			if err := writeChunkFiles(path, t); err != nil {
				return nil, err
			}
		} else if err := writeTensorFile(path, t); err != nil {
			return nil, err
		}
	}
	writeSec := time.Since(start).Seconds()

	var bytesRead, inodes uint64
	start = time.Now()
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		inodes++
		if d.IsDir() {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		n, err := io.Copy(io.Discard, f)
		closeErr := f.Close()
		bytesRead += uint64(n)
		if err != nil {
			return err
		}
		return closeErr
	})
	readSec := time.Since(start).Seconds()
	if err != nil {
		return nil, err
	}
	if bytesRead != weights.TotalBytes() {
		return nil, fmt.Errorf("read %d bytes, expected %d", bytesRead, weights.TotalBytes())
	}
	unit, multiplier := "-B1", uint64(1)
	if runtime.GOOS == "darwin" {
		unit, multiplier = "-k", 1024
	}
	du, err := exec.Command("du", "-s", unit, root).Output()
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(string(du))
	if len(fields) == 0 {
		return nil, fmt.Errorf("du produced no disk usage")
	}
	used, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"layout": layout, "write_wall_seconds": writeSec, "read_wall_seconds": readSec,
		"wall_seconds": writeSec + readSec, "read_bytes": bytesRead, "allocated_bytes": used * multiplier,
		"inodes_including_directories": inodes, "du_unit_bytes": multiplier,
	}, nil
}

func writeChunkFiles(dir string, tensor evalvm.WeightTensor) error {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	for chunk := 0; chunk < tensor.NumChunks(); chunk++ {
		raw, err := tensor.ChunkBytes(uint64(chunk))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, strconv.Itoa(chunk)), raw, 0o600); err != nil {
			return err
		}
	}
	// Sync the directory once per tensor. This syncs entries and does not
	// provide the same data durability as fsync on every individual file.
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	return syncClose(f)
}

func writeTensorFile(path string, tensor evalvm.WeightTensor) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	for chunk := 0; chunk < tensor.NumChunks(); chunk++ {
		raw, err := tensor.ChunkBytes(uint64(chunk))
		if err != nil {
			f.Close()
			return err
		}
		if _, err := f.WriteAt(raw, int64(chunk)*evalvm.WeightChunkBytes); err != nil {
			f.Close()
			return err
		}
	}
	return syncClose(f)
}

func syncClose(f *os.File) error {
	err := f.Sync()
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}
