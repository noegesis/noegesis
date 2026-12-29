//go:build legacyfixture

package main

import (
	"os"
	"testing"
)

// The old CLI is available only in a specially built test executable.
func TestMain(m *testing.M) { os.Exit(runLegacyCLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }
