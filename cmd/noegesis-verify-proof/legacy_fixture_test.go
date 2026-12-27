//go:build legacyfixture

package main

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) { os.Exit(runLegacyProof(os.Args[1:], os.Stdout, os.Stderr)) }
