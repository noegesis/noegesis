package main

import (
	"fmt"
	"os"

	"github.com/noegesis/noegesis/sim"
)

func main() {
	report, err := sim.RunFullScenario()
	if err != nil {
		fmt.Fprintf(os.Stderr, "noegesis-sim error: %v\n", err)
		os.Exit(1)
	}
	fmt.Print(report.FormatSummary())
}
