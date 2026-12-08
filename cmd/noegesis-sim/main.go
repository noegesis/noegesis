package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/noegesis/noegesis/sim"
)

func printSimUsage(w io.Writer, fs *flag.FlagSet) {
	fmt.Fprintln(w, `Noegesis Protocol Regression & SPEC-005 Monte Carlo Economic Simulator

Usage:
  noegesis-sim -mode scenario
  noegesis-sim -mode montecarlo [-miners 20] [-epochs 100] [-seed 42] [-tier edge]

Flags:`)
	fs.PrintDefaults()
}

func runSimCLI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("noegesis-sim", flag.ContinueOnError)
	fs.SetOutput(stderr)
	mode := fs.String("mode", "scenario", "Simulation mode: scenario (3-epoch regression harness) or montecarlo (parameterized SPEC-005 economic simulation)")
	miners := fs.Int("miners", 20, "Monte Carlo: number of competing miners")
	epochs := fs.Int("epochs", 100, "Monte Carlo: number of epochs to simulate")
	seed := fs.Uint64("seed", 42, "Monte Carlo: deterministic PRNG seed")
	tier := fs.String("tier", "edge", "Monte Carlo: compute tier (edge|desktop|flagship)")
	examBatches := fs.Int("exam-batches", 32, "Monte Carlo: number of 4 KiB paired exam batches (SPEC-005 default: 32)")
	examNoise := fs.Float64("exam-noise", 180000, "Monte Carlo: per-batch evaluation noise stddev in micro-nats")
	paretoAlpha := fs.Float64("pareto-alpha", 1.5, "Monte Carlo: Pareto shape alpha for miner compute distribution")
	grieferRate := fs.Float64("griefer-rate", 0.20, "Monte Carlo: per-epoch probability of free-slot Sybil griefing wave")
	zeroPremine := fs.Bool("zero-premine", true, "Monte Carlo: start all miners at strictly 0 NOE")
	fs.Usage = func() {
		printSimUsage(stderr, fs)
	}

	if len(args) == 0 {
		printSimUsage(stderr, fs)
		return 2
	}
	if args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fs.SetOutput(stdout)
		printSimUsage(stdout, fs)
		return 0
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	switch *mode {
	case "scenario":
		report, err := sim.RunFullScenario()
		if err != nil {
			fmt.Fprintf(stderr, "noegesis-sim error: %v\n", err)
			return 1
		}
		fmt.Fprint(stdout, report.FormatSummary())
		return 0
	case "montecarlo":
		cfg := sim.DefaultMonteCarloConfig()
		cfg.Miners = *miners
		cfg.Epochs = *epochs
		cfg.Seed = *seed
		cfg.Tier = *tier
		cfg.ExamBatches = *examBatches
		cfg.ExamNoiseMicroNats = *examNoise
		cfg.ComputeParetoAlpha = *paretoAlpha
		cfg.GrieferRate = *grieferRate
		cfg.ZeroPremine = *zeroPremine

		rep, err := sim.RunMonteCarlo(cfg)
		if err != nil {
			fmt.Fprintf(stderr, "noegesis-sim error: %v\n", err)
			return 1
		}
		fmt.Fprint(stdout, rep.FormatSummary())
		return 0
	default:
		fmt.Fprintf(stderr, "noegesis-sim error: unknown -mode %q (want scenario|montecarlo)\n", *mode)
		return 2
	}
}

func main() {
	os.Exit(runSimCLI(os.Args[1:], os.Stdout, os.Stderr))
}
