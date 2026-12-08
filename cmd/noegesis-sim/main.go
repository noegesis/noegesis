package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/noegesis/noegesis/sim"
)

func main() {
	mode := flag.String("mode", "scenario", "Simulation mode: scenario (3-epoch regression harness) or montecarlo (parameterized SPEC-005 economic simulation)")
	miners := flag.Int("miners", 20, "Monte Carlo: number of competing miners")
	epochs := flag.Int("epochs", 100, "Monte Carlo: number of epochs to simulate")
	seed := flag.Uint64("seed", 42, "Monte Carlo: deterministic PRNG seed")
	tier := flag.String("tier", "edge", "Monte Carlo: compute tier (edge|desktop|flagship)")
	examBatches := flag.Int("exam-batches", 32, "Monte Carlo: number of 4 KiB paired exam batches (SPEC-005 default: 32)")
	examNoise := flag.Float64("exam-noise", 180000, "Monte Carlo: per-batch evaluation noise stddev in micro-nats")
	paretoAlpha := flag.Float64("pareto-alpha", 1.5, "Monte Carlo: Pareto shape alpha for miner compute distribution")
	grieferRate := flag.Float64("griefer-rate", 0.20, "Monte Carlo: per-epoch probability of free-slot Sybil griefing wave")
	zeroPremine := flag.Bool("zero-premine", true, "Monte Carlo: start all miners at strictly 0 NOE")
	flag.Parse()

	switch *mode {
	case "scenario":
		report, err := sim.RunFullScenario()
		if err != nil {
			fmt.Fprintf(os.Stderr, "noegesis-sim error: %v\n", err)
			os.Exit(1)
		}
		fmt.Print(report.FormatSummary())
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
			fmt.Fprintf(os.Stderr, "noegesis-sim error: %v\n", err)
			os.Exit(1)
		}
		fmt.Print(rep.FormatSummary())
	default:
		fmt.Fprintf(os.Stderr, "noegesis-sim error: unknown -mode %q (want scenario|montecarlo)\n", *mode)
		os.Exit(2)
	}
}
