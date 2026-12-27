package protocol

// TechTestnetID is the independent, zero-value Wire v11 network (SPEC-003 §3.1).
const TechTestnetID = "noegesis-techtest-1"

func TechTestnetPhaseDurations() PhaseDurations {
	return PhaseDurations{CommitBlocks: 144, FutureDelayBlocks: 72, RevealBlocks: 72, ChallengeBlocks: 72, MinCommitDurationSec: 720, MinExamDurationSec: 360, MinRevealDurationSec: 360, MinChallengeDurationSec: 360}
}

// TechTestnetEdgePolicy follows SPEC-005 §3. Only Edge is enabled.
func TechTestnetEdgePolicy() NichePolicy {
	p := DefaultEdgePolicy()
	p.SignificanceBatchBytes = 64
	p.SignificanceMinBatches = 16
	p.CanarySpamMarginMicroNats = 150000
	p.PhaseDurations = TechTestnetPhaseDurations()
	q := InterimExamOracleParams()
	q.DataWindowBlocks = 60
	q.DataWindowMinSeconds = 300
	q.BeaconRevealBlocks = 12
	q.BeaconRevealMinSeconds = 60
	p.ExamOracleParams = q
	p.ExamParamSetHash = q.ParamSetHash()
	return p
}

func TechTestnetSunsetPolicyParams() SunsetPolicyParams {
	return SunsetPolicyParams{SunsetMinEpoch: 24, SunsetHandoverStakeNoets: 100_000_000_000, SunsetMinValidators: 4, SunsetDecayEpochs: 12, SignedBlocksWindow: 180, MinSignedPerWindowBps: 5000}
}
