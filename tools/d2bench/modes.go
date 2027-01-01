package main

import (
	"encoding/hex"
	"fmt"
)

// Keep only stable run metadata. Disk availability and background load vary.
type runMachine struct {
	Role     string `json:"role"`
	ID       string `json:"machine_id"`
	OS       string `json:"os"`
	Arch     string `json:"architecture"`
	Kernel   string `json:"kernel"`
	Go       string `json:"go_version"`
	Model    string `json:"model"`
	Provider string `json:"provider"`
	Instance string `json:"instance"`
}

type full544Set struct {
	first *verificationRun
	seen  map[[2]int]bool
}

// File names do not identify execution modes. This checks the declared set,
// not the identity of a remote host or the authenticity of an execution.
func (s *full544Set) add(v *verificationRun) error {
	if v.Measurement != "m5" || v.Exam != "full-544" || v.Trial != 1 ||
		(v.Quantization != "q8" && v.Quantization != "q4") || (v.KV != 2048 && v.KV != 512) {
		return fmt.Errorf("unexpected full-544 configuration")
	}
	m := v.Machine
	if (m.Role != "developer" && m.Role != "reference") || m.ID == "" || m.OS == "" || m.Arch == "" || m.Kernel == "" || m.Go == "" {
		return fmt.Errorf("incomplete full-544 machine identity")
	}
	if h, err := hex.DecodeString(v.HeadBefore); err != nil || len(h) != 20 || v.HeadBefore != v.HeadAfter {
		return fmt.Errorf("invalid full-544 commit")
	}
	mode := [2]int{v.Procs, v.Workers}
	switch mode {
	case [2]int{1, 1}, [2]int{2, 1}, [2]int{2, 2}:
	default:
		return fmt.Errorf("unexpected full-544 mode %v", mode)
	}
	if f := s.first; f != nil {
		if m != f.Machine || v.HeadBefore != f.HeadBefore || v.Quantization != f.Quantization || v.KV != f.KV || v.Profile != f.Profile {
			return fmt.Errorf("mixed full-544 machines, commits or configurations")
		}
	} else {
		s.first = v
		s.seen = make(map[[2]int]bool)
	}
	if s.seen[mode] {
		return fmt.Errorf("repeated full-544 mode %v", mode)
	}
	s.seen[mode] = true
	return nil
}
