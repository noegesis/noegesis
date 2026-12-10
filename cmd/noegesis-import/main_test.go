package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestDetectSourceLicenseAndSidecar(t *testing.T) {
	dir := t.TempDir()

	// Default must be "unknown" when no README/config metadata exists (never MIT).
	if got := detectSourceLicense(dir, "", ""); got != "unknown" {
		t.Fatalf("empty dir license = %q, want %q", got, "unknown")
	}

	// config.json fallback
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"license": "Apache-2.0"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := detectSourceLicense(dir, "", ""); got != "Apache-2.0" {
		t.Fatalf("config.json license = %q, want %q", got, "Apache-2.0")
	}

	// README.md YAML frontmatter takes priority over config.json
	readmePath := filepath.Join(dir, "README.md")
	readme := "---\nlicense: cc-by-sa-4.0 # comment\ntags:\n  - test\n---\n# Model\n"
	if err := os.WriteFile(readmePath, []byte(readme), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := detectSourceLicense(dir, "", ""); got != "cc-by-sa-4.0" {
		t.Fatalf("README frontmatter license = %q, want %q", got, "cc-by-sa-4.0")
	}

	// Sidecar serialization matches <out>.meta.json expected by SDK
	outNoe := filepath.Join(dir, "demo.noe")
	metaPath, err := writeLicenseSidecar(outNoe, brainLicenseSidecar{
		BrainName:  "DemoBrain",
		Source:     "demo-dir",
		License:    "",
		ArchHash:   "aa",
		WeightRoot: "bb",
	})
	if err != nil {
		t.Fatalf("writeLicenseSidecar failed: %v", err)
	}
	if metaPath != outNoe+".meta.json" {
		t.Fatalf("metaPath = %q, want %q", metaPath, outNoe+".meta.json")
	}
	raw, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatal(err)
	}
	var parsed brainLicenseSidecar
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal sidecar: %v", err)
	}
	if parsed.License != "unknown" {
		t.Fatalf("empty sidecar license normalized to %q, want %q", parsed.License, "unknown")
	}
}
