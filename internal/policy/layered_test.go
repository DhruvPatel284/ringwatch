package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadPolicyDirLexicographicalOverride(t *testing.T) {
	dir := t.TempDir()

	base := `version: "1"
rules:
  - id: exec-shell
    name: Shell
    type: exec
    severity: high
    enabled: true
    match:
      comms: [sh]
  - id: exec-curl
    name: Curl
    type: exec
    severity: medium
    enabled: true
    match:
      comms: [curl]
`
	override := `version: "1"
rules:
  - id: exec-shell
    name: Shell Disabled
    type: exec
    severity: low
    enabled: false
    match:
      comms: [sh]
  - id: file-shadow
    name: Shadow
    type: file
    severity: critical
    enabled: true
    match:
      paths: [/etc/shadow]
`
	if err := os.WriteFile(filepath.Join(dir, "00-base.yaml"), []byte(base), 0o600); err != nil {
		t.Fatalf("WriteFile 00-base error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "10-override.yaml"), []byte(override), 0o600); err != nil {
		t.Fatalf("WriteFile 10-override error = %v", err)
	}

	pf, err := LoadPolicyDir(dir)
	if err != nil {
		t.Fatalf("LoadPolicyDir error = %v", err)
	}
	if len(pf.Rules) != 3 {
		t.Fatalf("len(Rules) = %d, want 3", len(pf.Rules))
	}
	if pf.Rules[0].ID != "exec-shell" || pf.Rules[0].IsEnabled() {
		t.Fatalf("expected exec-shell overridden to disabled, got %+v", pf.Rules[0])
	}

	eng, err := LoadEngineFromSources("", dir)
	if err != nil {
		t.Fatalf("LoadEngineFromSources error = %v", err)
	}
	// exec-shell is disabled, so 2 active rules remain (exec-curl + file-shadow).
	if eng.RuleCount() != 2 {
		t.Fatalf("RuleCount() = %d, want 2", eng.RuleCount())
	}
}
