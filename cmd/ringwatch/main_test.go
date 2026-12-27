package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunValidate(t *testing.T) {
	var stdout, stderr bytes.Buffer
	rulesPath := filepath.Join("..", "..", "rules", "default.yaml")

	code := runValidate([]string{"--rules", rulesPath}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("runValidate(default.yaml) code = %d, stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "valid:") {
		t.Fatalf("expected valid summary, got %q", stdout.String())
	}

	// Valid config YAML pointing to default rules.
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("rules_path: "+rulesPath+"\ncontainment:\n  enabled: true\n  dry_run: true\n"), 0o600); err != nil {
		t.Fatalf("WriteFile error = %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := runValidate([]string{"--config", cfgPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("runValidate(--config) code = %d, stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "dry_run=true") {
		t.Fatalf("expected dry_run=true in summary, got %q", stdout.String())
	}

	// Invalid rules file fails with non-zero exit code.
	badRules := filepath.Join(dir, "bad-rules.yaml")
	if err := os.WriteFile(badRules, []byte("version: \"1\"\nrules:\n  - id: bad\n    type: exec\n    severity: high\n    action: reboot\n    match:\n      binaries: [/bin/sh]\n"), 0o600); err != nil {
		t.Fatalf("WriteFile error = %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := runValidate([]string{"--rules", badRules}, &stdout, &stderr); code == 0 {
		t.Fatalf("runValidate(bad rules) = 0, want non-zero")
	}
	if !strings.Contains(stderr.String(), "validation failed") {
		t.Fatalf("expected validation error message, got %q", stderr.String())
	}
}

func TestRunDoctor(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runDoctor([]string{"--json"}, &stdout, &stderr)
	if !strings.Contains(stdout.String(), "\"checks\"") {
		t.Fatalf("expected JSON checks output (code=%d), got stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	_ = runDoctor(nil, &stdout, &stderr)
	if !strings.Contains(stdout.String(), "ringwatch doctor") {
		t.Fatalf("expected human-readable doctor output, got %q", stdout.String())
	}
}

func TestRunTailAndBaseline(t *testing.T) {
	var stdout, stderr bytes.Buffer
	in := `{"rule_id":"exec-shell","severity":"high","process":{"pid":12,"comm":"sh"},"container":{"id":"c1","name":"web-1"}}` + "\n"
	code := runTail([]string{"--severity", "high", "--container", "web"}, strings.NewReader(in), &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), "exec-shell") {
		t.Fatalf("runTail code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	dir := t.TempDir()
	basePath := filepath.Join(dir, "base.yaml")
	const baseYAML = `version: "1"
rules:
  - id: baseline-nginx-exec
    name: Nginx Exec
    type: exec
    severity: medium
    match:
      binaries: [/usr/sbin/nginx]
`
	if err := os.WriteFile(basePath, []byte(baseYAML), 0o600); err != nil {
		t.Fatalf("WriteFile error = %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := runBaseline([]string{"export", "--baseline", basePath}, &stdout, &stderr); code != 0 {
		t.Fatalf("runBaseline(export) code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "/usr/sbin/nginx") {
		t.Fatalf("expected exported binary in stdout, got %q", stdout.String())
	}
}
