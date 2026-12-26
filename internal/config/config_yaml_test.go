package config

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestParseFlagsYAMLConfigAndCLIOverrides(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "ringwatch.yaml")
	const yamlBody = `
runtime:
  workers: 6
  queue_size: 4096
  log_level: warn
  pprof_addr: 127.0.0.1:6060
rules_path: /etc/ringwatch/rules.yaml
rules_dir: /etc/ringwatch/rules.d
metrics_addr: 127.0.0.1:9100
baseline: /etc/ringwatch/baseline.yaml
learn_out: /tmp/learn.yaml
scope:
  include_images:
    - "nginx:*"
    - "alpine:3.20"
  include_containers:
    - "web-*"
  exclude_containers:
    - "web-canary"
containment:
  enabled: true
  dry_run: true
`
	if err := os.WriteFile(cfgFile, []byte(yamlBody), 0o600); err != nil {
		t.Fatalf("WriteFile error = %v", err)
	}

	cfg, err := ParseFlags([]string{"--config", cfgFile})
	if err != nil {
		t.Fatalf("ParseFlags(--config) error = %v", err)
	}
	if cfg.Workers != 6 || cfg.QueueSize != 4096 || cfg.LogLevel != "warn" || cfg.PprofAddr != "127.0.0.1:6060" {
		t.Fatalf("unexpected runtime config: %+v", cfg)
	}
	if cfg.RulesPath != "/etc/ringwatch/rules.yaml" || cfg.RulesDir != "/etc/ringwatch/rules.d" || cfg.MetricsAddr != "127.0.0.1:9100" {
		t.Fatalf("unexpected paths/metrics: %+v", cfg)
	}
	if cfg.BaselinePath != "/etc/ringwatch/baseline.yaml" || cfg.LearnOut != "/tmp/learn.yaml" {
		t.Fatalf("unexpected baseline/learn_out: %+v", cfg)
	}
	if !cfg.EnableContainment || !cfg.Containment.Enabled || !cfg.Containment.DryRun {
		t.Fatalf("expected containment enabled and dry_run=true, got %+v", cfg.Containment)
	}
	if !slices.Equal(cfg.Scope.IncludeImages, []string{"nginx:*", "alpine:3.20"}) ||
		!slices.Equal(cfg.Scope.IncludeContainers, []string{"web-*"}) ||
		!slices.Equal(cfg.Scope.ExcludeContainers, []string{"web-canary"}) {
		t.Fatalf("unexpected scope: %+v", cfg.Scope)
	}

	// Explicit CLI flags override YAML config values.
	overridden, err := ParseFlags([]string{
		"--config", cfgFile,
		"--workers", "12",
		"--metrics-addr", "",
		"--exclude-containers", "db-1,db-2",
	})
	if err != nil {
		t.Fatalf("ParseFlags(override) error = %v", err)
	}
	if overridden.Workers != 12 || overridden.MetricsAddr != "" {
		t.Fatalf("expected CLI overrides workers=12 metrics_addr='', got workers=%d metrics_addr=%q", overridden.Workers, overridden.MetricsAddr)
	}
	if !slices.Equal(overridden.Scope.ExcludeContainers, []string{"db-1", "db-2"}) {
		t.Fatalf("unexpected overridden exclude_containers: %v", overridden.Scope.ExcludeContainers)
	}
	// Unset CLI flags preserve YAML values.
	if overridden.QueueSize != 4096 || overridden.RulesPath != "/etc/ringwatch/rules.yaml" {
		t.Fatalf("expected YAML values preserved for unset flags, got %+v", overridden)
	}
}

func TestParseFlagsYAMLRejectsUnknownFields(t *testing.T) {
	dir := t.TempDir()
	badFile := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badFile, []byte("unknown_key: true\n"), 0o600); err != nil {
		t.Fatalf("WriteFile error = %v", err)
	}
	if _, err := ParseFlags([]string{"--config", badFile}); err == nil {
		t.Fatal("ParseFlags(unknown YAML key) = nil, want error")
	}
}
