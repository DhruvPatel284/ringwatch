package config

import (
	"log/slog"
	"testing"
)

func TestParseFlagsDefaults(t *testing.T) {
	cfg, err := ParseFlags(nil)
	if err != nil {
		t.Fatalf("ParseFlags(nil) error = %v", err)
	}
	if cfg.RulesPath != DefaultRulesPath || cfg.Workers != DefaultWorkers || cfg.QueueSize != DefaultQueueSize || cfg.LogLevel != DefaultLogLevel {
		t.Fatalf("unexpected default config: %+v", cfg)
	}
	if cfg.SlogLevel() != slog.LevelInfo {
		t.Fatalf("SlogLevel() = %v, want Info", cfg.SlogLevel())
	}
}

func TestParseFlagsCustomAndValidation(t *testing.T) {
	cfg, err := ParseFlags([]string{
		"--rules", "/etc/ringwatch/rules.yaml",
		"--workers", "8",
		"--queue-size", "2048",
		"--log-level", "DEBUG",
		"--metrics-addr", ":9090",
		"--pprof-addr", "127.0.0.1:6060",
		"--learn-out", "/tmp/learned.yaml",
		"--baseline", "/etc/ringwatch/baseline.yaml",
		"--enable-containment",
	})
	if err != nil {
		t.Fatalf("ParseFlags(custom) error = %v", err)
	}
	if cfg.RulesPath != "/etc/ringwatch/rules.yaml" || cfg.Workers != 8 || cfg.QueueSize != 2048 || cfg.SlogLevel() != slog.LevelDebug || cfg.MetricsAddr != ":9090" || cfg.PprofAddr != "127.0.0.1:6060" || cfg.LearnOut != "/tmp/learned.yaml" || cfg.BaselinePath != "/etc/ringwatch/baseline.yaml" || !cfg.EnableContainment {
		t.Fatalf("unexpected custom config: %+v", cfg)
	}

	invalidCases := []struct {
		name string
		args []string
	}{
		{name: "empty rules", args: []string{"--rules", "   "}},
		{name: "zero workers", args: []string{"--workers", "0"}},
		{name: "negative queue", args: []string{"--queue-size", "-1"}},
		{name: "bad log level", args: []string{"--log-level", "trace"}},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseFlags(tc.args); err == nil {
				t.Fatalf("ParseFlags(%v) = nil, want error", tc.args)
			}
		})
	}
}
