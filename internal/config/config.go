package config

import (
	"flag"
	"fmt"
	"log/slog"
	"strings"
)

const (
	DefaultRulesPath = "rules/default.yaml"
	DefaultWorkers   = 4
	DefaultQueueSize = 1024
	DefaultLogLevel  = "info"
)

// Config holds runtime configuration for the ringwatch CLI.
type Config struct {
	RulesPath         string
	Workers           int
	QueueSize         int
	LogLevel          string
	MetricsAddr       string
	PprofAddr         string
	LearnOut          string
	BaselinePath      string
	EnableContainment bool
}

// Default returns a Config populated with production defaults.
func Default() Config {
	return Config{
		RulesPath: DefaultRulesPath,
		Workers:   DefaultWorkers,
		QueueSize: DefaultQueueSize,
		LogLevel:  DefaultLogLevel,
	}
}

// ParseFlags parses CLI arguments into a validated Config.
func ParseFlags(args []string) (Config, error) {
	cfg := Default()
	fs := flag.NewFlagSet("ringwatch", flag.ContinueOnError)
	fs.StringVar(&cfg.RulesPath, "rules", cfg.RulesPath, "path to YAML policy rules file")
	fs.IntVar(&cfg.Workers, "workers", cfg.Workers, "number of event consumer workers")
	fs.IntVar(&cfg.QueueSize, "queue-size", cfg.QueueSize, "bounded consumer queue capacity")
	fs.StringVar(&cfg.LogLevel, "log-level", cfg.LogLevel, "log level (debug, info, warn, error)")
	fs.StringVar(&cfg.MetricsAddr, "metrics-addr", cfg.MetricsAddr, "optional HTTP listen address for /metrics (e.g. :9090)")
	fs.StringVar(&cfg.PprofAddr, "pprof-addr", cfg.PprofAddr, "optional localhost HTTP listen address for /debug/pprof (e.g. 127.0.0.1:6060)")
	fs.StringVar(&cfg.LearnOut, "learn-out", cfg.LearnOut, "optional path to export learned baseline YAML on exit")
	fs.StringVar(&cfg.BaselinePath, "baseline", cfg.BaselinePath, "optional baseline YAML path for drift detection")
	fs.BoolVar(&cfg.EnableContainment, "enable-containment", false, "enable explicit rule containment actions (kill/pause); disabled by default")

	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate verifies that all configuration fields are within valid bounds.
func (c *Config) Validate() error {
	c.RulesPath = strings.TrimSpace(c.RulesPath)
	c.LogLevel = strings.ToLower(strings.TrimSpace(c.LogLevel))
	c.MetricsAddr = strings.TrimSpace(c.MetricsAddr)
	c.PprofAddr = strings.TrimSpace(c.PprofAddr)
	c.LearnOut = strings.TrimSpace(c.LearnOut)
	c.BaselinePath = strings.TrimSpace(c.BaselinePath)

	if c.RulesPath == "" {
		return fmt.Errorf("rules path must not be empty")
	}
	if c.Workers <= 0 {
		return fmt.Errorf("workers must be > 0, got %d", c.Workers)
	}
	if c.QueueSize <= 0 {
		return fmt.Errorf("queue-size must be > 0, got %d", c.QueueSize)
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("invalid log-level %q (expected debug, info, warn, or error)", c.LogLevel)
	}
	return nil
}

// SlogLevel converts LogLevel into the corresponding slog.Level.
func (c Config) SlogLevel() slog.Level {
	switch strings.ToLower(c.LogLevel) {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
