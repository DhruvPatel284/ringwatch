package config

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	DefaultRulesPath   = "rules/default.yaml"
	DefaultWorkers     = 4
	DefaultQueueSize   = 1024
	DefaultLogLevel    = "info"
	DefaultMetricsAddr = "127.0.0.1:9090"
)

// ScopeConfig configures optional container allow/deny filtering.
type ScopeConfig struct {
	IncludeImages     []string `yaml:"include_images"`
	IncludeContainers []string `yaml:"include_containers"`
	ExcludeContainers []string `yaml:"exclude_containers"`
}

// ContainmentConfig configures optional containment actions and dry-run mode.
type ContainmentConfig struct {
	Enabled bool `yaml:"enabled"`
	DryRun  bool `yaml:"dry_run"`
}

// RuntimeYAMLConfig represents the optional runtime section in YAML config.
type RuntimeYAMLConfig struct {
	Workers   *int    `yaml:"workers"`
	QueueSize *int    `yaml:"queue_size"`
	LogLevel  *string `yaml:"log_level"`
	PprofAddr *string `yaml:"pprof_addr"`
}

type fileConfig struct {
	Runtime          *RuntimeYAMLConfig `yaml:"runtime"`
	RulesPath        *string            `yaml:"rules_path"`
	RulesDir         *string            `yaml:"rules_dir"`
	MetricsAddr      *string            `yaml:"metrics_addr"`
	Baseline         *string            `yaml:"baseline"`
	LearnOut         *string            `yaml:"learn_out"`
	WebhookURL       *string            `yaml:"webhook_url"`
	AlertFile        *string            `yaml:"alert_file"`
	AlertFileMaxMB   *int               `yaml:"alert_file_max_mb"`
	AlertFileBackups *int               `yaml:"alert_file_backups"`
	Scope            *ScopeConfig       `yaml:"scope"`
	Containment      *ContainmentConfig `yaml:"containment"`
}

// Config holds runtime configuration for the ringwatch CLI.
type Config struct {
	ConfigPath        string
	RulesPath         string
	RulesDir          string
	Workers           int
	QueueSize         int
	LogLevel          string
	MetricsAddr       string
	PprofAddr         string
	LearnOut          string
	BaselinePath      string
	WebhookURL        string
	AlertFile         string
	AlertFileMaxMB    int
	AlertFileBackups  int
	EnableContainment bool
	Scope             ScopeConfig
	Containment       ContainmentConfig
}

// Default returns a Config populated with production defaults.
func Default() Config {
	return Config{
		RulesPath:   DefaultRulesPath,
		Workers:     DefaultWorkers,
		QueueSize:   DefaultQueueSize,
		LogLevel:    DefaultLogLevel,
		MetricsAddr: DefaultMetricsAddr,
	}
}

// LoadYAMLFile reads and decodes a declarative YAML config into cfg.
func LoadYAMLFile(path string, cfg *Config) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read config file %q: %w", path, err)
	}
	return ApplyYAML(data, cfg)
}

// ApplyYAML decodes YAML config bytes into cfg, rejecting unknown fields.
func ApplyYAML(data []byte, cfg *Config) error {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	var fc fileConfig
	if err := dec.Decode(&fc); err != nil && err != io.EOF {
		return fmt.Errorf("decode config yaml: %w", err)
	}

	if fc.Runtime != nil {
		if fc.Runtime.Workers != nil {
			cfg.Workers = *fc.Runtime.Workers
		}
		if fc.Runtime.QueueSize != nil {
			cfg.QueueSize = *fc.Runtime.QueueSize
		}
		if fc.Runtime.LogLevel != nil {
			cfg.LogLevel = *fc.Runtime.LogLevel
		}
		if fc.Runtime.PprofAddr != nil {
			cfg.PprofAddr = *fc.Runtime.PprofAddr
		}
	}
	if fc.RulesPath != nil {
		cfg.RulesPath = *fc.RulesPath
	}
	if fc.RulesDir != nil {
		cfg.RulesDir = *fc.RulesDir
	}
	if fc.MetricsAddr != nil {
		cfg.MetricsAddr = *fc.MetricsAddr
	}
	if fc.Baseline != nil {
		cfg.BaselinePath = *fc.Baseline
	}
	if fc.LearnOut != nil {
		cfg.LearnOut = *fc.LearnOut
	}
	if fc.WebhookURL != nil {
		cfg.WebhookURL = *fc.WebhookURL
	}
	if fc.AlertFile != nil {
		cfg.AlertFile = *fc.AlertFile
	}
	if fc.AlertFileMaxMB != nil {
		cfg.AlertFileMaxMB = *fc.AlertFileMaxMB
	}
	if fc.AlertFileBackups != nil {
		cfg.AlertFileBackups = *fc.AlertFileBackups
	}
	if fc.Scope != nil {
		cfg.Scope = ScopeConfig{
			IncludeImages:     trimStringSlice(fc.Scope.IncludeImages),
			IncludeContainers: trimStringSlice(fc.Scope.IncludeContainers),
			ExcludeContainers: trimStringSlice(fc.Scope.ExcludeContainers),
		}
	}
	if fc.Containment != nil {
		cfg.Containment = *fc.Containment
		cfg.EnableContainment = cfg.Containment.Enabled
	}
	return nil
}

// ParseFlags parses CLI arguments and optional --config YAML into a validated Config.
// Precedence: Default() < --config YAML < explicitly passed CLI flags.
func ParseFlags(args []string) (Config, error) {
	cfg := Default()

	var (
		flagCfg           = Default()
		configPath        string
		includeImages     string
		includeContainers string
		excludeContainers string
		dryRun            bool
	)

	fs := flag.NewFlagSet("ringwatch", flag.ContinueOnError)
	fs.StringVar(&configPath, "config", "", "path to declarative YAML config file")
	fs.StringVar(&flagCfg.RulesPath, "rules", flagCfg.RulesPath, "path to YAML policy rules file")
	fs.StringVar(&flagCfg.RulesDir, "rules-dir", flagCfg.RulesDir, "optional directory of YAML policy rules")
	fs.IntVar(&flagCfg.Workers, "workers", flagCfg.Workers, "number of event consumer workers")
	fs.IntVar(&flagCfg.QueueSize, "queue-size", flagCfg.QueueSize, "bounded consumer queue capacity")
	fs.StringVar(&flagCfg.LogLevel, "log-level", flagCfg.LogLevel, "log level (debug, info, warn, error)")
	fs.StringVar(&flagCfg.MetricsAddr, "metrics-addr", flagCfg.MetricsAddr, "HTTP listen address for /metrics (empty to disable)")
	fs.StringVar(&flagCfg.PprofAddr, "pprof-addr", flagCfg.PprofAddr, "optional localhost HTTP listen address for /debug/pprof (e.g. 127.0.0.1:6060)")
	fs.StringVar(&flagCfg.LearnOut, "learn-out", flagCfg.LearnOut, "optional path to export learned baseline YAML on exit")
	fs.StringVar(&flagCfg.BaselinePath, "baseline", flagCfg.BaselinePath, "optional baseline YAML path for drift detection")
	fs.StringVar(&flagCfg.WebhookURL, "webhook-url", flagCfg.WebhookURL, "optional HTTP webhook URL for alert delivery")
	fs.StringVar(&flagCfg.AlertFile, "alert-file", flagCfg.AlertFile, "optional path for rotating JSONL alert log file")
	fs.IntVar(&flagCfg.AlertFileMaxMB, "alert-file-max-mb", flagCfg.AlertFileMaxMB, "max alert log file size in MiB before rotation")
	fs.IntVar(&flagCfg.AlertFileBackups, "alert-file-backups", flagCfg.AlertFileBackups, "number of rotated alert log backups to keep")
	fs.BoolVar(&flagCfg.EnableContainment, "enable-containment", false, "enable explicit rule containment actions (kill/pause); disabled by default")
	fs.BoolVar(&dryRun, "containment-dry-run", false, "log intended containment actions without mutating processes or containers")
	fs.StringVar(&includeImages, "include-images", "", "comma-separated container image patterns to include")
	fs.StringVar(&includeContainers, "include-containers", "", "comma-separated container name patterns to include")
	fs.StringVar(&excludeContainers, "exclude-containers", "", "comma-separated container name patterns to exclude")

	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}

	configPath = strings.TrimSpace(configPath)
	if configPath != "" {
		cfg.ConfigPath = configPath
		if err := LoadYAMLFile(configPath, &cfg); err != nil {
			return Config{}, err
		}
	}

	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "rules":
			cfg.RulesPath = flagCfg.RulesPath
		case "rules-dir":
			cfg.RulesDir = flagCfg.RulesDir
		case "workers":
			cfg.Workers = flagCfg.Workers
		case "queue-size":
			cfg.QueueSize = flagCfg.QueueSize
		case "log-level":
			cfg.LogLevel = flagCfg.LogLevel
		case "metrics-addr":
			cfg.MetricsAddr = flagCfg.MetricsAddr
		case "pprof-addr":
			cfg.PprofAddr = flagCfg.PprofAddr
		case "learn-out":
			cfg.LearnOut = flagCfg.LearnOut
		case "baseline":
			cfg.BaselinePath = flagCfg.BaselinePath
		case "webhook-url":
			cfg.WebhookURL = flagCfg.WebhookURL
		case "alert-file":
			cfg.AlertFile = flagCfg.AlertFile
		case "alert-file-max-mb":
			cfg.AlertFileMaxMB = flagCfg.AlertFileMaxMB
		case "alert-file-backups":
			cfg.AlertFileBackups = flagCfg.AlertFileBackups
		case "enable-containment":
			cfg.EnableContainment = flagCfg.EnableContainment
			cfg.Containment.Enabled = flagCfg.EnableContainment
		case "containment-dry-run":
			cfg.Containment.DryRun = dryRun
		case "include-images":
			cfg.Scope.IncludeImages = splitCSV(includeImages)
		case "include-containers":
			cfg.Scope.IncludeContainers = splitCSV(includeContainers)
		case "exclude-containers":
			cfg.Scope.ExcludeContainers = splitCSV(excludeContainers)
		}
	})

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate verifies that all configuration fields are within valid bounds.
func (c *Config) Validate() error {
	c.ConfigPath = strings.TrimSpace(c.ConfigPath)
	c.RulesPath = strings.TrimSpace(c.RulesPath)
	c.RulesDir = strings.TrimSpace(c.RulesDir)
	c.LogLevel = strings.ToLower(strings.TrimSpace(c.LogLevel))
	c.MetricsAddr = strings.TrimSpace(c.MetricsAddr)
	c.PprofAddr = strings.TrimSpace(c.PprofAddr)
	c.LearnOut = strings.TrimSpace(c.LearnOut)
	c.BaselinePath = strings.TrimSpace(c.BaselinePath)
	c.WebhookURL = strings.TrimSpace(c.WebhookURL)
	c.AlertFile = strings.TrimSpace(c.AlertFile)
	c.Scope.IncludeImages = trimStringSlice(c.Scope.IncludeImages)
	c.Scope.IncludeContainers = trimStringSlice(c.Scope.IncludeContainers)
	c.Scope.ExcludeContainers = trimStringSlice(c.Scope.ExcludeContainers)

	if c.EnableContainment {
		c.Containment.Enabled = true
	} else if c.Containment.Enabled {
		c.EnableContainment = true
	}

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

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	return trimStringSlice(strings.Split(raw, ","))
}

func trimStringSlice(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		trimmed := strings.TrimSpace(item)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
