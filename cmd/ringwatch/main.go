package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/DhruvPatel284/ringwatch/internal/config"
	"github.com/DhruvPatel284/ringwatch/internal/policy"
)

func main() {
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "validate" {
		os.Exit(runValidate(args[1:], os.Stdout, os.Stderr))
	}

	cfg, err := config.ParseFlags(args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		slog.New(slog.NewJSONHandler(os.Stderr, nil)).Error("invalid configuration", "err", err)
		os.Exit(2)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{
		Level: cfg.SlogLevel(),
	}))
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, cfg, logger); err != nil {
		logger.Error("ringwatch exited with error", "err", err)
		os.Exit(1)
	}
}

func runValidate(args []string, stdout, stderr io.Writer) int {
	cfg, err := config.ParseFlags(args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "validation failed (config): %v\n", err)
		return 2
	}

	engine, err := policy.LoadEngineFromFile(cfg.RulesPath)
	if err != nil {
		fmt.Fprintf(stderr, "validation failed (rules %q): %v\n", cfg.RulesPath, err)
		return 1
	}

	baselineScopes := 0
	if cfg.BaselinePath != "" {
		b, err := policy.LoadBaselineFromFile(cfg.BaselinePath, policy.BaselineConfig{})
		if err != nil {
			fmt.Fprintf(stderr, "validation failed (baseline %q): %v\n", cfg.BaselinePath, err)
			return 1
		}
		baselineScopes = b.ScopeCount()
	}

	fmt.Fprintf(stdout, "valid: rules=%q (%d enabled rules), metrics_addr=%q, containment(enabled=%t, dry_run=%t)",
		cfg.RulesPath, engine.RuleCount(), cfg.MetricsAddr, cfg.EnableContainment, cfg.Containment.DryRun)
	if cfg.ConfigPath != "" {
		fmt.Fprintf(stdout, ", config=%q", cfg.ConfigPath)
	}
	if cfg.BaselinePath != "" {
		fmt.Fprintf(stdout, ", baseline=%q (%d scopes)", cfg.BaselinePath, baselineScopes)
	}
	fmt.Fprintln(stdout)
	return 0
}
