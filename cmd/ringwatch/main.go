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

	"github.com/DhruvPatel284/ringwatch/internal/alert"
	"github.com/DhruvPatel284/ringwatch/internal/config"
	"github.com/DhruvPatel284/ringwatch/internal/doctor"
	"github.com/DhruvPatel284/ringwatch/internal/policy"
)

func main() {
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "validate":
			os.Exit(runValidate(args[1:], os.Stdout, os.Stderr))
		case "doctor":
			os.Exit(runDoctor(args[1:], os.Stdout, os.Stderr))
		case "baseline":
			os.Exit(runBaseline(args[1:], os.Stdout, os.Stderr))
		case "tail":
			os.Exit(runTail(args[1:], os.Stdin, os.Stdout, os.Stderr))
		}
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

	engine, err := policy.LoadEngineFromSources(cfg.RulesPath, cfg.RulesDir)
	if err != nil {
		fmt.Fprintf(stderr, "validation failed (rules %q, dir %q): %v\n", cfg.RulesPath, cfg.RulesDir, err)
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

func runDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ringwatch doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output preflight checks as JSON")
	dockerSock := fs.String("docker-sock", "/var/run/docker.sock", "Docker socket path to check")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	rep := doctor.RunChecks(context.Background(), *dockerSock)
	if *jsonOut {
		raw, err := doctor.FormatJSON(rep)
		if err != nil {
			fmt.Fprintf(stderr, "doctor json marshal failed: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, string(raw))
	} else {
		fmt.Fprint(stdout, doctor.FormatText(rep))
	}

	if !rep.Healthy {
		return 1
	}
	return 0
}

func runBaseline(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: ringwatch baseline <export|diff> [flags]")
		return 2
	}
	switch args[0] {
	case "export":
		fs := flag.NewFlagSet("ringwatch baseline export", flag.ContinueOnError)
		fs.SetOutput(stderr)
		baselinePath := fs.String("baseline", "", "path to baseline YAML file")
		outPath := fs.String("out", "", "optional output YAML path (defaults to stdout)")
		if err := fs.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if *baselinePath == "" {
			fmt.Fprintln(stderr, "error: --baseline is required")
			return 2
		}
		b, err := policy.LoadBaselineFromFile(*baselinePath, policy.BaselineConfig{})
		if err != nil {
			fmt.Fprintf(stderr, "load baseline failed: %v\n", err)
			return 1
		}
		if *outPath != "" {
			if err := b.ExportToFile(*outPath); err != nil {
				fmt.Fprintf(stderr, "export baseline failed: %v\n", err)
				return 1
			}
			fmt.Fprintf(stdout, "exported baseline to %q (%d scopes)\n", *outPath, b.ScopeCount())
			return 0
		}
		raw, err := b.ExportYAML()
		if err != nil {
			fmt.Fprintf(stderr, "marshal baseline failed: %v\n", err)
			return 1
		}
		fmt.Fprint(stdout, string(raw))
		return 0

	case "diff":
		fs := flag.NewFlagSet("ringwatch baseline diff", flag.ContinueOnError)
		fs.SetOutput(stderr)
		basePath := fs.String("baseline", "", "path to base baseline YAML file")
		candPath := fs.String("candidate", "", "path to candidate baseline YAML file")
		if err := fs.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if *basePath == "" || *candPath == "" {
			fmt.Fprintln(stderr, "error: both --baseline and --candidate are required")
			return 2
		}
		base, err := policy.LoadBaselineFromFile(*basePath, policy.BaselineConfig{})
		if err != nil {
			fmt.Fprintf(stderr, "load base baseline failed: %v\n", err)
			return 1
		}
		cand, err := policy.LoadBaselineFromFile(*candPath, policy.BaselineConfig{})
		if err != nil {
			fmt.Fprintf(stderr, "load candidate baseline failed: %v\n", err)
			return 1
		}
		diff := policy.DiffBaselines(base, cand)
		if diff.IsEmpty() {
			fmt.Fprintln(stdout, "no baseline drift")
			return 0
		}
		for _, sd := range diff.Scopes {
			fmt.Fprintf(stdout, "scope %s:\n", sd.Scope)
			for _, x := range sd.AddedExec {
				fmt.Fprintf(stdout, "  + exec: %s\n", x)
			}
			for _, x := range sd.AddedFiles {
				fmt.Fprintf(stdout, "  + file: %s\n", x)
			}
			for _, x := range sd.AddedNetwork {
				fmt.Fprintf(stdout, "  + net:  %s\n", x)
			}
		}
		return 0

	default:
		fmt.Fprintf(stderr, "unknown baseline subcommand %q (expected export or diff)\n", args[0])
		return 2
	}
}

func runTail(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ringwatch tail", flag.ContinueOnError)
	fs.SetOutput(stderr)
	filePath := fs.String("file", "", "optional JSONL alert file path (defaults to stdin)")
	follow := fs.Bool("follow", false, "follow appended alerts and handle file rotation (requires --file)")
	followShort := fs.Bool("f", false, "alias for --follow")
	minSev := fs.String("severity", "", "minimum alert severity (low, medium, high, critical)")
	container := fs.String("container", "", "filter by container name or ID substring")
	ruleID := fs.String("rule", "", "filter by rule ID")
	jsonOut := fs.Bool("json", false, "emit raw matching JSON lines")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	filter := alert.TailFilter{
		MinSeverity: *minSev,
		Container:   *container,
		RuleID:      *ruleID,
		JSON:        *jsonOut,
	}

	if *follow || *followShort {
		if *filePath == "" {
			fmt.Fprintln(stderr, "error: --follow requires --file")
			return 2
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := alert.TailFileFollow(ctx, *filePath, stdout, filter); err != nil {
			fmt.Fprintf(stderr, "tail follow failed: %v\n", err)
			return 1
		}
		return 0
	}

	r := stdin
	if *filePath != "" {
		f, err := os.Open(*filePath)
		if err != nil {
			fmt.Fprintf(stderr, "open alert file failed: %v\n", err)
			return 1
		}
		defer func() { _ = f.Close() }()
		r = f
	}

	if err := alert.TailReader(context.Background(), r, stdout, filter); err != nil {
		fmt.Fprintf(stderr, "tail failed: %v\n", err)
		return 1
	}
	return 0
}
