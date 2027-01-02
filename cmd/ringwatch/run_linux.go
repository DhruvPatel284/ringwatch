//go:build linux

package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"syscall"
	"time"

	"github.com/DhruvPatel284/ringwatch/internal/alert"
	"github.com/DhruvPatel284/ringwatch/internal/config"
	"github.com/DhruvPatel284/ringwatch/internal/consumer"
	"github.com/DhruvPatel284/ringwatch/internal/container"
	"github.com/DhruvPatel284/ringwatch/internal/ebpf"
	"github.com/DhruvPatel284/ringwatch/internal/lineage"
	"github.com/DhruvPatel284/ringwatch/internal/policy"
	"github.com/DhruvPatel284/ringwatch/internal/telemetry"
)

func run(ctx context.Context, cfg config.Config, logger *slog.Logger) error {
	engine, err := policy.LoadEngineFromSources(cfg.RulesPath, cfg.RulesDir)
	if err != nil {
		return fmt.Errorf("load policy rules: %w", err)
	}
	logger.Info("loaded policy rules", "path", cfg.RulesPath, "dir", cfg.RulesDir, "rules", engine.RuleCount())

	var learnBaseline *policy.Baseline
	if cfg.LearnOut != "" {
		learnBaseline = policy.NewBaseline(policy.BaselineConfig{})
		logger.Info("baseline learn mode enabled", "learn_out", cfg.LearnOut)
	}

	var driftBaseline *policy.Baseline
	if cfg.BaselinePath != "" {
		driftBaseline, err = policy.LoadBaselineFromFile(cfg.BaselinePath, policy.BaselineConfig{})
		if err != nil {
			return fmt.Errorf("load baseline file: %w", err)
		}
		logger.Info("baseline drift detection enabled", "baseline", cfg.BaselinePath, "scopes", driftBaseline.ScopeCount())
	}

	metrics := telemetry.NewMetrics()
	if cfg.MetricsAddr != "" {
		go func() {
			if err := metrics.Serve(ctx, cfg.MetricsAddr); err != nil {
				logger.Error("metrics server error", "addr", cfg.MetricsAddr, "err", err)
			}
		}()
		logger.Info("metrics server listening", "addr", cfg.MetricsAddr)
	}

	if cfg.PprofAddr != "" {
		go func() {
			if err := telemetry.ServePprof(ctx, cfg.PprofAddr); err != nil {
				logger.Error("pprof server error", "addr", cfg.PprofAddr, "err", err)
			}
		}()
		logger.Info("pprof server listening", "addr", cfg.PprofAddr)
	}

	loader, err := ebpf.NewLoader()
	if err != nil {
		return fmt.Errorf("load ebpf probes: %w", err)
	}
	defer func() {
		if closeErr := loader.Close(); closeErr != nil {
			logger.Warn("close ebpf loader", "err", closeErr)
		}
	}()

	tree := lineage.NewTree(lineage.Config{})
	cache := container.NewCache()

	hooks := container.CgroupHooks{
		OnTrack: func(cgroupID uint64) error {
			err := loader.TrackCgroup(cgroupID)
			metrics.SetTrackedContainers(cache.Len())
			return err
		},
		OnUntrack: func(cgroupID uint64) error {
			tree.RemoveCgroup(cgroupID)
			err := loader.UntrackCgroup(cgroupID)
			metrics.SetTrackedContainers(cache.Len())
			return err
		},
	}

	watcher, err := container.NewDockerWatcher(cache, hooks, logger)
	if err != nil {
		return fmt.Errorf("init docker watcher: %w", err)
	}
	watcher.SetScope(container.ScopeFilter{
		IncludeImages:     cfg.Scope.IncludeImages,
		IncludeContainers: cfg.Scope.IncludeContainers,
		ExcludeContainers: cfg.Scope.ExcludeContainers,
	})
	defer func() {
		if closeErr := watcher.Close(); closeErr != nil {
			logger.Warn("close docker watcher", "err", closeErr)
		}
	}()

	go func() {
		if watchErr := watcher.Watch(ctx); watchErr != nil && ctx.Err() == nil {
			logger.Error("docker event watcher stopped", "err", watchErr)
		}
	}()

	// Poll kernel ringbuf_drops per-CPU counter and export deltas to Prometheus.
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		var prev uint64
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				cur, dropErr := loader.RingbufDrops()
				if dropErr != nil {
					continue
				}
				if cur > prev {
					metrics.AddEventDropped("kernel_ringbuf_full", float64(cur-prev))
					prev = cur
				}
			}
		}
	}()

	sinks := []alert.AlertSink{alert.NewJSONStdoutSink(os.Stdout)}
	if cfg.WebhookURL != "" {
		whSink, whErr := alert.NewWebhookSink(alert.WebhookConfig{
			URL:        cfg.WebhookURL,
			MaxRetries: 2,
		})
		if whErr != nil {
			return fmt.Errorf("init webhook sink: %w", whErr)
		}
		asyncWH := alert.NewAsyncWebhookSink(
			whSink,
			0,
			func() { metrics.IncAlert("webhook_queue_dropped") },
			func() { metrics.IncAlert("sink_error") },
		)
		asyncWH.Start(ctx)
		defer asyncWH.Close()
		sinks = append(sinks, asyncWH)
		logger.Info("async webhook alert sink enabled", "url", cfg.WebhookURL, "max_retries", 2)
	}
	if cfg.AlertFile != "" {
		fileSink, fsErr := alert.NewRotatingFileSink(alert.RotatingFileConfig{
			Path:         cfg.AlertFile,
			MaxSizeBytes: int64(cfg.AlertFileMaxMB) * 1024 * 1024,
			MaxBackups:   cfg.AlertFileBackups,
		})
		if fsErr != nil {
			return fmt.Errorf("init rotating file sink: %w", fsErr)
		}
		defer func() {
			if closeErr := fileSink.Close(); closeErr != nil {
				logger.Warn("close alert file sink", "err", closeErr)
			}
		}()
		sinks = append(sinks, fileSink)
		logger.Info("rotating alert file sink enabled", "path", cfg.AlertFile)
	}

	alertDisp := alert.NewDispatcher(alert.DispatcherConfig{
		Hooks: alert.AlertMetricsHooks{
			OnDispatched: func() { metrics.IncAlert("dispatched") },
			OnSuppressed: func() { metrics.IncAlert("suppressed") },
			OnSinkError:  func() { metrics.IncAlert("sink_error") },
		},
	}, sinks...)

	containment := policy.NewContainmentExecutor(policy.ContainmentConfig{
		Enabled: cfg.EnableContainment,
		DryRun:  cfg.Containment.DryRun,
		Killer:  policy.OSProcessKiller{},
		Pauser:  watcher,
	})

	handler := consumer.EventHandlerFunc(func(evCtx context.Context, ev consumer.ExecEvent) {
		start := time.Now()
		in := buildPolicyInput(ev, watcher, tree)
		metrics.IncEventProcessed(in.EventType)

		if learnBaseline != nil {
			learnBaseline.Observe(in)
		}

		evalStart := time.Now()
		alerts := engine.Evaluate(in)
		if driftBaseline != nil {
			if driftAlert := driftBaseline.CheckDrift(in); driftAlert != nil {
				alerts = append(alerts, *driftAlert)
			}
		}
		metrics.IncPolicyEvaluation(in.EventType)
		metrics.ObservePolicyEvalDuration(time.Since(evalStart))

		for i := range alerts {
			a := alerts[i]
			metrics.IncPolicyMatch(a.RuleID, a.Severity)
			if (cfg.EnableContainment || cfg.Containment.DryRun) && a.Action != "" && a.Action != policy.ActionNone {
				status := containment.Execute(evCtx, a)
				a.Containment = &status
				logger.Info("containment result",
					"rule_id", a.RuleID,
					"action", status.Action,
					"status", status.Status,
					"message", status.Message,
				)
			}
			if emitErr := alertDisp.Emit(evCtx, a); emitErr != nil {
				logger.Warn("emit alert failed", "rule_id", a.RuleID, "err", emitErr)
			}
		}

		metrics.ObserveEventDuration(time.Since(start))
	})

	reader, err := consumer.NewReader(loader.EventsMap(), handler, consumer.Config{
		Workers:   cfg.Workers,
		QueueSize: cfg.QueueSize,
		Hooks: consumer.MetricsHooks{
			OnDropped:   func() { metrics.IncEventDropped("queue_full") },
			OnDecodeErr: func() { metrics.IncEventDropped("decode_error") },
		},
	})
	if err != nil {
		return fmt.Errorf("create ringbuf reader: %w", err)
	}
	defer func() {
		if closeErr := reader.Close(); closeErr != nil {
			logger.Warn("close ringbuf reader", "err", closeErr)
		}
	}()

	logger.Info("ringwatch started", "workers", cfg.Workers, "queue_size", cfg.QueueSize)
	runErr := reader.Run(ctx)

	if learnBaseline != nil && cfg.LearnOut != "" {
		if exportErr := learnBaseline.ExportToFile(cfg.LearnOut); exportErr != nil {
			logger.Error("export learned baseline failed", "path", cfg.LearnOut, "err", exportErr)
		} else {
			logger.Info("exported learned baseline", "path", cfg.LearnOut, "scopes", learnBaseline.ScopeCount())
		}
	}

	return runErr
}

func buildPolicyInput(ev consumer.ExecEvent, resolver container.RuntimeResolver, tree *lineage.Tree) policy.EventInput {
	eventType := policy.RuleTypeExec
	switch ev.EventType {
	case consumer.EventTypeFile:
		eventType = policy.RuleTypeFile
	case consumer.EventTypeNet:
		eventType = policy.RuleTypeNet
	}

	var cinfoPtr *container.ContainerInfo
	if info, ok := resolver.LookupByCgroup(ev.CgroupID); ok {
		cinfoPtr = &info
	}

	var dstIP netip.Addr
	var protocol string
	if ev.EventType == consumer.EventTypeNet {
		switch ev.AddrFamily {
		case syscall.AF_INET:
			dstIP = netip.AddrFrom4([4]byte(ev.DstIP[:4]))
			protocol = "ipv4"
		case syscall.AF_INET6:
			dstIP = netip.AddrFrom16(ev.DstIP)
			protocol = "ipv6"
		}
	}

	filename := ev.Filename
	if eventType == policy.RuleTypeExec || eventType == policy.RuleTypeFile {
		filename = policy.ResolvePath(ev.PID, ev.Filename)
	}

	now := time.Now().UTC()
	var parentComm, parentFilename string
	var ancestors []lineage.ProcessNode

	if ev.EventType == consumer.EventTypeExec {
		tree.RecordExec(lineage.ProcessNode{
			CgroupID:  ev.CgroupID,
			PID:       ev.PID,
			PPID:      ev.PPID,
			UID:       ev.UID,
			Comm:      ev.Comm,
			Filename:  filename,
			StartedAt: now,
		})
		if parent, ok := tree.Parent(ev.CgroupID, ev.PPID); ok {
			parentComm = parent.Comm
			parentFilename = parent.Filename
		}
		ancestors = tree.Ancestors(ev.CgroupID, ev.PID)
	} else {
		if parent, ok := tree.Parent(ev.CgroupID, ev.PPID); ok {
			parentComm = parent.Comm
			parentFilename = parent.Filename
		}
		ancestors = tree.AncestorsFromPPID(ev.CgroupID, ev.PID, ev.PPID)
	}

	return policy.EventInput{
		Timestamp:      now,
		EventType:      eventType,
		CgroupID:       ev.CgroupID,
		PID:            ev.PID,
		PPID:           ev.PPID,
		UID:            ev.UID,
		Comm:           ev.Comm,
		Filename:       filename,
		ParentComm:     parentComm,
		ParentFilename: parentFilename,
		Ancestors:      ancestors,
		Flags:          ev.Flags,
		DstIP:          dstIP,
		DstPort:        ev.DstPort,
		Protocol:       protocol,
		Container:      cinfoPtr,
	}
}
