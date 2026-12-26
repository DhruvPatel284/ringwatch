package alert

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestRotatingFileSinkRotation(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "alerts.jsonl")

	sink, err := NewRotatingFileSink(RotatingFileConfig{
		Path:         logPath,
		MaxSizeBytes: 120,
		MaxBackups:   2,
	})
	if err != nil {
		t.Fatalf("NewRotatingFileSink error = %v", err)
	}
	defer func() { _ = sink.Close() }()

	a := Alert{
		Timestamp: time.Now().UTC(),
		RuleID:    "exec-shell",
		Severity:  "high",
		Process:   ProcessInfo{PID: 100, Comm: "sh", Filename: "/bin/sh"},
	}

	for range 5 {
		if err := sink.Emit(context.Background(), a); err != nil {
			t.Fatalf("Emit error = %v", err)
		}
	}

	if _, err := os.Stat(logPath); err != nil {
		t.Fatalf("expected active log file %s: %v", logPath, err)
	}
	if _, err := os.Stat(logPath + ".1"); err != nil {
		t.Fatalf("expected rotated backup %s.1: %v", logPath, err)
	}
}

type failingSink struct {
	err error
}

func (f failingSink) Emit(_ context.Context, _ Alert) error {
	return f.err
}

func TestDispatcherCallsOnSinkError(t *testing.T) {
	var errCount atomic.Int32
	disp := NewDispatcher(DispatcherConfig{
		Burst: 5,
		Hooks: AlertMetricsHooks{
			OnSinkError: func() { errCount.Add(1) },
		},
	}, failingSink{err: errors.New("boom")})

	err := disp.Emit(context.Background(), Alert{RuleID: "r1", Severity: "high"})
	if err == nil {
		t.Fatal("expected Emit error from failing sink")
	}
	if errCount.Load() != 1 || disp.Stats().SinkErrors != 1 {
		t.Fatalf("expected SinkErrors=1 and OnSinkError=1, got stats=%+v hook=%d", disp.Stats(), errCount.Load())
	}
}
