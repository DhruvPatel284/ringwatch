package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
)

var _ AlertSink = (*JSONStdoutSink)(nil)

func TestJSONStdoutSinkEmit(t *testing.T) {
	var buf bytes.Buffer
	sink := NewJSONStdoutSink(&buf)

	ts := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	in := Alert{
		Timestamp:   ts,
		RuleID:      "exec-shell",
		RuleName:    "Shell Execution",
		Severity:    "high",
		Description: "interactive shell spawned",
		EventType:   "exec",
		Process: ProcessInfo{
			PID:      1234,
			PPID:     100,
			UID:      0,
			Comm:     "sh",
			Filename: "/bin/sh",
		},
		Container: &ContainerMetadata{
			ID:       "abc123",
			Name:     "web",
			Image:    "nginx:1.27",
			CgroupID: 4242,
		},
	}

	if err := sink.Emit(context.Background(), in); err != nil {
		t.Fatalf("Emit() error = %v", err)
	}

	line := buf.String()
	if !strings.HasSuffix(line, "\n") {
		t.Fatalf("expected trailing newline, got %q", line)
	}
	if strings.Count(line, "\n") != 1 {
		t.Fatalf("expected single-line NDJSON, got %q", line)
	}

	var decoded Alert
	if err := json.Unmarshal([]byte(line), &decoded); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	if decoded.RuleID != in.RuleID || decoded.Process.Filename != "/bin/sh" || decoded.Container == nil || decoded.Container.Name != "web" {
		t.Fatalf("decoded alert mismatch: %+v", decoded)
	}
}

func TestJSONStdoutSinkCancelledContextAndConcurrency(t *testing.T) {
	var buf bytes.Buffer
	sink := NewJSONStdoutSink(&buf)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sink.Emit(ctx, Alert{RuleID: "r1"}); err == nil {
		t.Fatal("Emit(cancelled) = nil, want error")
	}

	var wg sync.WaitGroup
	for i := range 10 {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			_ = sink.Emit(context.Background(), Alert{
				RuleID:    "concurrent",
				EventType: "exec",
				Process:   ProcessInfo{PID: uint32(n + 1)},
			})
		}(i)
	}
	wg.Wait()

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 10 {
		t.Fatalf("got %d lines, want 10", len(lines))
	}
	for i, l := range lines {
		var a Alert
		if err := json.Unmarshal([]byte(l), &a); err != nil {
			t.Fatalf("line %d invalid JSON: %v", i, err)
		}
	}
}
