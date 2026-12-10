package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/DhruvPatel284/ringwatch/internal/alert"
	"github.com/DhruvPatel284/ringwatch/internal/container"
)

const samplePolicyYAML = `
version: "1"
rules:
  - id: exec-shell
    name: Shell Execution
    description: Detects shell spawned in container
    type: exec
    severity: high
    match:
      binaries:
        - /bin/sh
        - /bin/bash
  - id: exec-tmp
    name: Temp Binary Execution
    type: exec
    severity: critical
    match:
      prefixes:
        - /tmp/
  - id: exec-curl-prod
    name: Curl in Prod Web
    type: exec
    severity: medium
    match:
      comms:
        - curl
      containers:
        names:
          - web
  - id: disabled-rule
    name: Disabled Rule
    type: exec
    severity: low
    enabled: false
    match:
      comms:
        - ls
`

func TestParseAndEvaluateExec(t *testing.T) {
	pf, err := ParsePolicy([]byte(samplePolicyYAML))
	if err != nil {
		t.Fatalf("ParsePolicy() error = %v", err)
	}

	eng, err := NewEngine(pf)
	if err != nil {
		t.Fatalf("NewEngine() error = %v", err)
	}
	if eng.RuleCount() != 3 {
		t.Fatalf("RuleCount() = %d, want 3 (disabled rule excluded)", eng.RuleCount())
	}

	cinfo := &container.ContainerInfo{
		ID:       "cid-123",
		Name:     "web",
		Image:    "nginx:1.27",
		CgroupID: 777,
		Labels:   map[string]string{"SECRET_ENV": "must-not-leak"},
	}

	ts := time.Date(2026, 12, 10, 14, 0, 0, 0, time.UTC)

	// 1. Exact binary match -> exec-shell
	alerts := eng.EvaluateExec(ExecInput{
		Timestamp: ts,
		CgroupID:  777,
		PID:       101,
		PPID:      1,
		UID:       0,
		Comm:      "sh",
		Filename:  "/bin/sh",
		Container: cinfo,
	})
	if len(alerts) != 1 || alerts[0].RuleID != "exec-shell" {
		t.Fatalf("expected exec-shell alert, got %+v", alerts)
	}
	if alerts[0].Container == nil || alerts[0].Container.Name != "web" || alerts[0].Container.Image != "nginx:1.27" {
		t.Fatalf("container enrichment missing: %+v", alerts[0].Container)
	}

	// Verify JSON sink output does not leak container labels.
	var buf bytes.Buffer
	sink := alert.NewJSONStdoutSink(&buf)
	if err := sink.Emit(context.Background(), alerts[0]); err != nil {
		t.Fatalf("sink.Emit() error = %v", err)
	}
	if bytes.Contains(buf.Bytes(), []byte("must-not-leak")) {
		t.Fatalf("alert JSON leaked sensitive label data: %s", buf.String())
	}
	var decoded alert.Alert
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}

	// 2. Prefix match -> exec-tmp
	alerts = eng.EvaluateExec(ExecInput{
		Timestamp: ts,
		PID:       202,
		Comm:      "payload",
		Filename:  "/tmp/payload",
		Container: cinfo,
	})
	if len(alerts) != 1 || alerts[0].RuleID != "exec-tmp" || alerts[0].Severity != SeverityCritical {
		t.Fatalf("expected exec-tmp critical alert, got %+v", alerts)
	}

	// 3. Basename/comm + container filter match -> exec-curl-prod
	alerts = eng.EvaluateExec(ExecInput{
		Timestamp: ts,
		PID:       303,
		Comm:      "fetcher",
		Filename:  "/usr/bin/curl",
		Container: cinfo,
	})
	if len(alerts) != 1 || alerts[0].RuleID != "exec-curl-prod" {
		t.Fatalf("expected exec-curl-prod alert, got %+v", alerts)
	}

	// Container filter mismatch -> no alert
	alerts = eng.EvaluateExec(ExecInput{
		Timestamp: ts,
		PID:       304,
		Comm:      "curl",
		Filename:  "/usr/bin/curl",
		Container: &container.ContainerInfo{ID: "cid-other", Name: "db"},
	})
	if len(alerts) != 0 {
		t.Fatalf("expected 0 alerts for non-matching container, got %+v", alerts)
	}

	// Disabled rule -> no alert
	alerts = eng.EvaluateExec(ExecInput{
		Timestamp: ts,
		PID:       305,
		Comm:      "ls",
		Filename:  "/bin/ls",
		Container: cinfo,
	})
	if len(alerts) != 0 {
		t.Fatalf("expected 0 alerts for disabled rule, got %+v", alerts)
	}
}

func TestPolicyValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{
			name: "invalid yaml",
			yaml: "rules: [broken",
		},
		{
			name: "unsupported version",
			yaml: "version: \"99\"\nrules: []",
		},
		{
			name: "missing id",
			yaml: "version: \"1\"\nrules:\n  - name: No ID\n    type: exec\n    severity: high\n    match:\n      comms: [sh]",
		},
		{
			name: "duplicate id",
			yaml: "version: \"1\"\nrules:\n  - id: r1\n    name: A\n    type: exec\n    severity: high\n    match:\n      comms: [sh]\n  - id: r1\n    name: B\n    type: exec\n    severity: high\n    match:\n      comms: [bash]",
		},
		{
			name: "invalid severity",
			yaml: "version: \"1\"\nrules:\n  - id: r1\n    name: A\n    type: exec\n    severity: extreme\n    match:\n      comms: [sh]",
		},
		{
			name: "unsupported type",
			yaml: "version: \"1\"\nrules:\n  - id: r1\n    name: A\n    type: net\n    severity: high\n    match:\n      comms: [sh]",
		},
		{
			name: "empty matchers",
			yaml: "version: \"1\"\nrules:\n  - id: r1\n    name: A\n    type: exec\n    severity: high\n    match: {}",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParsePolicy([]byte(tc.yaml)); err == nil {
				t.Fatalf("ParsePolicy(%s) = nil, want validation error", tc.name)
			}
		})
	}
}
