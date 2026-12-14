package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"github.com/DhruvPatel284/ringwatch/internal/alert"
	"github.com/DhruvPatel284/ringwatch/internal/container"
	"github.com/DhruvPatel284/ringwatch/internal/lineage"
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
  - id: file-sensitive-read
    name: Sensitive Credential Access
    type: file
    severity: critical
    match:
      paths:
        - /etc/shadow
      globs:
        - /root/.ssh/*
  - id: file-etc-write
    name: Write Under /etc
    type: file
    severity: high
    match:
      path_prefixes:
        - /etc
      write_only: true
  - id: net-imds
    name: Cloud Metadata Access
    type: net
    severity: critical
    match:
      ips:
        - 169.254.169.254
      ports:
        - 80
  - id: net-c2-cidr
    name: Suspicious Outbound Range
    type: net
    severity: high
    match:
      cidrs:
        - 10.20.0.0/16
        - fd00::/8
      port_ranges:
        - 4444-4450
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
	if eng.RuleCount() != 7 {
		t.Fatalf("RuleCount() = %d, want 7 (disabled rule excluded)", eng.RuleCount())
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

func TestEvaluateFileRules(t *testing.T) {
	pf, err := ParsePolicy([]byte(samplePolicyYAML))
	if err != nil {
		t.Fatalf("ParsePolicy() error = %v", err)
	}
	eng, err := NewEngine(pf)
	if err != nil {
		t.Fatalf("NewEngine() error = %v", err)
	}

	cinfo := &container.ContainerInfo{ID: "cid-1", Name: "app", Image: "alpine:3.20", CgroupID: 10}

	// Exact path match (/etc/shadow) with O_RDONLY (0) -> file-sensitive-read only (write_only skipped).
	alerts := eng.Evaluate(EventInput{
		EventType: RuleTypeFile,
		PID:       11,
		Comm:      "cat",
		Filename:  "/etc/shadow",
		Flags:     0,
		Container: cinfo,
	})
	if len(alerts) != 1 || alerts[0].RuleID != "file-sensitive-read" || alerts[0].File == nil || alerts[0].File.Path != "/etc/shadow" {
		t.Fatalf("expected file-sensitive-read alert, got %+v", alerts)
	}

	// Glob match (/root/.ssh/id_rsa).
	alerts = eng.Evaluate(EventInput{
		EventType: RuleTypeFile,
		PID:       12,
		Comm:      "scp",
		Filename:  "/root/.ssh/id_rsa",
		Container: cinfo,
	})
	if len(alerts) != 1 || alerts[0].RuleID != "file-sensitive-read" {
		t.Fatalf("expected glob match for /root/.ssh/id_rsa, got %+v", alerts)
	}

	// Prefix boundary check: /etcetera/conf must NOT match /etc prefix.
	alerts = eng.Evaluate(EventInput{
		EventType: RuleTypeFile,
		PID:       13,
		Comm:      "sh",
		Filename:  "/etcetera/conf",
		Flags:     1, // O_WRONLY
		Container: cinfo,
	})
	if len(alerts) != 0 {
		t.Fatalf("expected 0 alerts for /etcetera/conf, got %+v", alerts)
	}

	// Prefix match with O_WRONLY (1) on /etc/hosts -> file-etc-write.
	alerts = eng.Evaluate(EventInput{
		EventType: RuleTypeFile,
		PID:       14,
		Comm:      "sh",
		Filename:  "/etc/hosts",
		Flags:     1, // O_WRONLY
		Container: cinfo,
	})
	if len(alerts) != 1 || alerts[0].RuleID != "file-etc-write" || alerts[0].File.Flags != 1 {
		t.Fatalf("expected file-etc-write alert, got %+v", alerts)
	}
}

func TestEvaluateNetRules(t *testing.T) {
	pf, err := ParsePolicy([]byte(samplePolicyYAML))
	if err != nil {
		t.Fatalf("ParsePolicy() error = %v", err)
	}
	eng, err := NewEngine(pf)
	if err != nil {
		t.Fatalf("NewEngine() error = %v", err)
	}

	// Exact IP + port match (IMDS).
	alerts := eng.Evaluate(EventInput{
		EventType: RuleTypeNet,
		PID:       21,
		Comm:      "curl",
		DstIP:     netip.MustParseAddr("169.254.169.254"),
		DstPort:   80,
		Protocol:  "tcp",
	})
	if len(alerts) != 1 || alerts[0].RuleID != "net-imds" || alerts[0].Network == nil || alerts[0].Network.DstIP != "169.254.169.254" || alerts[0].Network.DstPort != 80 {
		t.Fatalf("expected net-imds alert, got %+v", alerts)
	}

	// Port mismatch on IMDS IP -> no alert.
	alerts = eng.Evaluate(EventInput{
		EventType: RuleTypeNet,
		PID:       22,
		Comm:      "curl",
		DstIP:     netip.MustParseAddr("169.254.169.254"),
		DstPort:   443,
	})
	if len(alerts) != 0 {
		t.Fatalf("expected 0 alerts for port mismatch, got %+v", alerts)
	}

	// IPv4 CIDR + port range match.
	alerts = eng.Evaluate(EventInput{
		EventType: RuleTypeNet,
		PID:       23,
		Comm:      "nc",
		DstIP:     netip.MustParseAddr("10.20.5.9"),
		DstPort:   4444,
	})
	if len(alerts) != 1 || alerts[0].RuleID != "net-c2-cidr" {
		t.Fatalf("expected net-c2-cidr IPv4 alert, got %+v", alerts)
	}

	// IPv6 CIDR + port range match.
	alerts = eng.Evaluate(EventInput{
		EventType: RuleTypeNet,
		PID:       24,
		Comm:      "nc",
		DstIP:     netip.MustParseAddr("fd12::1"),
		DstPort:   4450,
	})
	if len(alerts) != 1 || alerts[0].RuleID != "net-c2-cidr" || alerts[0].Network.DstIP != "fd12::1" {
		t.Fatalf("expected net-c2-cidr IPv6 alert, got %+v", alerts)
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
			yaml: "version: \"1\"\nrules:\n  - id: r1\n    name: A\n    type: socket\n    severity: high\n    match:\n      comms: [sh]",
		},
		{
			name: "empty exec matchers",
			yaml: "version: \"1\"\nrules:\n  - id: r1\n    name: A\n    type: exec\n    severity: high\n    match: {}",
		},
		{
			name: "invalid file glob",
			yaml: "version: \"1\"\nrules:\n  - id: f1\n    name: Bad Glob\n    type: file\n    severity: high\n    match:\n      globs: [\"[unclosed\"]",
		},
		{
			name: "empty file matchers",
			yaml: "version: \"1\"\nrules:\n  - id: f2\n    name: Empty File\n    type: file\n    severity: low\n    match: {}",
		},
		{
			name: "invalid net CIDR",
			yaml: "version: \"1\"\nrules:\n  - id: n1\n    name: Bad CIDR\n    type: net\n    severity: high\n    match:\n      cidrs: [\"999.0.0.0/8\"]",
		},
		{
			name: "invalid net IP",
			yaml: "version: \"1\"\nrules:\n  - id: n2\n    name: Bad IP\n    type: net\n    severity: high\n    match:\n      ips: [\"not-an-ip\"]",
		},
		{
			name: "invalid net port",
			yaml: "version: \"1\"\nrules:\n  - id: n3\n    name: Bad Port\n    type: net\n    severity: high\n    match:\n      ports: [70000]",
		},
		{
			name: "invalid net port range",
			yaml: "version: \"1\"\nrules:\n  - id: n4\n    name: Bad Range\n    type: net\n    severity: high\n    match:\n      port_ranges: [\"9000-8000\"]",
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

func TestEvaluateLineageParentRule(t *testing.T) {
	const lineageYAML = `
version: "1"
rules:
  - id: exec-node-shell
    name: Node Spawning Shell
    type: exec
    severity: critical
    match:
      binaries:
        - /bin/sh
        - /bin/bash
      parent_comms:
        - node
        - python3
`
	pf, err := ParsePolicy([]byte(lineageYAML))
	if err != nil {
		t.Fatalf("ParsePolicy() error = %v", err)
	}
	eng, err := NewEngine(pf)
	if err != nil {
		t.Fatalf("NewEngine() error = %v", err)
	}

	// Non-matching parent -> no alert.
	alerts := eng.Evaluate(EventInput{
		EventType:  RuleTypeExec,
		PID:        100,
		PPID:       1,
		Comm:       "sh",
		Filename:   "/bin/sh",
		ParentComm: "systemd",
	})
	if len(alerts) != 0 {
		t.Fatalf("expected 0 alerts for non-matching parent, got %+v", alerts)
	}

	// Direct parent match (node -> /bin/sh) -> alert with ParentComm enriched.
	alerts = eng.Evaluate(EventInput{
		EventType:      RuleTypeExec,
		PID:            101,
		PPID:           42,
		Comm:           "sh",
		Filename:       "/bin/sh",
		ParentComm:     "node",
		ParentFilename: "/usr/local/bin/node",
	})
	if len(alerts) != 1 || alerts[0].RuleID != "exec-node-shell" || alerts[0].Process.ParentComm != "node" {
		t.Fatalf("expected exec-node-shell alert, got %+v", alerts)
	}

	// Ancestor match (python3 -> make -> /bin/bash) -> alert.
	alerts = eng.Evaluate(EventInput{
		EventType:  RuleTypeExec,
		PID:        102,
		PPID:       55,
		Comm:       "bash",
		Filename:   "/bin/bash",
		ParentComm: "make",
		Ancestors: []lineage.ProcessNode{
			{PID: 55, PPID: 40, Comm: "make", Filename: "/usr/bin/make"},
			{PID: 40, PPID: 1, Comm: "python3", Filename: "/usr/bin/python3"},
		},
	})
	if len(alerts) != 1 || alerts[0].RuleID != "exec-node-shell" {
		t.Fatalf("expected ancestor match for python3 -> make -> /bin/bash, got %+v", alerts)
	}
}
