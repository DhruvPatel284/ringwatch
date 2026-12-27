package doctor

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestParseAndCheckKernelVersion(t *testing.T) {
	tests := []struct {
		release    string
		wantStatus string
		wantBlock  bool
	}{
		{release: "5.8.0", wantStatus: StatusPass, wantBlock: false},
		{release: "5.15.0-101-generic", wantStatus: StatusPass, wantBlock: false},
		{release: "7.0.0-56-generic", wantStatus: StatusPass, wantBlock: false},
		{release: "5.4.0-42-generic", wantStatus: StatusFail, wantBlock: true},
		{release: "4.19.0", wantStatus: StatusFail, wantBlock: true},
		{release: "invalid", wantStatus: StatusWarn, wantBlock: false},
	}

	for _, tc := range tests {
		res := CheckKernelVersion(tc.release)
		if res.Status != tc.wantStatus || res.Blocking != tc.wantBlock {
			t.Fatalf("CheckKernelVersion(%q) = %+v, want status=%q blocking=%v", tc.release, res, tc.wantStatus, tc.wantBlock)
		}
	}
}

func TestFormatTextAndJSON(t *testing.T) {
	rep := Report{
		GOOS:    "linux",
		GOARCH:  "amd64",
		Healthy: false,
		Checks: []CheckResult{
			{Name: "os", Status: StatusPass, Detail: "linux/amd64"},
			{Name: "btf", Status: StatusFail, Blocking: true, Detail: "missing vmlinux"},
		},
	}

	if !HasBlockingFailure(rep.Checks) {
		t.Fatal("HasBlockingFailure = false, want true")
	}

	txt := FormatText(rep)
	if !strings.Contains(txt, "[PASS] os") || !strings.Contains(txt, "[FAIL] btf") || !strings.Contains(txt, "NOT READY") {
		t.Fatalf("unexpected FormatText output:\n%s", txt)
	}

	raw, err := FormatJSON(rep)
	if err != nil {
		t.Fatalf("FormatJSON error = %v", err)
	}
	var decoded Report
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal error = %v", err)
	}
	if decoded.Healthy || len(decoded.Checks) != 2 {
		t.Fatalf("unexpected decoded JSON report: %+v", decoded)
	}
}

func TestRunChecksReturnsValidReport(t *testing.T) {
	rep := RunChecks(context.Background(), "")
	if len(rep.Checks) == 0 {
		t.Fatal("RunChecks returned empty checks slice")
	}
}
