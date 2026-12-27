package policy

import (
	"testing"

	"github.com/DhruvPatel284/ringwatch/internal/container"
)

func TestBaselineNoiseFiltering(t *testing.T) {
	b := NewBaseline(BaselineConfig{})
	c := &container.ContainerInfo{ID: "c1", Image: "nginx:1.27"}

	noisyPaths := []string{
		"/proc/self/fd/3",
		"/proc/42/fd/10",
		"/dev/pts/ptmx",
		"/usr/lib/x86_64-linux-gnu/libssl.so.3",
		"/lib/libc.so",
	}
	for _, p := range noisyPaths {
		b.Observe(EventInput{EventType: RuleTypeFile, Filename: p, Container: c})
		if alert := b.CheckDrift(EventInput{EventType: RuleTypeFile, Filename: p, Container: c}); alert != nil {
			t.Fatalf("expected noisy file %q to be filtered, got drift alert: %+v", p, alert)
		}
	}

	// Real sensitive file is still observed and drift-checked.
	b.Observe(EventInput{EventType: RuleTypeFile, Filename: "/etc/nginx/nginx.conf", Container: c})
	if alert := b.CheckDrift(EventInput{EventType: RuleTypeFile, Filename: "/etc/shadow", Container: c}); alert == nil {
		t.Fatal("expected drift alert for unseen /etc/shadow, got nil")
	}

	// Custom ignore pattern works too.
	bCustom := NewBaseline(BaselineConfig{IgnoreFilePatterns: []string{"/var/cache/nginx/*"}})
	bCustom.Observe(EventInput{EventType: RuleTypeFile, Filename: "/etc/nginx/nginx.conf", Container: c})
	if alert := bCustom.CheckDrift(EventInput{EventType: RuleTypeFile, Filename: "/var/cache/nginx/tmp1", Container: c}); alert != nil {
		t.Fatalf("expected custom ignored path to be filtered, got %+v", alert)
	}
}

func TestDiffBaselines(t *testing.T) {
	c := &container.ContainerInfo{ID: "c1", Image: "alpine:3.20"}
	base := NewBaseline(BaselineConfig{})
	base.Observe(EventInput{EventType: RuleTypeExec, Filename: "/bin/sh", Container: c})

	cand := NewBaseline(BaselineConfig{})
	cand.Observe(EventInput{EventType: RuleTypeExec, Filename: "/bin/sh", Container: c})
	cand.Observe(EventInput{EventType: RuleTypeExec, Filename: "/usr/bin/curl", Container: c})
	cand.Observe(EventInput{EventType: RuleTypeFile, Filename: "/etc/shadow", Container: c})

	diff := DiffBaselines(base, cand)
	if diff.IsEmpty() || len(diff.Scopes) != 1 {
		t.Fatalf("expected 1 scope diff, got %+v", diff)
	}
	if len(diff.Scopes[0].AddedExec) != 1 || diff.Scopes[0].AddedExec[0] != "/usr/bin/curl" {
		t.Fatalf("unexpected AddedExec: %v", diff.Scopes[0].AddedExec)
	}
	if len(diff.Scopes[0].AddedFiles) != 1 || diff.Scopes[0].AddedFiles[0] != "/etc/shadow" {
		t.Fatalf("unexpected AddedFiles: %v", diff.Scopes[0].AddedFiles)
	}
}
