package policy

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"

	"github.com/DhruvPatel284/ringwatch/internal/container"
)

func TestBaselineLearnExportAndDrift(t *testing.T) {
	b := NewBaseline(BaselineConfig{
		MaxScopes:          16,
		MaxEntriesPerScope: 64,
		DriftSeverity:      SeverityHigh,
	})

	web := &container.ContainerInfo{ID: "c1", Name: "web", Image: "nginx:1.27", CgroupID: 10}

	// Learn normal exec, file, and net events (with duplicates).
	for range 3 {
		b.Observe(EventInput{EventType: RuleTypeExec, Filename: "/usr/sbin/nginx", Comm: "nginx", Container: web})
		b.Observe(EventInput{EventType: RuleTypeFile, Filename: "/etc/nginx/nginx.conf", Container: web})
		b.Observe(EventInput{EventType: RuleTypeNet, DstIP: netip.MustParseAddr("10.0.0.10"), DstPort: 5432, Container: web})
	}

	// Known events must not trigger drift.
	if da := b.CheckDrift(EventInput{EventType: RuleTypeExec, Filename: "/usr/sbin/nginx", Container: web}); da != nil {
		t.Fatalf("expected no drift for learned exec, got %+v", da)
	}
	if da := b.CheckDrift(EventInput{EventType: RuleTypeFile, Filename: "/etc/nginx/nginx.conf", Container: web}); da != nil {
		t.Fatalf("expected no drift for learned file, got %+v", da)
	}
	if da := b.CheckDrift(EventInput{EventType: RuleTypeNet, DstIP: netip.MustParseAddr("10.0.0.10"), DstPort: 5432, Container: web}); da != nil {
		t.Fatalf("expected no drift for learned net, got %+v", da)
	}

	// Unseen behavior must trigger drift alerts with configured severity.
	if da := b.CheckDrift(EventInput{EventType: RuleTypeExec, Filename: "/bin/sh", Comm: "sh", Container: web}); da == nil || da.Severity != SeverityHigh || da.RuleID != "baseline-drift-exec" {
		t.Fatalf("expected exec drift alert, got %+v", da)
	}
	if da := b.CheckDrift(EventInput{EventType: RuleTypeFile, Filename: "/etc/shadow", Container: web}); da == nil || da.RuleID != "baseline-drift-file" {
		t.Fatalf("expected file drift alert, got %+v", da)
	}
	if da := b.CheckDrift(EventInput{EventType: RuleTypeNet, DstIP: netip.MustParseAddr("198.51.100.5"), DstPort: 4444, Container: web}); da == nil || da.RuleID != "baseline-drift-net" {
		t.Fatalf("expected net drift alert, got %+v", da)
	}

	// Export YAML, round-trip parse, and reload into a fresh Baseline.
	yamlBytes, err := b.ExportYAML()
	if err != nil {
		t.Fatalf("ExportYAML() error = %v", err)
	}
	pf, err := ParsePolicy(yamlBytes)
	if err != nil {
		t.Fatalf("ParsePolicy(exported) error = %v\nyaml:\n%s", err, string(yamlBytes))
	}
	if len(pf.Rules) != 3 {
		t.Fatalf("exported rules = %d, want 3 (exec, file, net)", len(pf.Rules))
	}

	tmpPath := filepath.Join(t.TempDir(), "baseline.yaml")
	if err := b.ExportToFile(tmpPath); err != nil {
		t.Fatalf("ExportToFile() error = %v", err)
	}
	reloaded, err := LoadBaselineFromFile(tmpPath, BaselineConfig{})
	if err != nil {
		t.Fatalf("LoadBaselineFromFile() error = %v", err)
	}
	if da := reloaded.CheckDrift(EventInput{EventType: RuleTypeExec, Filename: "/usr/sbin/nginx", Container: web}); da != nil {
		t.Fatalf("reloaded baseline flagged known exec: %+v", da)
	}
	if da := reloaded.CheckDrift(EventInput{EventType: RuleTypeExec, Filename: "/bin/sh", Container: web}); da == nil {
		t.Fatal("reloaded baseline missed /bin/sh drift")
	}
}

func TestBaselineBoundsAndConcurrency(t *testing.T) {
	b := NewBaseline(BaselineConfig{
		MaxScopes:          2,
		MaxEntriesPerScope: 3,
	})

	c1 := &container.ContainerInfo{Image: "img-1"}
	c2 := &container.ContainerInfo{Image: "img-2"}
	c3 := &container.ContainerInfo{Image: "img-3"}

	// Fill c1 up to MaxEntriesPerScope=3; 4th entry must drop.
	for i := range 4 {
		ok := b.Observe(EventInput{EventType: RuleTypeExec, Filename: fmt.Sprintf("/bin/p%d", i), Container: c1})
		if i < 3 && !ok {
			t.Fatalf("Observe(%d) = false, want true", i)
		}
		if i == 3 && ok {
			t.Fatal("Observe(3) = true, want false (entry cap)")
		}
	}

	// Fill c2 (allowed), then c3 (dropped due to MaxScopes=2).
	if !b.Observe(EventInput{EventType: RuleTypeExec, Filename: "/bin/a", Container: c2}) {
		t.Fatal("Observe(c2) = false, want true")
	}
	if b.Observe(EventInput{EventType: RuleTypeExec, Filename: "/bin/b", Container: c3}) {
		t.Fatal("Observe(c3) = true, want false (scope cap)")
	}
	if b.ScopeCount() != 2 || b.DroppedObservations() != 2 {
		t.Fatalf("ScopeCount=%d Dropped=%d, want 2 and 2", b.ScopeCount(), b.DroppedObservations())
	}

	// Concurrent Observe + CheckDrift + ExportYAML under -race.
	var wg sync.WaitGroup
	for w := range 6 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 50 {
				in := EventInput{
					EventType: RuleTypeExec,
					Filename:  fmt.Sprintf("/usr/bin/tool-%d", i%5),
					Container: c2,
				}
				b.Observe(in)
				_ = b.CheckDrift(in)
				if i%25 == 0 {
					_, _ = b.ExportYAML()
				}
			}
		}(w)
	}
	wg.Wait()
}
