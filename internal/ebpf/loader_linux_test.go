//go:build linux

package ebpf

import (
	"os"
	"testing"
)

func TestLoaderLifecycle(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("skipping eBPF loader integration test: requires root or CAP_BPF")
	}
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		t.Skip("skipping eBPF loader integration test: /sys/kernel/btf/vmlinux not available")
	}

	loader, err := NewLoader()
	if err != nil {
		t.Fatalf("NewLoader() error = %v", err)
	}
	t.Cleanup(func() {
		if closeErr := loader.Close(); closeErr != nil {
			t.Errorf("loader.Close() error = %v", closeErr)
		}
	})

	if loader.EventsMap() == nil {
		t.Fatal("EventsMap() returned nil")
	}

	const testCgroupID uint64 = 999999999
	if err := loader.TrackCgroup(testCgroupID); err != nil {
		t.Fatalf("TrackCgroup() error = %v", err)
	}
	if err := loader.UntrackCgroup(testCgroupID); err != nil {
		t.Fatalf("UntrackCgroup() error = %v", err)
	}
	// Idempotent untrack of missing key should succeed.
	if err := loader.UntrackCgroup(testCgroupID); err != nil {
		t.Fatalf("UntrackCgroup(missing) error = %v", err)
	}
	// Idempotent close should succeed.
	if err := loader.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if err := loader.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
}
