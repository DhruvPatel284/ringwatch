package lineage

import (
	"sync"
	"testing"
	"time"
)

func TestTreeParentAndAncestors(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	tree := NewTree(Config{MaxDepth: 8, Now: func() time.Time { return now }})

	const cg uint64 = 1001
	tree.RecordExec(ProcessNode{CgroupID: cg, PID: 1, PPID: 0, Comm: "init", Filename: "/sbin/init"})
	tree.RecordExec(ProcessNode{CgroupID: cg, PID: 42, PPID: 1, Comm: "node", Filename: "/usr/local/bin/node"})
	tree.RecordExec(ProcessNode{CgroupID: cg, PID: 99, PPID: 42, Comm: "sh", Filename: "/bin/sh"})

	parent, ok := tree.Parent(cg, 42)
	if !ok || parent.Comm != "node" || parent.Filename != "/usr/local/bin/node" {
		t.Fatalf("Parent(42) = (%+v, %v), want node", parent, ok)
	}

	ancestors := tree.Ancestors(cg, 99)
	if len(ancestors) != 2 {
		t.Fatalf("len(Ancestors(99)) = %d, want 2 (%+v)", len(ancestors), ancestors)
	}
	if ancestors[0].PID != 42 || ancestors[1].PID != 1 {
		t.Fatalf("unexpected ancestor order: %+v", ancestors)
	}
}

func TestTreeCycleAndSelfParentSafety(t *testing.T) {
	tree := NewTree(Config{MaxDepth: 4})
	const cg uint64 = 2002

	// Self-parenting node (PID == PPID) must terminate cleanly.
	tree.RecordExec(ProcessNode{CgroupID: cg, PID: 10, PPID: 10, Comm: "self"})
	if got := tree.Ancestors(cg, 10); len(got) != 0 {
		t.Fatalf("self-parent Ancestors(10) = %+v, want empty", got)
	}

	// Cycle: 20 -> 21 -> 20 must terminate without infinite loop.
	tree.RecordExec(ProcessNode{CgroupID: cg, PID: 20, PPID: 21, Comm: "a"})
	tree.RecordExec(ProcessNode{CgroupID: cg, PID: 21, PPID: 20, Comm: "b"})
	got := tree.Ancestors(cg, 20)
	if len(got) != 1 || got[0].PID != 21 {
		t.Fatalf("cycle Ancestors(20) = %+v, want [PID 21]", got)
	}
}

func TestTreePIDReuseAndEviction(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	tree := NewTree(Config{
		MaxNodes: 2,
		NodeTTL:  5 * time.Second,
		Now:      func() time.Time { return now },
	})

	const cg uint64 = 3003
	tree.RecordExec(ProcessNode{CgroupID: cg, PID: 50, PPID: 1, Comm: "python3", Filename: "/usr/bin/python3"})
	// PID reuse / execve replacement updates metadata in place.
	tree.RecordExec(ProcessNode{CgroupID: cg, PID: 50, PPID: 1, Comm: "sh", Filename: "/bin/sh"})
	got, ok := tree.Lookup(cg, 50)
	if !ok || got.Comm != "sh" {
		t.Fatalf("Lookup(50) after reuse = (%+v, %v), want sh", got, ok)
	}

	// Capacity eviction keeps Len() <= MaxNodes.
	now = now.Add(time.Second)
	tree.RecordExec(ProcessNode{CgroupID: cg, PID: 51, PPID: 1, Comm: "p1"})
	now = now.Add(time.Second)
	tree.RecordExec(ProcessNode{CgroupID: cg, PID: 52, PPID: 1, Comm: "p2"})
	if tree.Len() > 2 {
		t.Fatalf("Len() = %d, want <= 2", tree.Len())
	}

	// RemoveCgroup cleans up all processes for that container.
	tree.RemoveCgroup(cg)
	if tree.Len() != 0 {
		t.Fatalf("Len() after RemoveCgroup = %d, want 0", tree.Len())
	}
}

func TestTreeConcurrency(t *testing.T) {
	tree := NewTree(Config{MaxNodes: 256})
	var wg sync.WaitGroup

	for w := range 8 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			cg := uint64(worker%3 + 1)
			for i := range 100 {
				pid := uint32(worker*1000 + i + 2)
				tree.RecordExec(ProcessNode{
					CgroupID: cg,
					PID:      pid,
					PPID:     1,
					Comm:     "worker",
				})
				_, _ = tree.Parent(cg, 1)
				_ = tree.Ancestors(cg, pid)
				if i%3 == 0 {
					tree.RemoveProcess(cg, pid)
				}
			}
			tree.RemoveCgroup(cg)
		}(w)
	}
	wg.Wait()
}
