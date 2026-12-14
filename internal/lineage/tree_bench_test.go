package lineage

import "testing"

func BenchmarkTreeRecordExecAndAncestors(b *testing.B) {
	tree := NewTree(Config{MaxNodes: 4096, MaxDepth: 8})
	const cg uint64 = 100

	tree.RecordExec(ProcessNode{CgroupID: cg, PID: 1, PPID: 0, Comm: "init", Filename: "/sbin/init"})
	tree.RecordExec(ProcessNode{CgroupID: cg, PID: 10, PPID: 1, Comm: "node", Filename: "/usr/local/bin/node"})
	tree.RecordExec(ProcessNode{CgroupID: cg, PID: 20, PPID: 10, Comm: "make", Filename: "/usr/bin/make"})

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		tree.RecordExec(ProcessNode{CgroupID: cg, PID: 30, PPID: 20, Comm: "sh", Filename: "/bin/sh"})
		_ = tree.Ancestors(cg, 30)
	}
}
