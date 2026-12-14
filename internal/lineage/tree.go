package lineage

import (
	"sync"
	"time"
)

const (
	defaultMaxNodes = 8192
	defaultNodeTTL  = 30 * time.Minute
	defaultMaxDepth = 16
)

// ProcessKey uniquely scopes a process node by its container cgroup and PID.
type ProcessKey struct {
	CgroupID uint64
	PID      uint32
}

// ProcessNode records metadata for an observed process execution.
type ProcessNode struct {
	CgroupID  uint64
	PID       uint32
	PPID      uint32
	UID       uint32
	Comm      string
	Filename  string
	StartedAt time.Time
}

// Config configures bounded capacity, TTL eviction, and ancestor walk depth.
type Config struct {
	MaxNodes int
	NodeTTL  time.Duration
	MaxDepth int
	Now      func() time.Time
}

// Tree is a thread-safe, bounded in-memory process lineage tracker.
type Tree struct {
	mu       sync.RWMutex
	nodes    map[ProcessKey]ProcessNode
	byCgroup map[uint64]map[uint32]struct{}
	maxNodes int
	nodeTTL  time.Duration
	maxDepth int
	nowFn    func() time.Time
}

// NewTree creates an initialized process lineage Tree.
func NewTree(cfg Config) *Tree {
	maxNodes := cfg.MaxNodes
	if maxNodes <= 0 {
		maxNodes = defaultMaxNodes
	}
	ttl := cfg.NodeTTL
	if ttl <= 0 {
		ttl = defaultNodeTTL
	}
	maxDepth := cfg.MaxDepth
	if maxDepth <= 0 {
		maxDepth = defaultMaxDepth
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Tree{
		nodes:    make(map[ProcessKey]ProcessNode),
		byCgroup: make(map[uint64]map[uint32]struct{}),
		maxNodes: maxNodes,
		nodeTTL:  ttl,
		maxDepth: maxDepth,
		nowFn:    nowFn,
	}
}

// RecordExec inserts or replaces a process node on execve (handling PID reuse
// and in-place exec image replacement) and enforces bounded capacity.
func (t *Tree) RecordExec(node ProcessNode) {
	if node.PID == 0 {
		return
	}
	now := t.nowFn()
	if node.StartedAt.IsZero() {
		node.StartedAt = now
	}

	key := ProcessKey{CgroupID: node.CgroupID, PID: node.PID}

	t.mu.Lock()
	defer t.mu.Unlock()

	if _, exists := t.nodes[key]; !exists && len(t.nodes) >= t.maxNodes {
		t.evictLocked(now)
	}

	t.nodes[key] = node
	pids, ok := t.byCgroup[node.CgroupID]
	if !ok {
		pids = make(map[uint32]struct{})
		t.byCgroup[node.CgroupID] = pids
	}
	pids[node.PID] = struct{}{}
}

// Lookup returns the recorded ProcessNode for (cgroupID, pid).
func (t *Tree) Lookup(cgroupID uint64, pid uint32) (ProcessNode, bool) {
	if pid == 0 {
		return ProcessNode{}, false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()

	node, ok := t.nodes[ProcessKey{CgroupID: cgroupID, PID: pid}]
	return node, ok
}

// Parent returns the immediate parent node for ppid within cgroupID.
func (t *Tree) Parent(cgroupID uint64, ppid uint32) (ProcessNode, bool) {
	if ppid == 0 {
		return ProcessNode{}, false
	}
	return t.Lookup(cgroupID, ppid)
}

// Ancestors returns up to MaxDepth ancestor nodes for (cgroupID, pid) in
// immediate-parent-first order, guarding against cycles and self-parenting.
func (t *Tree) Ancestors(cgroupID uint64, pid uint32) []ProcessNode {
	if pid == 0 {
		return nil
	}

	t.mu.RLock()
	defer t.mu.RUnlock()

	curr, ok := t.nodes[ProcessKey{CgroupID: cgroupID, PID: pid}]
	if !ok {
		return nil
	}
	return t.walkAncestorsLocked(cgroupID, pid, curr.PPID)
}

// AncestorsFromPPID walks ancestors starting from ppid when the child node
// itself is not yet recorded.
func (t *Tree) AncestorsFromPPID(cgroupID uint64, pid, ppid uint32) []ProcessNode {
	if ppid == 0 {
		return nil
	}

	t.mu.RLock()
	defer t.mu.RUnlock()

	return t.walkAncestorsLocked(cgroupID, pid, ppid)
}

func (t *Tree) walkAncestorsLocked(cgroupID uint64, startPID, nextPPID uint32) []ProcessNode {
	if nextPPID == 0 || nextPPID == startPID {
		return nil
	}

	visited := make(map[uint32]struct{}, t.maxDepth+1)
	if startPID != 0 {
		visited[startPID] = struct{}{}
	}

	var chain []ProcessNode
	ppid := nextPPID
	for range t.maxDepth {
		if ppid == 0 {
			break
		}
		if _, seen := visited[ppid]; seen {
			break
		}
		visited[ppid] = struct{}{}

		parent, ok := t.nodes[ProcessKey{CgroupID: cgroupID, PID: ppid}]
		if !ok {
			break
		}
		chain = append(chain, parent)
		if parent.PPID == 0 || parent.PPID == parent.PID {
			break
		}
		ppid = parent.PPID
	}
	return chain
}

// RemoveProcess deletes a single process node (e.g., on process exit).
func (t *Tree) RemoveProcess(cgroupID uint64, pid uint32) {
	t.mu.Lock()
	defer t.mu.Unlock()

	delete(t.nodes, ProcessKey{CgroupID: cgroupID, PID: pid})
	if pids, ok := t.byCgroup[cgroupID]; ok {
		delete(pids, pid)
		if len(pids) == 0 {
			delete(t.byCgroup, cgroupID)
		}
	}
}

// RemoveCgroup deletes all process nodes belonging to a stopped container.
func (t *Tree) RemoveCgroup(cgroupID uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()

	pids, ok := t.byCgroup[cgroupID]
	if !ok {
		return
	}
	for pid := range pids {
		delete(t.nodes, ProcessKey{CgroupID: cgroupID, PID: pid})
	}
	delete(t.byCgroup, cgroupID)
}

// Len returns the number of currently tracked process nodes.
func (t *Tree) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.nodes)
}

func (t *Tree) evictLocked(now time.Time) {
	// First pass: evict expired entries.
	for k, n := range t.nodes {
		if now.Sub(n.StartedAt) > t.nodeTTL {
			t.deleteNodeLocked(k)
		}
	}
	if len(t.nodes) < t.maxNodes {
		return
	}

	// Second pass: evict the oldest node to enforce strict capacity bound.
	var oldestKey ProcessKey
	var oldestTime time.Time
	first := true
	for k, n := range t.nodes {
		if first || n.StartedAt.Before(oldestTime) {
			oldestKey = k
			oldestTime = n.StartedAt
			first = false
		}
	}
	if !first {
		t.deleteNodeLocked(oldestKey)
	}
}

func (t *Tree) deleteNodeLocked(k ProcessKey) {
	delete(t.nodes, k)
	if pids, ok := t.byCgroup[k.CgroupID]; ok {
		delete(pids, k.PID)
		if len(pids) == 0 {
			delete(t.byCgroup, k.CgroupID)
		}
	}
}
