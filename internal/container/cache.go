package container

import (
	"maps"
	"sync"
)

// Cache is a thread-safe in-memory mapping of cgroup_id -> ContainerInfo,
// indexed by container ID for O(1) cleanup when containers stop or die.
type Cache struct {
	mu       sync.RWMutex
	byCgroup map[uint64]ContainerInfo
	byID     map[string]uint64
}

// NewCache creates an initialized, empty container Cache.
func NewCache() *Cache {
	return &Cache{
		byCgroup: make(map[uint64]ContainerInfo),
		byID:     make(map[string]uint64),
	}
}

// Upsert inserts or updates a container entry. If the container ID was already
// tracked under a different cgroup ID, the stale cgroup mapping is removed.
func (c *Cache) Upsert(info ContainerInfo) {
	stored := cloneContainerInfo(info)

	c.mu.Lock()
	defer c.mu.Unlock()

	if prevCgroup, exists := c.byID[stored.ID]; exists && prevCgroup != stored.CgroupID {
		delete(c.byCgroup, prevCgroup)
	}
	c.byCgroup[stored.CgroupID] = stored
	if stored.ID != "" {
		c.byID[stored.ID] = stored.CgroupID
	}
}

// RemoveByID removes a container by its container ID and returns the
// associated cgroup ID if it was present.
func (c *Cache) RemoveByID(id string) (uint64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	cgroupID, ok := c.byID[id]
	if !ok {
		return 0, false
	}
	delete(c.byID, id)
	delete(c.byCgroup, cgroupID)
	return cgroupID, true
}

// RemoveByCgroup removes a container by its cgroup ID and returns its
// ContainerInfo if it was present.
func (c *Cache) RemoveByCgroup(cgroupID uint64) (ContainerInfo, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	info, ok := c.byCgroup[cgroupID]
	if !ok {
		return ContainerInfo{}, false
	}
	delete(c.byCgroup, cgroupID)
	if info.ID != "" {
		delete(c.byID, info.ID)
	}
	return cloneContainerInfo(info), true
}

// LookupByCgroup returns a defensive copy of the ContainerInfo for cgroupID.
func (c *Cache) LookupByCgroup(cgroupID uint64) (ContainerInfo, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	info, ok := c.byCgroup[cgroupID]
	if !ok {
		return ContainerInfo{}, false
	}
	return cloneContainerInfo(info), true
}

// TrackedCgroups returns a fresh slice snapshot of all tracked cgroup IDs.
func (c *Cache) TrackedCgroups() []uint64 {
	c.mu.RLock()
	defer c.mu.RUnlock()

	out := make([]uint64, 0, len(c.byCgroup))
	for cg := range c.byCgroup {
		out = append(out, cg)
	}
	return out
}

// Len returns the number of currently tracked containers.
func (c *Cache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()

	return len(c.byCgroup)
}

// ListIDs returns a snapshot of all currently cached container IDs.
func (c *Cache) ListIDs() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()

	out := make([]string, 0, len(c.byID))
	for id := range c.byID {
		out = append(out, id)
	}
	return out
}

func cloneContainerInfo(info ContainerInfo) ContainerInfo {
	if info.Labels != nil {
		info.Labels = maps.Clone(info.Labels)
	}
	return info
}
