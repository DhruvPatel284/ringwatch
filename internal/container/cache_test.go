package container

import (
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"
)

var _ RuntimeResolver = (*DockerWatcher)(nil)

func TestCacheUpsertLookupAndRemove(t *testing.T) {
	c := NewCache()
	now := time.Now().UTC()

	info := ContainerInfo{
		ID:        "cid-1",
		Name:      "web",
		Image:     "nginx:1.27",
		CgroupID:  101,
		Labels:    map[string]string{"env": "prod"},
		StartedAt: now,
	}
	c.Upsert(info)

	if c.Len() != 1 {
		t.Fatalf("Len() = %d, want 1", c.Len())
	}

	got, ok := c.LookupByCgroup(101)
	if !ok {
		t.Fatal("LookupByCgroup(101) = false, want true")
	}
	if got.ID != "cid-1" || got.Name != "web" || got.Image != "nginx:1.27" || got.Labels["env"] != "prod" {
		t.Fatalf("unexpected ContainerInfo: %+v", got)
	}

	// Re-upserting same container ID under a new cgroup ID removes stale cgroup.
	info.CgroupID = 202
	c.Upsert(info)
	if _, ok := c.LookupByCgroup(101); ok {
		t.Fatal("stale cgroup 101 still present after Upsert with new cgroup 202")
	}
	if _, ok := c.LookupByCgroup(202); !ok {
		t.Fatal("new cgroup 202 missing after Upsert")
	}

	// RemoveByID removes both mappings.
	removedCg, ok := c.RemoveByID("cid-1")
	if !ok || removedCg != 202 {
		t.Fatalf("RemoveByID(cid-1) = (%d, %v), want (202, true)", removedCg, ok)
	}
	if _, ok := c.RemoveByID("cid-1"); ok {
		t.Fatal("second RemoveByID(cid-1) = true, want false")
	}
	if c.Len() != 0 {
		t.Fatalf("Len() = %d, want 0", c.Len())
	}

	// RemoveByCgroup removes both mappings.
	c.Upsert(ContainerInfo{ID: "cid-2", Name: "api", CgroupID: 303})
	removedInfo, ok := c.RemoveByCgroup(303)
	if !ok || removedInfo.ID != "cid-2" {
		t.Fatalf("RemoveByCgroup(303) = (%+v, %v), want cid-2, true", removedInfo, ok)
	}
	if _, ok := c.RemoveByID("cid-2"); ok {
		t.Fatal("cid-2 still present after RemoveByCgroup")
	}
}

func TestCacheIsolation(t *testing.T) {
	c := NewCache()
	labels := map[string]string{"team": "sec"}
	c.Upsert(ContainerInfo{
		ID:       "cid-iso",
		Name:     "worker",
		CgroupID: 555,
		Labels:   labels,
	})

	// Mutating caller's original labels map must not affect cached value.
	labels["team"] = "mutated"

	got, ok := c.LookupByCgroup(555)
	if !ok {
		t.Fatal("LookupByCgroup(555) = false, want true")
	}
	if got.Labels["team"] != "sec" {
		t.Fatalf("cached label mutated via input map: got %q, want %q", got.Labels["team"], "sec")
	}

	// Mutating returned labels map must not affect cached value.
	got.Labels["team"] = "mutated-again"
	got2, _ := c.LookupByCgroup(555)
	if got2.Labels["team"] != "sec" {
		t.Fatalf("cached label mutated via returned copy: got %q, want %q", got2.Labels["team"], "sec")
	}

	// Mutating TrackedCgroups() slice must not affect cache state.
	cgs := c.TrackedCgroups()
	if !slices.Equal(cgs, []uint64{555}) {
		t.Fatalf("TrackedCgroups() = %v, want [555]", cgs)
	}
	cgs[0] = 999999
	cgsAfter := c.TrackedCgroups()
	if !slices.Equal(cgsAfter, []uint64{555}) {
		t.Fatalf("TrackedCgroups() after external mutation = %v, want [555]", cgsAfter)
	}
}

func TestCacheConcurrency(t *testing.T) {
	c := NewCache()
	const workers = 8
	const iters = 200

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := range workers {
		go func(workerID int) {
			defer wg.Done()
			for i := range iters {
				cg := uint64(workerID*1000 + i + 1)
				id := fmt.Sprintf("cid-%d-%d", workerID, i)

				c.Upsert(ContainerInfo{
					ID:       id,
					Name:     "svc",
					CgroupID: cg,
					Labels:   map[string]string{"w": fmt.Sprintf("%d", workerID)},
				})
				_, _ = c.LookupByCgroup(cg)
				_ = c.TrackedCgroups()

				if i%2 == 0 {
					c.RemoveByID(id)
				} else {
					c.RemoveByCgroup(cg)
				}
			}
		}(w)
	}
	wg.Wait()

	if c.Len() != 0 {
		t.Fatalf("Len() = %d after concurrent cleanup, want 0", c.Len())
	}
}
