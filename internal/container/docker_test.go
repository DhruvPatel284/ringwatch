package container

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/docker/docker/client"
)

func TestDockerWatcherSyncPrunesStaleContainers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1.45/containers/json", "/containers/json":
			_, _ = w.Write([]byte(`[]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cache := NewCache()
	cache.Upsert(ContainerInfo{ID: "stale-cid", Name: "stale", CgroupID: 999})

	var untracked atomic.Uint64
	watcher, err := NewDockerWatcher(
		cache,
		CgroupHooks{
			OnUntrack: func(cg uint64) error {
				untracked.Store(cg)
				return nil
			},
		},
		nil,
		client.WithHost(srv.URL),
		client.WithHTTPClient(srv.Client()),
		client.WithVersion("1.45"),
	)
	if err != nil {
		t.Fatalf("NewDockerWatcher error = %v", err)
	}
	defer func() { _ = watcher.Close() }()

	if err := watcher.Sync(context.Background()); err != nil {
		t.Fatalf("Sync error = %v", err)
	}
	if cache.Len() != 0 {
		t.Fatalf("expected stale container pruned, cache.Len() = %d", cache.Len())
	}
	if untracked.Load() != 999 {
		t.Fatalf("expected OnUntrack(999), got %d", untracked.Load())
	}
	if ids := cache.ListIDs(); !slices.Equal(ids, []string{}) {
		t.Fatalf("expected empty ListIDs, got %v", ids)
	}
}
