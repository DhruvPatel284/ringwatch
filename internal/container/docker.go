package container

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/events"
	"github.com/docker/docker/api/types/filters"
	"github.com/docker/docker/client"
)

const reconnectBackoff = time.Second

// CgroupHooks provides optional callbacks invoked when containers are added
// to or removed from the cache so eBPF maps (e.g., tracked_cgroups) stay in sync.
type CgroupHooks struct {
	OnTrack   func(cgroupID uint64) error
	OnUntrack func(cgroupID uint64) error
}

// DockerWatcher syncs running Docker containers into a Cache on startup and
// reconciles container start/die/destroy events via the Docker Engine API.
type DockerWatcher struct {
	cli    *client.Client
	cache  *Cache
	hooks  CgroupHooks
	scope  ScopeFilter
	logger *slog.Logger
}

// SetScope configures container include/exclude scoping for Sync and Watch.
func (w *DockerWatcher) SetScope(scope ScopeFilter) {
	w.scope = scope
}

// NewDockerWatcher constructs a DockerWatcher using Docker environment defaults
// plus any caller-supplied client options.
func NewDockerWatcher(cache *Cache, hooks CgroupHooks, logger *slog.Logger, opts ...client.Opt) (*DockerWatcher, error) {
	if cache == nil {
		cache = NewCache()
	}
	if logger == nil {
		logger = slog.Default()
	}

	allOpts := make([]client.Opt, 0, len(opts)+2)
	allOpts = append(allOpts, client.FromEnv, client.WithAPIVersionNegotiation())
	allOpts = append(allOpts, opts...)

	cli, err := client.NewClientWithOpts(allOpts...)
	if err != nil {
		return nil, fmt.Errorf("create docker client: %w", err)
	}

	return &DockerWatcher{
		cli:    cli,
		cache:  cache,
		hooks:  hooks,
		logger: logger,
	}, nil
}

// LookupByCgroup implements RuntimeResolver.
func (w *DockerWatcher) LookupByCgroup(cgroupID uint64) (ContainerInfo, bool) {
	return w.cache.LookupByCgroup(cgroupID)
}

// TrackedCgroups implements RuntimeResolver.
func (w *DockerWatcher) TrackedCgroups() []uint64 {
	return w.cache.TrackedCgroups()
}

// Close closes the underlying Docker Engine client.
func (w *DockerWatcher) Close() error {
	if w.cli == nil {
		return nil
	}
	return w.cli.Close()
}

// PauseContainer pauses a running container via the Docker Engine API.
func (w *DockerWatcher) PauseContainer(ctx context.Context, containerID string) error {
	if w.cli == nil {
		return errors.New("docker client is not initialized")
	}
	if containerID == "" {
		return errors.New("container ID must not be empty")
	}
	if err := w.cli.ContainerPause(ctx, containerID); err != nil {
		return fmt.Errorf("pause container %s: %w", containerID, err)
	}
	return nil
}

// Sync lists currently running containers, updates the cache + cgroup hooks,
// and prunes any cached containers that are no longer running.
func (w *DockerWatcher) Sync(ctx context.Context) error {
	containers, err := w.cli.ContainerList(ctx, container.ListOptions{})
	if err != nil {
		return fmt.Errorf("list running containers: %w", err)
	}

	seen := make(map[string]struct{}, len(containers))
	for _, c := range containers {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		seen[c.ID] = struct{}{}
		w.trackContainer(ctx, c.ID)
	}

	for _, existingID := range w.cache.ListIDs() {
		if _, ok := seen[existingID]; !ok {
			w.untrackContainer(existingID)
		}
	}
	return nil
}

// Watch subscribes to Docker container start/die/destroy events and performs
// a full Sync after subscribing on every connection (including reconnects).
func (w *DockerWatcher) Watch(ctx context.Context) error {
	eventFilter := filters.NewArgs(
		filters.Arg("type", string(events.ContainerEventType)),
		filters.Arg("event", string(events.ActionStart)),
		filters.Arg("event", string(events.ActionDie)),
		filters.Arg("event", string(events.ActionDestroy)),
	)

	for {
		if ctx.Err() != nil {
			return nil
		}

		// Subscribe before syncing so events emitted during Sync are not missed.
		msgCh, errCh := w.cli.Events(ctx, events.ListOptions{Filters: eventFilter})
		if err := w.Sync(ctx); err != nil && ctx.Err() == nil {
			w.logger.Warn("docker container sync failed", "err", err)
		}

		reopen := false

		for !reopen {
			select {
			case <-ctx.Done():
				return nil
			case err, ok := <-errCh:
				if !ok || ctx.Err() != nil {
					return nil
				}
				if err != nil && !errors.Is(err, io.EOF) {
					w.logger.Warn("docker event stream error; reconnecting", "err", err)
				}
				reopen = true
			case msg, ok := <-msgCh:
				if !ok {
					reopen = true
					continue
				}
				switch msg.Action {
				case events.ActionStart:
					w.trackContainer(ctx, msg.Actor.ID)
				case events.ActionDie, events.ActionDestroy:
					w.untrackContainer(msg.Actor.ID)
				}
			}
		}

		select {
		case <-ctx.Done():
			return nil
		case <-time.After(reconnectBackoff):
		}
	}
}

func (w *DockerWatcher) trackContainer(ctx context.Context, containerID string) {
	inspect, err := w.cli.ContainerInspect(ctx, containerID)
	if err != nil {
		w.logger.Warn("inspect container failed", "container_id", containerID, "err", err)
		return
	}
	if inspect.State == nil || inspect.State.Pid <= 0 {
		return
	}

	var image string
	var labels map[string]string
	if inspect.Config != nil {
		image = inspect.Config.Image
		labels = inspect.Config.Labels
	}
	name := strings.TrimPrefix(inspect.Name, "/")
	if !w.scope.Matches(name, image) {
		w.logger.Debug("skipping out-of-scope container", "container_id", inspect.ID, "name", name, "image", image)
		return
	}

	cgroupID, err := resolveCgroupIDByPID(inspect.State.Pid)
	if err != nil {
		w.logger.Warn("resolve container cgroup failed", "container_id", containerID, "pid", inspect.State.Pid, "err", err)
		return
	}

	var startedAt time.Time
	if inspect.State.StartedAt != "" {
		if parsed, parseErr := time.Parse(time.RFC3339Nano, inspect.State.StartedAt); parseErr == nil {
			startedAt = parsed
		}
	}

	info := ContainerInfo{
		ID:        inspect.ID,
		Name:      name,
		Image:     image,
		CgroupID:  cgroupID,
		Labels:    labels,
		StartedAt: startedAt,
	}
	w.cache.Upsert(info)

	if w.hooks.OnTrack != nil {
		if err := w.hooks.OnTrack(cgroupID); err != nil {
			w.logger.Warn("track cgroup hook failed", "container_id", info.ID, "cgroup_id", cgroupID, "err", err)
		}
	}
}

func (w *DockerWatcher) untrackContainer(containerID string) {
	cgroupID, ok := w.cache.RemoveByID(containerID)
	if !ok {
		return
	}
	if w.hooks.OnUntrack != nil {
		if err := w.hooks.OnUntrack(cgroupID); err != nil {
			w.logger.Warn("untrack cgroup hook failed", "container_id", containerID, "cgroup_id", cgroupID, "err", err)
		}
	}
}
