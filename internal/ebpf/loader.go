//go:build linux

package ebpf

import (
	"errors"
	"fmt"
	"sync"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

// ErrLoaderClosed is returned when operations are attempted on a closed Loader.
var ErrLoaderClosed = errors.New("ebpf loader is closed")

// Loader manages the lifecycle of ringwatch's eBPF objects, attached kernel
// links, and the tracked_cgroups filter map.
type Loader struct {
	mu     sync.Mutex
	objs   execObjects
	links  []link.Link
	closed bool
}

// NewLoader removes the memlock rlimit (for pre-5.11 kernels), loads the
// compiled eBPF objects, and attaches the sched_process_exec tracepoint.
func NewLoader() (*Loader, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock rlimit: %w", err)
	}

	var objs execObjects
	if err := loadExecObjects(&objs, nil); err != nil {
		return nil, fmt.Errorf("load exec bpf objects: %w", err)
	}

	tp, err := link.Tracepoint("sched", "sched_process_exec", objs.HandleExec, nil)
	if err != nil {
		_ = objs.Close()
		return nil, fmt.Errorf("attach tracepoint sched/sched_process_exec: %w", err)
	}

	return &Loader{
		objs:  objs,
		links: []link.Link{tp},
	}, nil
}

// EventsMap returns the BPF_MAP_TYPE_RINGBUF map used by the ring buffer reader.
func (l *Loader) EventsMap() *ciliumebpf.Map {
	return l.objs.Events
}

// TrackCgroup adds a container cgroup ID to the in-kernel tracked_cgroups map.
func (l *Loader) TrackCgroup(cgroupID uint64) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return ErrLoaderClosed
	}

	val := uint8(1)
	if err := l.objs.TrackedCgroups.Put(&cgroupID, &val); err != nil {
		return fmt.Errorf("track cgroup %d: %w", cgroupID, err)
	}
	return nil
}

// UntrackCgroup removes a container cgroup ID from tracked_cgroups.
// Removing a non-existent key is treated as a no-op.
func (l *Loader) UntrackCgroup(cgroupID uint64) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return ErrLoaderClosed
	}

	err := l.objs.TrackedCgroups.Delete(&cgroupID)
	if errors.Is(err, ciliumebpf.ErrKeyNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("untrack cgroup %d: %w", cgroupID, err)
	}
	return nil
}

// Close detaches all kernel links in reverse attachment order and closes the
// underlying eBPF objects. Calling Close more than once is safe.
func (l *Loader) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return nil
	}
	l.closed = true

	var errs []error
	for i := len(l.links) - 1; i >= 0; i-- {
		if l.links[i] != nil {
			if err := l.links[i].Close(); err != nil {
				errs = append(errs, fmt.Errorf("close bpf link %d: %w", i, err))
			}
		}
	}
	if err := l.objs.Close(); err != nil {
		errs = append(errs, fmt.Errorf("close bpf objects: %w", err))
	}

	return errors.Join(errs...)
}
