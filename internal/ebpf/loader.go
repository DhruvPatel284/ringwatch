//go:build linux

package ebpf

import (
	"errors"
	"fmt"
	"os"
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
	mu       sync.Mutex
	objs     execObjects
	fileObjs fileObjects
	netObjs  netObjects
	links    []link.Link
	closed   bool
}

// NewLoader removes the memlock rlimit (for pre-5.11 kernels), loads the
// compiled eBPF objects (sharing tracked_cgroups and events maps across probes),
// and attaches sched_process_exec, sys_enter_openat, and sys_enter_connect.
func NewLoader() (*Loader, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock rlimit: %w", err)
	}

	var objs execObjects
	if err := loadExecObjects(&objs, nil); err != nil {
		return nil, fmt.Errorf("load exec bpf objects: %w", err)
	}

	sharedMaps := &ciliumebpf.CollectionOptions{
		MapReplacements: map[string]*ciliumebpf.Map{
			"tracked_cgroups": objs.TrackedCgroups,
			"events":          objs.Events,
			"ringbuf_drops":   objs.RingbufDrops,
		},
	}

	fileSpec, err := loadFile()
	if err != nil {
		_ = objs.Close()
		return nil, fmt.Errorf("load file bpf spec: %w", err)
	}
	var fileObjs fileObjects
	if err := fileSpec.LoadAndAssign(&fileObjs, sharedMaps); err != nil {
		_ = objs.Close()
		return nil, fmt.Errorf("load file bpf objects: %w", err)
	}

	netSpec, err := loadNet()
	if err != nil {
		_ = fileObjs.Close()
		_ = objs.Close()
		return nil, fmt.Errorf("load net bpf spec: %w", err)
	}
	var netObjs netObjects
	if err := netSpec.LoadAndAssign(&netObjs, sharedMaps); err != nil {
		_ = fileObjs.Close()
		_ = objs.Close()
		return nil, fmt.Errorf("load net bpf objects: %w", err)
	}

	tpExec, err := link.Tracepoint("sched", "sched_process_exec", objs.HandleExec, nil)
	if err != nil {
		_ = netObjs.Close()
		_ = fileObjs.Close()
		_ = objs.Close()
		return nil, fmt.Errorf("attach tracepoint sched/sched_process_exec: %w", err)
	}

	tpOpenat, err := link.Tracepoint("syscalls", "sys_enter_openat", fileObjs.HandleOpenat, nil)
	if err != nil {
		_ = tpExec.Close()
		_ = netObjs.Close()
		_ = fileObjs.Close()
		_ = objs.Close()
		return nil, fmt.Errorf("attach tracepoint syscalls/sys_enter_openat: %w", err)
	}

	tpConnect, err := link.Tracepoint("syscalls", "sys_enter_connect", netObjs.HandleConnect, nil)
	if err != nil {
		_ = tpOpenat.Close()
		_ = tpExec.Close()
		_ = netObjs.Close()
		_ = fileObjs.Close()
		_ = objs.Close()
		return nil, fmt.Errorf("attach tracepoint syscalls/sys_enter_connect: %w", err)
	}

	links := []link.Link{tpExec, tpOpenat, tpConnect}

	// open(2) is present on x86-64 (used by musl/Alpine) and absent on arm64.
	if tpOpen, err := link.Tracepoint("syscalls", "sys_enter_open", fileObjs.HandleOpen, nil); err == nil {
		links = append(links, tpOpen)
	} else if !errors.Is(err, os.ErrNotExist) {
		for i := len(links) - 1; i >= 0; i-- {
			_ = links[i].Close()
		}
		_ = netObjs.Close()
		_ = fileObjs.Close()
		_ = objs.Close()
		return nil, fmt.Errorf("attach tracepoint syscalls/sys_enter_open: %w", err)
	}

	// openat2(2) is available on Linux 5.6+.
	if tpOpenat2, err := link.Tracepoint("syscalls", "sys_enter_openat2", fileObjs.HandleOpenat2, nil); err == nil {
		links = append(links, tpOpenat2)
	} else if !errors.Is(err, os.ErrNotExist) {
		for i := len(links) - 1; i >= 0; i-- {
			_ = links[i].Close()
		}
		_ = netObjs.Close()
		_ = fileObjs.Close()
		_ = objs.Close()
		return nil, fmt.Errorf("attach tracepoint syscalls/sys_enter_openat2: %w", err)
	}

	return &Loader{
		objs:     objs,
		fileObjs: fileObjs,
		netObjs:  netObjs,
		links:    links,
	}, nil
}

// RingbufDrops returns the total number of kernel-side bpf_ringbuf_reserve
// failures summed across all CPUs.
func (l *Loader) RingbufDrops() (uint64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return 0, ErrLoaderClosed
	}

	var perCPU []uint64
	if err := l.objs.RingbufDrops.Lookup(uint32(0), &perCPU); err != nil {
		return 0, fmt.Errorf("lookup ringbuf_drops: %w", err)
	}
	var total uint64
	for _, v := range perCPU {
		total += v
	}
	return total, nil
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
	if err := l.netObjs.Close(); err != nil {
		errs = append(errs, fmt.Errorf("close net bpf objects: %w", err))
	}
	if err := l.fileObjs.Close(); err != nil {
		errs = append(errs, fmt.Errorf("close file bpf objects: %w", err))
	}
	if err := l.objs.Close(); err != nil {
		errs = append(errs, fmt.Errorf("close exec bpf objects: %w", err))
	}

	return errors.Join(errs...)
}
