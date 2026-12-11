package consumer

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"sync"
	"sync/atomic"
)

const (
	// TaskCommLen matches TASK_COMM_LEN in bpf/common.h.
	TaskCommLen = 16
	// MaxFilenameLen matches MAX_FILENAME_LEN in bpf/common.h.
	MaxFilenameLen = 256
	// RawEventSize is the exact byte size of struct event in bpf/common.h.
	RawEventSize = 328

	// EventTypeExec matches EVENT_TYPE_EXEC in bpf/common.h.
	EventTypeExec uint32 = 1
	// EventTypeFile matches EVENT_TYPE_FILE in bpf/common.h.
	EventTypeFile uint32 = 2
	// EventTypeNet matches EVENT_TYPE_NET in bpf/common.h.
	EventTypeNet uint32 = 3

	defaultWorkers   = 4
	defaultQueueSize = 1024
)

// ExecEvent is the runtime-agnostic Go representation of a decoded exec event.
type ExecEvent struct {
	TimestampNs uint64
	CgroupID    uint64
	PID         uint32
	PPID        uint32
	UID         uint32
	EventType   uint32
	Flags       uint32
	AddrFamily  uint16
	DstPort     uint16
	DstIP       [16]byte
	Comm        string
	Filename    string
}

// Reset zeroes all fields on ExecEvent before returning it to a sync.Pool.
func (e *ExecEvent) Reset() {
	*e = ExecEvent{}
}

// EventHandler processes decoded exec events emitted by the consumer.
type EventHandler interface {
	HandleExec(ctx context.Context, ev ExecEvent)
}

// EventHandlerFunc adapts a plain function to EventHandler.
type EventHandlerFunc func(ctx context.Context, ev ExecEvent)

// HandleExec implements EventHandler.
func (f EventHandlerFunc) HandleExec(ctx context.Context, ev ExecEvent) {
	f(ctx, ev)
}

// MetricsHooks allows optional external telemetry (e.g., Prometheus counters)
// to observe consumer throughput, drops, and decode errors.
type MetricsHooks struct {
	OnProcessed func()
	OnDropped   func()
	OnDecodeErr func()
}

// StatsSnapshot holds a point-in-time copy of consumer counters.
type StatsSnapshot struct {
	Processed    uint64
	Dropped      uint64
	DecodeErrors uint64
}

// Config configures the bounded worker pool and metrics hooks.
type Config struct {
	Workers   int
	QueueSize int
	Hooks     MetricsHooks
}

// Dispatcher decodes raw ring buffer records using a sync.Pool and dispatches
// them to a bounded worker pool without blocking the producer on slow handlers.
type Dispatcher struct {
	handler EventHandler
	workers int
	queue   chan *ExecEvent
	pool    sync.Pool
	hooks   MetricsHooks

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup

	processed    atomic.Uint64
	dropped      atomic.Uint64
	decodeErrors atomic.Uint64
}

// NewDispatcher creates a Dispatcher with bounded workers and queue capacity.
func NewDispatcher(handler EventHandler, cfg Config) (*Dispatcher, error) {
	if handler == nil {
		return nil, fmt.Errorf("event handler must not be nil")
	}
	workers := cfg.Workers
	if workers <= 0 {
		workers = defaultWorkers
	}
	queueSize := cfg.QueueSize
	if queueSize <= 0 {
		queueSize = defaultQueueSize
	}

	return &Dispatcher{
		handler: handler,
		workers: workers,
		queue:   make(chan *ExecEvent, queueSize),
		pool: sync.Pool{
			New: func() any { return &ExecEvent{} },
		},
		hooks:  cfg.Hooks,
		stopCh: make(chan struct{}),
	}, nil
}

// Start launches the bounded worker goroutines. Call StopAndWait to shut down.
func (d *Dispatcher) Start(ctx context.Context) {
	for range d.workers {
		d.wg.Add(1)
		go d.worker(ctx)
	}
}

// StopAndWait signals workers to stop and waits for all in-flight handlers to finish.
func (d *Dispatcher) StopAndWait() {
	d.stopOnce.Do(func() {
		close(d.stopCh)
	})
	d.wg.Wait()
}

// SubmitRaw decodes a raw binary sample into a pooled ExecEvent and enqueues it.
// If the queue is full or decoding fails, the event is dropped and returned to the pool.
func (d *Dispatcher) SubmitRaw(raw []byte) bool {
	ev := d.pool.Get().(*ExecEvent)
	if err := DecodeRawEvent(raw, ev); err != nil {
		ev.Reset()
		d.pool.Put(ev)
		d.decodeErrors.Add(1)
		if d.hooks.OnDecodeErr != nil {
			d.hooks.OnDecodeErr()
		}
		return false
	}

	select {
	case <-d.stopCh:
		ev.Reset()
		d.pool.Put(ev)
		return false
	default:
	}

	select {
	case d.queue <- ev:
		return true
	case <-d.stopCh:
		ev.Reset()
		d.pool.Put(ev)
		return false
	default:
		ev.Reset()
		d.pool.Put(ev)
		d.dropped.Add(1)
		if d.hooks.OnDropped != nil {
			d.hooks.OnDropped()
		}
		return false
	}
}

// Stats returns a snapshot of processed, dropped, and decode error counts.
func (d *Dispatcher) Stats() StatsSnapshot {
	return StatsSnapshot{
		Processed:    d.processed.Load(),
		Dropped:      d.dropped.Load(),
		DecodeErrors: d.decodeErrors.Load(),
	}
}

func (d *Dispatcher) worker(ctx context.Context) {
	defer d.wg.Done()

	for {
		select {
		case <-ctx.Done():
			return
		case <-d.stopCh:
			return
		case ev := <-d.queue:
			d.handleOne(ctx, ev)
		}
	}
}

func (d *Dispatcher) handleOne(ctx context.Context, ev *ExecEvent) {
	defer func() {
		ev.Reset()
		d.pool.Put(ev)
	}()

	d.handler.HandleExec(ctx, *ev)
	d.processed.Add(1)
	if d.hooks.OnProcessed != nil {
		d.hooks.OnProcessed()
	}
}

// DecodeRawEvent decodes a raw binary event matching struct event in bpf/common.h
// using the host's native byte order.
func DecodeRawEvent(raw []byte, dst *ExecEvent) error {
	return DecodeRawEventOrder(raw, binary.NativeEndian, dst)
}

// DecodeRawEventOrder decodes a raw binary event using the given byte order.
func DecodeRawEventOrder(raw []byte, order binary.ByteOrder, dst *ExecEvent) error {
	if dst == nil {
		return fmt.Errorf("destination ExecEvent must not be nil")
	}
	if len(raw) < RawEventSize {
		return fmt.Errorf("raw event too short: got %d bytes, want at least %d", len(raw), RawEventSize)
	}

	dst.TimestampNs = order.Uint64(raw[0:8])
	dst.CgroupID = order.Uint64(raw[8:16])
	dst.PID = order.Uint32(raw[16:20])
	dst.PPID = order.Uint32(raw[20:24])
	dst.UID = order.Uint32(raw[24:28])
	dst.EventType = order.Uint32(raw[28:32])
	dst.Flags = order.Uint32(raw[32:36])
	dst.AddrFamily = order.Uint16(raw[36:38])
	dst.DstPort = order.Uint16(raw[38:40])
	copy(dst.DstIP[:], raw[40:56])
	dst.Comm = cString(raw[56 : 56+TaskCommLen])
	dst.Filename = cString(raw[72 : 72+MaxFilenameLen])
	return nil
}

func cString(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		b = b[:idx]
	}
	return string(b)
}
