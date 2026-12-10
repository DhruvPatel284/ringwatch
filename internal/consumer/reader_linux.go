//go:build linux

package consumer

import (
	"context"
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
)

// Reader consumes raw exec events from an eBPF BPF_MAP_TYPE_RINGBUF map and
// dispatches them through a bounded Dispatcher worker pool.
type Reader struct {
	rb         *ringbuf.Reader
	dispatcher *Dispatcher
}

// NewReader opens a ringbuf.Reader on eventsMap and wires it to a Dispatcher.
func NewReader(eventsMap *ebpf.Map, handler EventHandler, cfg Config) (*Reader, error) {
	if eventsMap == nil {
		return nil, fmt.Errorf("events map must not be nil")
	}
	disp, err := NewDispatcher(handler, cfg)
	if err != nil {
		return nil, err
	}

	rb, err := ringbuf.NewReader(eventsMap)
	if err != nil {
		return nil, fmt.Errorf("create ringbuf reader: %w", err)
	}

	return &Reader{
		rb:         rb,
		dispatcher: disp,
	}, nil
}

// Run starts the worker pool and reads ring buffer records until ctx is cancelled.
func (r *Reader) Run(ctx context.Context) error {
	r.dispatcher.Start(ctx)
	defer r.dispatcher.StopAndWait()

	// Unblock r.rb.Read() when ctx is cancelled.
	go func() {
		<-ctx.Done()
		_ = r.rb.Close()
	}()

	for {
		rec, err := r.rb.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) && ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("read ringbuf record: %w", err)
		}
		r.dispatcher.SubmitRaw(rec.RawSample)
	}
}

// Stats returns a snapshot of processed, dropped, and decode error counters.
func (r *Reader) Stats() StatsSnapshot {
	return r.dispatcher.Stats()
}

// Close closes the underlying ringbuf.Reader.
func (r *Reader) Close() error {
	if r.rb == nil {
		return nil
	}
	return r.rb.Close()
}
