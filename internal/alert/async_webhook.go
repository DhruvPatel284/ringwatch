package alert

import (
	"context"
	"sync"
)

const defaultWebhookQueueSize = 256

// AsyncWebhookSink decouples HTTP webhook delivery from hot consumer workers
// using a bounded non-blocking queue.
type AsyncWebhookSink struct {
	inner   AlertSink
	queue   chan Alert
	onDrop  func()
	onError func()

	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

// NewAsyncWebhookSink constructs a bounded async wrapper around inner.
func NewAsyncWebhookSink(inner AlertSink, queueSize int, onDrop, onError func()) *AsyncWebhookSink {
	if queueSize <= 0 {
		queueSize = defaultWebhookQueueSize
	}
	return &AsyncWebhookSink{
		inner:   inner,
		queue:   make(chan Alert, queueSize),
		onDrop:  onDrop,
		onError: onError,
	}
}

// Start launches the background delivery worker until ctx is cancelled or Close is called.
func (a *AsyncWebhookSink) Start(ctx context.Context) {
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-a.queue:
				if !ok {
					return
				}
				if err := a.inner.Emit(ctx, ev); err != nil && a.onError != nil {
					a.onError()
				}
			}
		}
	}()
}

// Emit enqueues alert without blocking; drops immediately if the queue is full.
func (a *AsyncWebhookSink) Emit(ctx context.Context, alert Alert) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	closed := a.closed
	if !closed {
		select {
		case a.queue <- alert:
		default:
			if a.onDrop != nil {
				a.onDrop()
			}
		}
	}
	a.mu.Unlock()
	return nil
}

// Close closes the queue and waits for the background worker to drain or exit.
func (a *AsyncWebhookSink) Close() {
	a.mu.Lock()
	if !a.closed {
		a.closed = true
		close(a.queue)
	}
	a.mu.Unlock()
	a.wg.Wait()
}
