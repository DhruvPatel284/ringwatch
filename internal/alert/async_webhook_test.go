package alert

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestAsyncWebhookSinkRetriesAndNonBlocking(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) < 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	wh, err := NewWebhookSink(WebhookConfig{
		URL:          srv.URL,
		MaxRetries:   2,
		RetryBackoff: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewWebhookSink error = %v", err)
	}

	var errCnt atomic.Int32
	async := NewAsyncWebhookSink(wh, 4, nil, func() { errCnt.Add(1) })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	async.Start(ctx)

	if err := async.Emit(ctx, Alert{RuleID: "r1", Severity: "high"}); err != nil {
		t.Fatalf("Emit error = %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && attempts.Load() < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	async.Close()

	if attempts.Load() != 2 {
		t.Fatalf("expected 2 webhook attempts (1 retry), got %d", attempts.Load())
	}
	if errCnt.Load() != 0 {
		t.Fatalf("expected 0 errors after retry success, got %d", errCnt.Load())
	}
}

func TestAsyncWebhookSinkDropsWhenFull(t *testing.T) {
	gate := make(chan struct{})
	wh, err := NewWebhookSink(WebhookConfig{
		URL: "http://127.0.0.1:1", // unused because inner is mocked below
	})
	if err != nil {
		t.Fatalf("NewWebhookSink error = %v", err)
	}
	_ = wh

	blockingInner := &blockingSink{gate: gate}
	var drops atomic.Int32
	async := NewAsyncWebhookSink(blockingInner, 1, func() { drops.Add(1) }, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	async.Start(ctx)

	for range 5 {
		_ = async.Emit(ctx, Alert{RuleID: "r1"})
	}
	close(gate)
	async.Close()

	if drops.Load() == 0 {
		t.Fatal("expected at least 1 drop when async webhook queue was full")
	}
}

type blockingSink struct {
	gate chan struct{}
}

func (b *blockingSink) Emit(ctx context.Context, _ Alert) error {
	select {
	case <-b.gate:
	case <-ctx.Done():
	}
	return nil
}
