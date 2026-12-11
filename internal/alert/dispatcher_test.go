package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

var (
	_ AlertSink = (*Dispatcher)(nil)
	_ AlertSink = (*WebhookSink)(nil)
	_ AlertSink = (*GRPCServer)(nil)
)

type errSink struct{ err error }

func (e errSink) Emit(_ context.Context, _ Alert) error { return e.err }

func TestDispatcherRateLimitingAndEviction(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	var buf bytes.Buffer
	disp := NewDispatcher(DispatcherConfig{
		Burst:          2,
		RefillInterval: time.Second,
		BucketTTL:      5 * time.Second,
		MaxBuckets:     2,
		Now:            func() time.Time { return now },
	}, NewJSONStdoutSink(&buf))

	a1 := Alert{RuleID: "r1", Container: &ContainerMetadata{ID: "c1"}}
	// 2 burst alerts allowed, 3rd suppressed.
	for range 3 {
		if err := disp.Emit(context.Background(), a1); err != nil {
			t.Fatalf("Emit() error = %v", err)
		}
	}
	stats := disp.Stats()
	if stats.Dispatched != 2 || stats.Suppressed != 1 {
		t.Fatalf("unexpected stats after burst: %+v", stats)
	}

	// Advance clock by 1s -> 1 token refilled.
	now = now.Add(time.Second)
	if err := disp.Emit(context.Background(), a1); err != nil {
		t.Fatalf("Emit() after refill error = %v", err)
	}
	if disp.Stats().Dispatched != 3 {
		t.Fatalf("Dispatched = %d, want 3", disp.Stats().Dispatched)
	}

	// Add 2 more distinct keys -> MaxBuckets=2 must evict oldest so count stays <= 2.
	now = now.Add(time.Second)
	_ = disp.Emit(context.Background(), Alert{RuleID: "r2", Container: &ContainerMetadata{ID: "c2"}})
	now = now.Add(time.Second)
	_ = disp.Emit(context.Background(), Alert{RuleID: "r3", Container: &ContainerMetadata{ID: "c3"}})
	if disp.BucketCount() > 2 {
		t.Fatalf("BucketCount() = %d, want <= 2", disp.BucketCount())
	}
}

func TestDispatcherFanOutAndPartialFailure(t *testing.T) {
	var buf1, buf2 bytes.Buffer
	disp := NewDispatcher(
		DispatcherConfig{Burst: 5},
		NewJSONStdoutSink(&buf1),
		errSink{err: errors.New("boom")},
		NewJSONStdoutSink(&buf2),
	)

	err := disp.Emit(context.Background(), Alert{RuleID: "r1", Severity: "high"})
	if err == nil {
		t.Fatal("expected joined error from failing sink, got nil")
	}
	if buf1.Len() == 0 || buf2.Len() == 0 {
		t.Fatal("healthy sinks should still receive alert when one sink fails")
	}
	stats := disp.Stats()
	if stats.Dispatched != 1 || stats.SinkErrors != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestWebhookSinkSuccessRetryAndClientError(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if r.Header.Get("X-Custom") != "ringwatch" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var a Alert
		if err := json.NewDecoder(r.Body).Decode(&a); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	sink, err := NewWebhookSink(WebhookConfig{
		URL:          srv.URL,
		Timeout:      2 * time.Second,
		MaxRetries:   2,
		RetryBackoff: 5 * time.Millisecond,
		Headers:      map[string]string{"X-Custom": "ringwatch"},
	})
	if err != nil {
		t.Fatalf("NewWebhookSink() error = %v", err)
	}

	if err := sink.Emit(context.Background(), Alert{RuleID: "wh-1", Severity: "critical"}); err != nil {
		t.Fatalf("Emit() error = %v", err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("attempts = %d, want 2 (1 retry after 503)", attempts.Load())
	}

	// 400 Bad Request must not retry.
	var badAttempts atomic.Int32
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		badAttempts.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer badSrv.Close()

	badSink, err := NewWebhookSink(WebhookConfig{
		URL:          badSrv.URL,
		MaxRetries:   3,
		RetryBackoff: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewWebhookSink(bad) error = %v", err)
	}
	if err := badSink.Emit(context.Background(), Alert{RuleID: "wh-bad"}); err == nil {
		t.Fatal("expected error for 400 status")
	}
	if badAttempts.Load() != 1 {
		t.Fatalf("badAttempts = %d, want 1 (no retries on 400)", badAttempts.Load())
	}
}

func TestGRPCServerStreamingAndSlowSubscriber(t *testing.T) {
	srv := NewGRPCServer(2)

	// Slow subscriber with buffer=2 must drop overflow without blocking Emit.
	_, unsubSlow := srv.Subscribe(StreamAlertsRequest{})
	for i := range 5 {
		if err := srv.Emit(context.Background(), Alert{RuleID: "drop-test", Process: ProcessInfo{PID: uint32(i + 1)}}); err != nil {
			t.Fatalf("Emit() error = %v", err)
		}
	}
	if srv.DroppedCount() != 3 {
		t.Fatalf("DroppedCount() = %d, want 3", srv.DroppedCount())
	}
	unsubSlow()
	if srv.SubscriberCount() != 0 {
		t.Fatalf("SubscriberCount() = %d, want 0 after unsubscribe", srv.SubscriberCount())
	}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error = %v", err)
	}
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- srv.Serve(lis)
	}()

	conn, err := grpc.NewClient(
		lis.Addr().String(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.ForceCodec(JSONCodec{})),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient() error = %v", err)
	}
	defer conn.Close()

	streamCtx, cancelStream := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelStream()

	stream, err := conn.NewStream(streamCtx, &grpc.StreamDesc{ServerStreams: true}, "/ringwatch.alert.v1.AlertService/StreamAlerts")
	if err != nil {
		t.Fatalf("NewStream() error = %v", err)
	}
	if err := stream.SendMsg(&StreamAlertsRequest{MinSeverity: "high"}); err != nil {
		t.Fatalf("SendMsg() error = %v", err)
	}
	if err := stream.CloseSend(); err != nil {
		t.Fatalf("CloseSend() error = %v", err)
	}

	// Wait briefly for server to register subscriber.
	deadline := time.Now().Add(time.Second)
	for srv.SubscriberCount() < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if srv.SubscriberCount() != 1 {
		t.Fatalf("SubscriberCount() = %d, want 1", srv.SubscriberCount())
	}

	// Low severity filtered out; critical severity delivered.
	_ = srv.Emit(context.Background(), Alert{RuleID: "low-rule", Severity: "low"})
	_ = srv.Emit(context.Background(), Alert{RuleID: "crit-rule", Severity: "critical"})

	var received Alert
	if err := stream.RecvMsg(&received); err != nil {
		t.Fatalf("RecvMsg() error = %v", err)
	}
	if received.RuleID != "crit-rule" {
		t.Fatalf("received RuleID = %q, want crit-rule", received.RuleID)
	}

	cancelStream()
	shutCtx, cancelShut := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelShut()
	srv.Shutdown(shutCtx)

	if err := <-serveErr; err != nil {
		t.Fatalf("Serve() error = %v", err)
	}
}
