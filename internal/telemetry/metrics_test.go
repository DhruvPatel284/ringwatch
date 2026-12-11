package telemetry

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMetricsRecordingAndHandler(t *testing.T) {
	m := NewMetrics()

	m.IncEventProcessed("exec")
	m.IncEventProcessed("file")
	m.IncEventDropped("queue_full")
	m.IncPolicyEvaluation("exec")
	m.IncPolicyMatch("exec-shell", "high")
	m.IncAlert("dispatched")
	m.IncAlert("suppressed")
	m.SetTrackedContainers(3)
	m.ObserveEventDuration(250 * time.Microsecond)
	m.ObservePolicyEvalDuration(50 * time.Microsecond)

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /metrics status = %d, want 200", rec.Code)
	}

	body := rec.Body.String()
	expected := []string{
		`ringwatch_events_processed_total{event_type="exec"} 1`,
		`ringwatch_events_processed_total{event_type="file"} 1`,
		`ringwatch_events_dropped_total{reason="queue_full"} 1`,
		`ringwatch_policy_evaluations_total{event_type="exec"} 1`,
		`ringwatch_policy_matches_total{rule_id="exec-shell",severity="high"} 1`,
		`ringwatch_alerts_total{status="dispatched"} 1`,
		`ringwatch_alerts_total{status="suppressed"} 1`,
		`ringwatch_tracked_containers 3`,
		`ringwatch_event_processing_duration_seconds_count 1`,
		`ringwatch_policy_eval_duration_seconds_count 1`,
	}
	for _, want := range expected {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics output missing %q\nbody:\n%s", want, body)
		}
	}
}

func TestMetricsServeLifecycle(t *testing.T) {
	m := NewMetrics()
	m.IncEventProcessed("net")

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- m.ServeListener(ctx, lis)
	}()

	resp, err := http.Get("http://" + lis.Addr().String() + "/metrics")
	if err != nil {
		t.Fatalf("http.Get(/metrics) error = %v", err)
	}
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if !strings.Contains(string(data), `ringwatch_events_processed_total{event_type="net"} 1`) {
		t.Fatalf("unexpected /metrics body: %s", string(data))
	}

	cancel()
	if err := <-serveErr; err != nil {
		t.Fatalf("ServeListener() error = %v", err)
	}
}
