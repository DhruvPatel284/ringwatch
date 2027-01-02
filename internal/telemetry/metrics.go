package telemetry

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var latencyBuckets = []float64{
	0.00001, 0.00005, 0.0001, 0.0005,
	0.001, 0.005, 0.01, 0.05, 0.1, 0.5,
}

// Metrics holds all Prometheus collectors for ringwatch on an isolated registry.
type Metrics struct {
	reg               *prometheus.Registry
	eventsProcessed   *prometheus.CounterVec
	eventsDropped     *prometheus.CounterVec
	policyEvaluations *prometheus.CounterVec
	policyMatches     *prometheus.CounterVec
	alerts            *prometheus.CounterVec
	trackedContainers prometheus.Gauge
	eventDuration     prometheus.Histogram
	policyEvalDur     prometheus.Histogram
}

// NewMetrics creates an isolated Prometheus registry and registers all ringwatch metrics.
func NewMetrics() *Metrics {
	reg := prometheus.NewRegistry()

	m := &Metrics{
		reg: reg,
		eventsProcessed: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "ringwatch",
			Name:      "events_processed_total",
			Help:      "Total eBPF events processed by event type.",
		}, []string{"event_type"}),
		eventsDropped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "ringwatch",
			Name:      "events_dropped_total",
			Help:      "Total eBPF events dropped by reason.",
		}, []string{"reason"}),
		policyEvaluations: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "ringwatch",
			Name:      "policy_evaluations_total",
			Help:      "Total policy evaluations by event type.",
		}, []string{"event_type"}),
		policyMatches: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "ringwatch",
			Name:      "policy_matches_total",
			Help:      "Total policy rule matches by rule_id and severity.",
		}, []string{"rule_id", "severity"}),
		alerts: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "ringwatch",
			Name:      "alerts_total",
			Help:      "Total alerts by dispatch status (dispatched, suppressed, sink_error).",
		}, []string{"status"}),
		trackedContainers: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "ringwatch",
			Name:      "tracked_containers",
			Help:      "Current number of tracked running containers.",
		}),
		eventDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Namespace: "ringwatch",
			Name:      "event_processing_duration_seconds",
			Help:      "End-to-end user-space event processing latency in seconds.",
			Buckets:   latencyBuckets,
		}),
		policyEvalDur: prometheus.NewHistogram(prometheus.HistogramOpts{
			Namespace: "ringwatch",
			Name:      "policy_eval_duration_seconds",
			Help:      "Policy evaluation latency in seconds.",
			Buckets:   latencyBuckets,
		}),
	}

	reg.MustRegister(
		m.eventsProcessed,
		m.eventsDropped,
		m.policyEvaluations,
		m.policyMatches,
		m.alerts,
		m.trackedContainers,
		m.eventDuration,
		m.policyEvalDur,
	)

	return m
}

// Registry returns the underlying isolated Prometheus registry.
func (m *Metrics) Registry() *prometheus.Registry {
	return m.reg
}

// Handler returns an HTTP handler serving Prometheus metrics for this registry.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{})
}

// IncEventProcessed increments events_processed_total for eventType.
func (m *Metrics) IncEventProcessed(eventType string) {
	m.eventsProcessed.WithLabelValues(eventType).Inc()
}

// IncEventDropped increments events_dropped_total for reason.
func (m *Metrics) IncEventDropped(reason string) {
	m.eventsDropped.WithLabelValues(reason).Inc()
}

// AddEventDropped adds n to events_dropped_total for reason.
func (m *Metrics) AddEventDropped(reason string, n float64) {
	if n > 0 {
		m.eventsDropped.WithLabelValues(reason).Add(n)
	}
}

// IncPolicyEvaluation increments policy_evaluations_total for eventType.
func (m *Metrics) IncPolicyEvaluation(eventType string) {
	m.policyEvaluations.WithLabelValues(eventType).Inc()
}

// IncPolicyMatch increments policy_matches_total for ruleID and severity.
func (m *Metrics) IncPolicyMatch(ruleID, severity string) {
	m.policyMatches.WithLabelValues(ruleID, severity).Inc()
}

// IncAlert increments alerts_total for status.
func (m *Metrics) IncAlert(status string) {
	m.alerts.WithLabelValues(status).Inc()
}

// SetTrackedContainers sets the tracked_containers gauge.
func (m *Metrics) SetTrackedContainers(n int) {
	m.trackedContainers.Set(float64(n))
}

// ObserveEventDuration records event processing latency.
func (m *Metrics) ObserveEventDuration(d time.Duration) {
	m.eventDuration.Observe(d.Seconds())
}

// ObservePolicyEvalDuration records policy evaluation latency.
func (m *Metrics) ObservePolicyEvalDuration(d time.Duration) {
	m.policyEvalDur.Observe(d.Seconds())
}

// Serve exposes /metrics on addr until ctx is cancelled, then shuts down cleanly.
func (m *Metrics) Serve(ctx context.Context, addr string) error {
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen metrics %q: %w", addr, err)
	}
	return m.ServeListener(ctx, lis)
}

// ServeListener exposes /metrics on lis until ctx is cancelled, then shuts down cleanly.
func (m *Metrics) ServeListener(ctx context.Context, lis net.Listener) error {
	mux := http.NewServeMux()
	mux.Handle("/metrics", m.Handler())

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(lis); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return <-errCh
	case err := <-errCh:
		return err
	}
}
