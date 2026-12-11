package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultBurst          = 5
	defaultRefillInterval = 2 * time.Second
	defaultBucketTTL      = 10 * time.Minute
	defaultMaxBuckets     = 4096

	defaultWebhookTimeout = 5 * time.Second
	defaultWebhookRetries = 2
	defaultRetryBackoff   = 50 * time.Millisecond
)

type dedupKey struct {
	containerID string
	ruleID      string
}

type tokenBucket struct {
	tokens     float64
	lastRefill time.Time
	lastSeen   time.Time
}

// AlertMetricsHooks allows external telemetry to observe alert dispatch outcomes.
type AlertMetricsHooks struct {
	OnDispatched func()
	OnSuppressed func()
	OnSinkError  func()
}

// DispatcherConfig configures per-(container_id, rule_id) token-bucket rate
// limiting and bounded bucket eviction.
type DispatcherConfig struct {
	Burst          int
	RefillInterval time.Duration
	BucketTTL      time.Duration
	MaxBuckets     int
	Now            func() time.Time
	Hooks          AlertMetricsHooks
}

// DispatcherStats holds atomic counters for dispatched, suppressed, and failed alerts.
type DispatcherStats struct {
	Dispatched uint64
	Suppressed uint64
	SinkErrors uint64
}

// Dispatcher rate-limits alerts per (container_id, rule_id) and fans out
// accepted alerts to one or more AlertSink destinations.
type Dispatcher struct {
	sinks         []AlertSink
	burst         float64
	refillPerNs   float64
	bucketTTL     time.Duration
	maxBuckets    int
	nowFn         func() time.Time
	hooks         AlertMetricsHooks
	mu            sync.Mutex
	buckets       map[dedupKey]*tokenBucket
	dispatchedCnt atomic.Uint64
	suppressedCnt atomic.Uint64
	sinkErrorsCnt atomic.Uint64
}

// NewDispatcher creates a rate-limiting Dispatcher fanning out to sinks.
func NewDispatcher(cfg DispatcherConfig, sinks ...AlertSink) *Dispatcher {
	burst := cfg.Burst
	if burst <= 0 {
		burst = defaultBurst
	}
	interval := cfg.RefillInterval
	if interval <= 0 {
		interval = defaultRefillInterval
	}
	ttl := cfg.BucketTTL
	if ttl <= 0 {
		ttl = defaultBucketTTL
	}
	maxBuckets := cfg.MaxBuckets
	if maxBuckets <= 0 {
		maxBuckets = defaultMaxBuckets
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	filtered := make([]AlertSink, 0, len(sinks))
	for _, s := range sinks {
		if s != nil {
			filtered = append(filtered, s)
		}
	}

	return &Dispatcher{
		sinks:       filtered,
		burst:       float64(burst),
		refillPerNs: 1.0 / float64(interval.Nanoseconds()),
		bucketTTL:   ttl,
		maxBuckets:  maxBuckets,
		nowFn:       nowFn,
		hooks:       cfg.Hooks,
		buckets:     make(map[dedupKey]*tokenBucket),
	}
}

// Emit implements AlertSink. It applies per-(container_id, rule_id) rate
// limiting and fans out allowed alerts to all configured sinks.
func (d *Dispatcher) Emit(ctx context.Context, alert Alert) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	containerID := ""
	if alert.Container != nil {
		containerID = alert.Container.ID
	}
	key := dedupKey{containerID: containerID, ruleID: alert.RuleID}

	if !d.allow(key) {
		d.suppressedCnt.Add(1)
		if d.hooks.OnSuppressed != nil {
			d.hooks.OnSuppressed()
		}
		return nil
	}

	d.dispatchedCnt.Add(1)
	if d.hooks.OnDispatched != nil {
		d.hooks.OnDispatched()
	}
	var errs []error
	for _, sink := range d.sinks {
		if err := sink.Emit(ctx, alert); err != nil {
			d.sinkErrorsCnt.Add(1)
			if d.hooks.OnSinkError != nil {
				d.hooks.OnSinkError()
			}
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Stats returns a snapshot of dispatched, suppressed, and sink error counts.
func (d *Dispatcher) Stats() DispatcherStats {
	return DispatcherStats{
		Dispatched: d.dispatchedCnt.Load(),
		Suppressed: d.suppressedCnt.Load(),
		SinkErrors: d.sinkErrorsCnt.Load(),
	}
}

// BucketCount returns the number of active rate-limit buckets (useful for tests/metrics).
func (d *Dispatcher) BucketCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.buckets)
}

func (d *Dispatcher) allow(key dedupKey) bool {
	now := d.nowFn()

	d.mu.Lock()
	defer d.mu.Unlock()

	b, ok := d.buckets[key]
	if !ok {
		if len(d.buckets) >= d.maxBuckets {
			d.evictLocked(now)
		}
		b = &tokenBucket{
			tokens:     d.burst,
			lastRefill: now,
			lastSeen:   now,
		}
		d.buckets[key] = b
	} else {
		elapsed := now.Sub(b.lastRefill)
		if elapsed > 0 {
			b.tokens += float64(elapsed.Nanoseconds()) * d.refillPerNs
			if b.tokens > d.burst {
				b.tokens = d.burst
			}
			b.lastRefill = now
		}
		b.lastSeen = now
	}

	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

func (d *Dispatcher) evictLocked(now time.Time) {
	// First pass: remove expired buckets.
	for k, b := range d.buckets {
		if now.Sub(b.lastSeen) > d.bucketTTL {
			delete(d.buckets, k)
		}
	}
	if len(d.buckets) < d.maxBuckets {
		return
	}

	// Second pass: remove the oldest-seen bucket to enforce strict upper bound.
	var oldestKey dedupKey
	var oldestTime time.Time
	first := true
	for k, b := range d.buckets {
		if first || b.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = b.lastSeen
			first = false
		}
	}
	if !first {
		delete(d.buckets, oldestKey)
	}
}

// WebhookConfig configures HTTP webhook alert delivery.
type WebhookConfig struct {
	URL          string
	Timeout      time.Duration
	MaxRetries   int
	RetryBackoff time.Duration
	Headers      map[string]string
	Client       *http.Client
}

// WebhookSink delivers alerts as JSON HTTP POST requests with bounded retries.
type WebhookSink struct {
	url          string
	client       *http.Client
	maxRetries   int
	retryBackoff time.Duration
	headers      map[string]string
}

// NewWebhookSink validates cfg and constructs a WebhookSink.
func NewWebhookSink(cfg WebhookConfig) (*WebhookSink, error) {
	rawURL := strings.TrimSpace(cfg.URL)
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("invalid webhook url %q", cfg.URL)
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultWebhookTimeout
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	retries := cfg.MaxRetries
	if retries < 0 {
		retries = defaultWebhookRetries
	}
	backoff := cfg.RetryBackoff
	if backoff <= 0 {
		backoff = defaultRetryBackoff
	}

	headers := make(map[string]string, len(cfg.Headers))
	for k, v := range cfg.Headers {
		headers[k] = v
	}

	return &WebhookSink{
		url:          rawURL,
		client:       client,
		maxRetries:   retries,
		retryBackoff: backoff,
		headers:      headers,
	}, nil
}

// Emit sends alert as JSON to the configured webhook endpoint.
func (w *WebhookSink) Emit(ctx context.Context, alert Alert) error {
	payload, err := json.Marshal(alert)
	if err != nil {
		return fmt.Errorf("marshal webhook alert: %w", err)
	}

	var lastErr error
	for attempt := 0; attempt <= w.maxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}

		status, reqErr := w.postOnce(ctx, payload)
		if reqErr == nil {
			return nil
		}
		lastErr = reqErr

		// Do not retry 4xx client errors (except 429 Too Many Requests).
		if status >= 400 && status < 500 && status != http.StatusTooManyRequests {
			return lastErr
		}

		if attempt < w.maxRetries {
			timer := time.NewTimer(w.retryBackoff * time.Duration(attempt+1))
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	return lastErr
}

func (w *WebhookSink) postOnce(ctx context.Context, payload []byte) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(payload))
	if err != nil {
		return 0, fmt.Errorf("build webhook request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range w.headers {
		req.Header.Set(k, v)
	}

	resp, err := w.client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("send webhook request: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}
