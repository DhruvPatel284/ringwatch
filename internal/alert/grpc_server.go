package alert

import (
	"context"
	"encoding/json"
	"net"
	"sync"
	"sync/atomic"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const defaultSubscriberBuffer = 64

// StreamAlertsRequest mirrors ringwatch.alert.v1.StreamAlertsRequest.
type StreamAlertsRequest struct {
	MinSeverity  string   `json:"min_severity,omitempty"`
	RuleIDs      []string `json:"rule_ids,omitempty"`
	ContainerIDs []string `json:"container_ids,omitempty"`
}

// JSONCodec implements grpc/encoding.Codec for lightweight JSON-over-gRPC
// streaming when protoc-generated stubs are not yet compiled.
type JSONCodec struct{}

// Marshal encodes v as JSON.
func (JSONCodec) Marshal(v any) ([]byte, error) { return json.Marshal(v) }

// Unmarshal decodes JSON bytes into v.
func (JSONCodec) Unmarshal(data []byte, v any) error { return json.Unmarshal(data, v) }

// Name returns the codec subtype name.
func (JSONCodec) Name() string { return "json" }

type subscriber struct {
	ch     chan Alert
	req    StreamAlertsRequest
	closed atomic.Bool
}

// GRPCServer streams dispatched alerts to connected gRPC subscribers and
// implements AlertSink for direct integration with Dispatcher.
type GRPCServer struct {
	grpcServer *grpc.Server
	mu         sync.RWMutex
	subs       map[uint64]*subscriber
	nextSubID  uint64
	bufSize    int
	dropped    atomic.Uint64
	stopOnce   sync.Once
	stopCh     chan struct{}
}

// NewGRPCServer creates a GRPCServer with AlertService registered.
func NewGRPCServer(bufSize int, opts ...grpc.ServerOption) *GRPCServer {
	if bufSize <= 0 {
		bufSize = defaultSubscriberBuffer
	}

	serverOpts := make([]grpc.ServerOption, 0, len(opts)+1)
	serverOpts = append(serverOpts, grpc.ForceServerCodec(JSONCodec{}))
	serverOpts = append(serverOpts, opts...)

	s := &GRPCServer{
		grpcServer: grpc.NewServer(serverOpts...),
		subs:       make(map[uint64]*subscriber),
		bufSize:    bufSize,
		stopCh:     make(chan struct{}),
	}

	s.grpcServer.RegisterService(&grpc.ServiceDesc{
		ServiceName: "ringwatch.alert.v1.AlertService",
		HandlerType: (*any)(nil),
		Streams: []grpc.StreamDesc{
			{
				StreamName:    "StreamAlerts",
				ServerStreams: true,
				Handler:       s.streamAlertsHandler,
			},
		},
	}, s)

	return s
}

// Emit implements AlertSink by broadcasting alert to all active subscribers
// without blocking on slow or disconnected streams.
func (s *GRPCServer) Emit(ctx context.Context, alert Alert) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	select {
	case <-s.stopCh:
		return nil
	default:
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, sub := range s.subs {
		if sub.closed.Load() || !matchesStreamFilter(sub.req, alert) {
			continue
		}
		select {
		case sub.ch <- alert:
		default:
			s.dropped.Add(1)
		}
	}
	return nil
}

// Subscribe registers an in-process alert stream subscriber and returns its
// receive channel and an unsubscribe cleanup function.
func (s *GRPCServer) Subscribe(req StreamAlertsRequest) (<-chan Alert, func()) {
	s.mu.Lock()
	s.nextSubID++
	id := s.nextSubID
	sub := &subscriber{
		ch:  make(chan Alert, s.bufSize),
		req: req,
	}
	s.subs[id] = sub
	s.mu.Unlock()

	cleanup := func() {
		if sub.closed.CompareAndSwap(false, true) {
			s.mu.Lock()
			delete(s.subs, id)
			s.mu.Unlock()
		}
	}
	return sub.ch, cleanup
}

// SubscriberCount returns the number of currently connected subscribers.
func (s *GRPCServer) SubscriberCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.subs)
}

// DroppedCount returns the number of alerts dropped due to slow subscribers.
func (s *GRPCServer) DroppedCount() uint64 {
	return s.dropped.Load()
}

// Serve starts serving gRPC requests on lis until stopped.
func (s *GRPCServer) Serve(lis net.Listener) error {
	return s.grpcServer.Serve(lis)
}

// Shutdown gracefully stops the gRPC server and closes all subscriber loops.
func (s *GRPCServer) Shutdown(ctx context.Context) {
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})

	done := make(chan struct{})
	go func() {
		s.grpcServer.GracefulStop()
		close(done)
	}()

	select {
	case <-done:
	case <-ctx.Done():
		s.grpcServer.Stop()
	}
}

func (s *GRPCServer) streamAlertsHandler(_ any, stream grpc.ServerStream) error {
	var req StreamAlertsRequest
	if err := stream.RecvMsg(&req); err != nil {
		return status.Errorf(codes.InvalidArgument, "decode StreamAlertsRequest: %v", err)
	}

	ch, unsubscribe := s.Subscribe(req)
	defer unsubscribe()

	streamCtx := stream.Context()
	for {
		select {
		case <-s.stopCh:
			return nil
		case <-streamCtx.Done():
			return nil
		case a := <-ch:
			if err := stream.SendMsg(&a); err != nil {
				return err
			}
		}
	}
}

func matchesStreamFilter(req StreamAlertsRequest, a Alert) bool {
	if req.MinSeverity != "" && severityRank(a.Severity) < severityRank(req.MinSeverity) {
		return false
	}
	if len(req.RuleIDs) > 0 && !containsString(req.RuleIDs, a.RuleID) {
		return false
	}
	if len(req.ContainerIDs) > 0 {
		if a.Container == nil || !containsString(req.ContainerIDs, a.Container.ID) {
			return false
		}
	}
	return true
}

func severityRank(s string) int {
	switch s {
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	case "critical":
		return 4
	default:
		return 0
	}
}

func containsString(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}
