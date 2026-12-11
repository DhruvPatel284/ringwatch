package consumer

import (
	"context"
	"encoding/binary"
	"sync/atomic"
	"testing"
	"time"
)

func buildRawEvent(order binary.ByteOrder, ev ExecEvent) []byte {
	buf := make([]byte, RawEventSize)
	order.PutUint64(buf[0:8], ev.TimestampNs)
	order.PutUint64(buf[8:16], ev.CgroupID)
	order.PutUint32(buf[16:20], ev.PID)
	order.PutUint32(buf[20:24], ev.PPID)
	order.PutUint32(buf[24:28], ev.UID)
	order.PutUint32(buf[28:32], ev.EventType)
	order.PutUint32(buf[32:36], ev.Flags)
	order.PutUint16(buf[36:38], ev.AddrFamily)
	order.PutUint16(buf[38:40], ev.DstPort)
	copy(buf[40:56], ev.DstIP[:])
	copy(buf[56:56+TaskCommLen], ev.Comm)
	copy(buf[72:72+MaxFilenameLen], ev.Filename)
	return buf
}

func TestDecodeRawEvent(t *testing.T) {
	want := ExecEvent{
		TimestampNs: 1234567890123,
		CgroupID:    9876543210,
		PID:         4242,
		PPID:        1001,
		UID:         1000,
		EventType:   EventTypeExec,
		Comm:        "sh",
		Filename:    "/bin/sh",
	}

	raw := buildRawEvent(binary.NativeEndian, want)
	var got ExecEvent
	if err := DecodeRawEvent(raw, &got); err != nil {
		t.Fatalf("DecodeRawEvent() error = %v", err)
	}
	if got != want {
		t.Fatalf("DecodeRawEvent() = %+v, want %+v", got, want)
	}

	// Short buffer must fail validation.
	if err := DecodeRawEvent(raw[:RawEventSize-1], &got); err == nil {
		t.Fatal("DecodeRawEvent(short) = nil, want error")
	}

	// Nil destination must fail validation.
	if err := DecodeRawEvent(raw, nil); err == nil {
		t.Fatal("DecodeRawEvent(nil) = nil, want error")
	}

	// File event with openat flags must decode cleanly.
	fileWant := ExecEvent{
		TimestampNs: 999999,
		CgroupID:    112233,
		PID:         5150,
		PPID:        1,
		UID:         0,
		EventType:   EventTypeFile,
		Flags:       0x80002, // O_RDWR | O_CLOEXEC
		Comm:        "cat",
		Filename:    "/etc/shadow",
	}
	fileRaw := buildRawEvent(binary.NativeEndian, fileWant)
	var fileGot ExecEvent
	if err := DecodeRawEvent(fileRaw, &fileGot); err != nil {
		t.Fatalf("DecodeRawEvent(file) error = %v", err)
	}
	if fileGot != fileWant {
		t.Fatalf("DecodeRawEvent(file) = %+v, want %+v", fileGot, fileWant)
	}

	// Net event with AF_INET + destination port must decode cleanly.
	netWant := ExecEvent{
		TimestampNs: 123456,
		CgroupID:    445566,
		PID:         9001,
		PPID:        1,
		UID:         1000,
		EventType:   EventTypeNet,
		AddrFamily:  2, // AF_INET
		DstPort:     443,
		DstIP:       [16]byte{93, 184, 216, 34},
		Comm:        "curl",
	}
	netRaw := buildRawEvent(binary.NativeEndian, netWant)
	var netGot ExecEvent
	if err := DecodeRawEvent(netRaw, &netGot); err != nil {
		t.Fatalf("DecodeRawEvent(net) error = %v", err)
	}
	if netGot != netWant {
		t.Fatalf("DecodeRawEvent(net) = %+v, want %+v", netGot, netWant)
	}
}

func TestExecEventReset(t *testing.T) {
	ev := ExecEvent{
		TimestampNs: 99,
		CgroupID:    88,
		PID:         77,
		PPID:        66,
		UID:         55,
		EventType:   EventTypeExec,
		Comm:        "curl",
		Filename:    "/usr/bin/curl",
	}
	ev.Reset()
	if ev != (ExecEvent{}) {
		t.Fatalf("Reset() left non-zero fields: %+v", ev)
	}
}

func TestDispatcherBackpressureAndDrops(t *testing.T) {
	gate := make(chan struct{})
	started := make(chan struct{})
	var startedOnce atomic.Bool

	var processedHook atomic.Uint64
	var droppedHook atomic.Uint64

	handler := EventHandlerFunc(func(ctx context.Context, ev ExecEvent) {
		if startedOnce.CompareAndSwap(false, true) {
			close(started)
		}
		select {
		case <-gate:
		case <-ctx.Done():
		}
	})

	disp, err := NewDispatcher(handler, Config{
		Workers:   1,
		QueueSize: 2,
		Hooks: MetricsHooks{
			OnProcessed: func() { processedHook.Add(1) },
			OnDropped:   func() { droppedHook.Add(1) },
		},
	})
	if err != nil {
		t.Fatalf("NewDispatcher() error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	disp.Start(ctx)

	raw := buildRawEvent(binary.NativeEndian, ExecEvent{
		TimestampNs: 1,
		CgroupID:    42,
		PID:         100,
		EventType:   EventTypeExec,
		Comm:        "bash",
		Filename:    "/bin/bash",
	})

	// First event enters the single worker and blocks on gate.
	if !disp.SubmitRaw(raw) {
		t.Fatal("first SubmitRaw() = false, want true")
	}
	<-started

	// Next 2 events fill the bounded queue (QueueSize=2); remaining 5 must drop immediately.
	accepted := 0
	dropped := 0
	for range 7 {
		if disp.SubmitRaw(raw) {
			accepted++
		} else {
			dropped++
		}
	}

	if accepted != 2 {
		t.Fatalf("accepted = %d, want 2", accepted)
	}
	if dropped != 5 {
		t.Fatalf("dropped = %d, want 5", dropped)
	}

	close(gate)
	// Wait briefly for the 3 accepted events to finish processing.
	deadline := time.Now().Add(2 * time.Second)
	for disp.Stats().Processed < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	disp.StopAndWait()

	stats := disp.Stats()
	if stats.Processed != 3 {
		t.Fatalf("Stats().Processed = %d, want 3", stats.Processed)
	}
	if stats.Dropped != 5 {
		t.Fatalf("Stats().Dropped = %d, want 5", stats.Dropped)
	}
	if processedHook.Load() != 3 || droppedHook.Load() != 5 {
		t.Fatalf("hooks mismatch: processed=%d dropped=%d", processedHook.Load(), droppedHook.Load())
	}
}

func TestDispatcherDecodeErrorsAndCancellation(t *testing.T) {
	var decodeErrHook atomic.Uint64
	var handled atomic.Uint64

	disp, err := NewDispatcher(EventHandlerFunc(func(ctx context.Context, ev ExecEvent) {
		handled.Add(1)
	}), Config{
		Workers:   2,
		QueueSize: 4,
		Hooks: MetricsHooks{
			OnDecodeErr: func() { decodeErrHook.Add(1) },
		},
	})
	if err != nil {
		t.Fatalf("NewDispatcher() error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	disp.Start(ctx)

	if disp.SubmitRaw([]byte("too-short")) {
		t.Fatal("SubmitRaw(short) = true, want false")
	}

	raw := buildRawEvent(binary.NativeEndian, ExecEvent{
		TimestampNs: 7,
		CgroupID:    99,
		PID:         500,
		EventType:   EventTypeExec,
		Comm:        "id",
		Filename:    "/usr/bin/id",
	})
	if !disp.SubmitRaw(raw) {
		t.Fatal("SubmitRaw(valid) = false, want true")
	}

	deadline := time.Now().Add(2 * time.Second)
	for handled.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	cancel()
	disp.StopAndWait()

	// Submitting after StopAndWait must return false safely.
	if disp.SubmitRaw(raw) {
		t.Fatal("SubmitRaw(after stop) = true, want false")
	}

	stats := disp.Stats()
	if stats.DecodeErrors != 1 || decodeErrHook.Load() != 1 {
		t.Fatalf("DecodeErrors = %d (hook %d), want 1", stats.DecodeErrors, decodeErrHook.Load())
	}
	if stats.Processed != 1 {
		t.Fatalf("Processed = %d, want 1", stats.Processed)
	}
}
