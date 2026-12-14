package consumer

import (
	"context"
	"encoding/binary"
	"testing"
)

func BenchmarkDecodeRawEvent(b *testing.B) {
	raw := make([]byte, RawEventSize)
	order := binary.NativeEndian
	order.PutUint64(raw[0:8], 1234567890)
	order.PutUint64(raw[8:16], 4242)
	order.PutUint32(raw[16:20], 9001)
	order.PutUint32(raw[20:24], 1)
	order.PutUint32(raw[24:28], 1000)
	order.PutUint32(raw[28:32], EventTypeExec)
	copy(raw[56:56+TaskCommLen], "sh")
	copy(raw[72:72+MaxFilenameLen], "/bin/sh")

	var ev ExecEvent
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if err := DecodeRawEvent(raw, &ev); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDispatcherSubmitRaw(b *testing.B) {
	disp, err := NewDispatcher(EventHandlerFunc(func(context.Context, ExecEvent) {}), Config{
		Workers:   4,
		QueueSize: 4096,
	})
	if err != nil {
		b.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	disp.Start(ctx)
	defer disp.StopAndWait()

	raw := make([]byte, RawEventSize)
	binary.NativeEndian.PutUint32(raw[28:32], EventTypeExec)
	copy(raw[56:56+TaskCommLen], "curl")
	copy(raw[72:72+MaxFilenameLen], "/usr/bin/curl")

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		disp.SubmitRaw(raw)
	}
}
