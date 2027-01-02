package alert

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func TestTailReaderFiltering(t *testing.T) {
	input := strings.Join([]string{
		`{"rule_id":"r-low","severity":"low","process":{"pid":10,"comm":"ls"},"container":{"id":"c1","name":"web-1"}}`,
		`{"rule_id":"r-high","severity":"high","process":{"pid":20,"comm":"sh","filename":"/bin/sh"},"container":{"id":"c2","name":"api-1"}}`,
		`{"rule_id":"r-crit","severity":"critical","process":{"pid":30,"comm":"curl"},"container":{"id":"c3","name":"web-2"}}`,
		`not-valid-json`,
	}, "\n")

	var out bytes.Buffer
	err := TailReader(context.Background(), strings.NewReader(input), &out, TailFilter{
		MinSeverity: "high",
		Container:   "api",
	})
	if err != nil {
		t.Fatalf("TailReader error = %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "r-high") || strings.Contains(got, "r-low") || strings.Contains(got, "r-crit") {
		t.Fatalf("unexpected TailReader output:\n%s", got)
	}
}

func TestTailFileFollowHandlesRotation(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "alerts.jsonl")
	line1 := `{"rule_id":"r1","severity":"high","process":{"pid":1,"comm":"sh","filename":"/bin/sh"}}` + "\n"
	if err := os.WriteFile(logPath, []byte(line1), 0o600); err != nil {
		t.Fatalf("WriteFile error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var out syncBuffer
	done := make(chan error, 1)
	go func() {
		done <- TailFileFollow(ctx, logPath, &out, TailFilter{MinSeverity: "high"})
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !strings.Contains(out.String(), "r1") {
		time.Sleep(25 * time.Millisecond)
	}
	if !strings.Contains(out.String(), "r1") {
		t.Fatalf("timed out waiting for initial r1 line; got:\n%s", out.String())
	}

	// Simulate rotation (rename on Unix; truncate+rewrite fallback if open handle blocks rename on Windows).
	line2 := `{"rule_id":"r2","severity":"critical","process":{"pid":2,"comm":"curl"}}` + "\n"
	if err := os.Rename(logPath, logPath+".1"); err == nil {
		if err := os.WriteFile(logPath, []byte(line2), 0o600); err != nil {
			t.Fatalf("WriteFile rotated error = %v", err)
		}
	} else {
		if err := os.WriteFile(logPath, []byte(line2), 0o600); err != nil {
			t.Fatalf("WriteFile truncated error = %v", err)
		}
	}

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !strings.Contains(out.String(), "r2") {
		time.Sleep(25 * time.Millisecond)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("TailFileFollow error = %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "r1") || !strings.Contains(got, "r2") {
		t.Fatalf("expected both r1 and rotated r2 in output, got:\n%s", got)
	}
}
