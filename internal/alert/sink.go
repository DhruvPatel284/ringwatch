package alert

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// ProcessInfo captures the process attributes associated with an alert.
type ProcessInfo struct {
	PID            uint32 `json:"pid"`
	PPID           uint32 `json:"ppid"`
	UID            uint32 `json:"uid"`
	Comm           string `json:"comm"`
	Filename       string `json:"filename"`
	ParentComm     string `json:"parent_comm,omitempty"`
	ParentFilename string `json:"parent_filename,omitempty"`
}

// ContainerMetadata holds non-sensitive container context attached to an alert.
type ContainerMetadata struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Image    string `json:"image"`
	CgroupID uint64 `json:"cgroup_id"`
}

// FileInfo captures file-access attributes for sys_enter_openat alerts.
type FileInfo struct {
	Path  string `json:"path"`
	Flags uint32 `json:"flags"`
}

// NetworkInfo captures destination endpoint attributes for sys_enter_connect alerts.
type NetworkInfo struct {
	DstIP    string `json:"dst_ip"`
	DstPort  uint16 `json:"dst_port"`
	Protocol string `json:"protocol,omitempty"`
}

// ContainmentStatus records the outcome of an optional containment action.
type ContainmentStatus struct {
	Action  string `json:"action"`
	Status  string `json:"status"` // "applied", "skipped_disabled", "failed", "none"
	Message string `json:"message,omitempty"`
}

// Alert represents a single policy violation emitted by the engine.
type Alert struct {
	Timestamp   time.Time          `json:"timestamp"`
	RuleID      string             `json:"rule_id"`
	RuleName    string             `json:"rule_name"`
	Severity    string             `json:"severity"`
	Description string             `json:"description,omitempty"`
	EventType   string             `json:"event_type"`
	Action      string             `json:"action,omitempty"`
	Containment *ContainmentStatus `json:"containment,omitempty"`
	Process     ProcessInfo        `json:"process"`
	File        *FileInfo          `json:"file,omitempty"`
	Network     *NetworkInfo       `json:"network,omitempty"`
	Container   *ContainerMetadata `json:"container,omitempty"`
}

// AlertSink delivers emitted alerts to a destination (e.g., stdout, webhook).
type AlertSink interface {
	Emit(ctx context.Context, alert Alert) error
}

// JSONStdoutSink writes alerts as single-line NDJSON records to an io.Writer.
type JSONStdoutSink struct {
	mu sync.Mutex
	w  io.Writer
}

// NewJSONStdoutSink creates a JSONStdoutSink writing to w (defaults to os.Stdout).
func NewJSONStdoutSink(w io.Writer) *JSONStdoutSink {
	if w == nil {
		w = os.Stdout
	}
	return &JSONStdoutSink{w: w}
}

// Emit serializes alert as a single-line JSON object followed by a newline.
func (s *JSONStdoutSink) Emit(ctx context.Context, alert Alert) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	data, err := json.Marshal(alert)
	if err != nil {
		return fmt.Errorf("marshal alert: %w", err)
	}
	data = append(data, '\n')

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.w.Write(data); err != nil {
		return fmt.Errorf("write alert: %w", err)
	}
	return nil
}
