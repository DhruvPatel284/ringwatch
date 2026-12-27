package alert

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	defaultMaxFileBytes = 10 * 1024 * 1024 // 10 MiB
	defaultMaxBackups   = 3
)

// RotatingFileConfig configures JSON-lines alert persistence with size-based rotation.
type RotatingFileConfig struct {
	Path         string
	MaxSizeBytes int64
	MaxBackups   int
}

// RotatingFileSink writes one JSON alert per line and rotates files when MaxSizeBytes is exceeded.
type RotatingFileSink struct {
	path         string
	maxSizeBytes int64
	maxBackups   int

	mu          sync.Mutex
	file        *os.File
	currentSize int64
}

// NewRotatingFileSink opens or creates the alert log file at cfg.Path.
func NewRotatingFileSink(cfg RotatingFileConfig) (*RotatingFileSink, error) {
	p := strings.TrimSpace(cfg.Path)
	if p == "" {
		return nil, fmt.Errorf("alert file path must not be empty")
	}
	maxBytes := cfg.MaxSizeBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxFileBytes
	}
	backups := cfg.MaxBackups
	if backups < 0 {
		backups = defaultMaxBackups
	}

	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return nil, fmt.Errorf("create alert file directory: %w", err)
	}

	s := &RotatingFileSink{
		path:         p,
		maxSizeBytes: maxBytes,
		maxBackups:   backups,
	}
	if err := s.openLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

// Emit serializes alert as JSON-line and writes it to disk, rotating if needed.
func (s *RotatingFileSink) Emit(ctx context.Context, alert Alert) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	line, err := json.Marshal(alert)
	if err != nil {
		return fmt.Errorf("marshal file alert: %w", err)
	}
	line = append(line, '\n')

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.file == nil {
		if err := s.openLocked(); err != nil {
			return err
		}
	}

	if s.currentSize > 0 && s.currentSize+int64(len(line)) > s.maxSizeBytes {
		if err := s.rotateLocked(); err != nil {
			return err
		}
	}

	n, err := s.file.Write(line)
	if err != nil {
		return fmt.Errorf("write alert file: %w", err)
	}
	s.currentSize += int64(n)
	return nil
}

// Close closes the underlying file handle.
func (s *RotatingFileSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.file == nil {
		return nil
	}
	err := s.file.Close()
	s.file = nil
	return err
}

func (s *RotatingFileSink) openLocked() error {
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open alert file %q: %w", s.path, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("stat alert file %q: %w", s.path, err)
	}
	s.file = f
	s.currentSize = info.Size()
	return nil
}

func (s *RotatingFileSink) rotateLocked() error {
	if s.file != nil {
		_ = s.file.Close()
		s.file = nil
	}

	if s.maxBackups == 0 {
		_ = os.Remove(s.path)
		return s.openLocked()
	}

	oldest := fmt.Sprintf("%s.%d", s.path, s.maxBackups)
	_ = os.Remove(oldest)

	for i := s.maxBackups - 1; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", s.path, i)
		dst := fmt.Sprintf("%s.%d", s.path, i+1)
		if _, err := os.Stat(src); err == nil {
			_ = os.Rename(src, dst)
		}
	}
	if _, err := os.Stat(s.path); err == nil {
		if err := os.Rename(s.path, fmt.Sprintf("%s.1", s.path)); err != nil {
			return fmt.Errorf("rotate alert file: %w", err)
		}
	}

	return s.openLocked()
}
