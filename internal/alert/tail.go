package alert

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// TailFilter filters JSON-line alerts for operator debugging.
type TailFilter struct {
	MinSeverity string
	Container   string
	RuleID      string
	JSON        bool
}

// Matches reports whether alert satisfies all configured filter criteria.
func (f TailFilter) Matches(a Alert) bool {
	if strings.TrimSpace(f.MinSeverity) != "" {
		if severityRank(a.Severity) < severityRank(f.MinSeverity) {
			return false
		}
	}
	if rule := strings.TrimSpace(f.RuleID); rule != "" {
		if !strings.EqualFold(a.RuleID, rule) {
			return false
		}
	}
	if target := strings.ToLower(strings.TrimSpace(f.Container)); target != "" {
		if a.Container == nil {
			return false
		}
		id := strings.ToLower(a.Container.ID)
		name := strings.ToLower(a.Container.Name)
		if !strings.Contains(id, target) && !strings.Contains(name, target) {
			return false
		}
	}
	return true
}

// FormatAlertPretty formats an Alert as a concise single-line operator summary.
func FormatAlertPretty(a Alert) string {
	cname := "-"
	if a.Container != nil {
		if a.Container.Name != "" {
			cname = a.Container.Name
		} else if a.Container.ID != "" {
			cname = a.Container.ID
		}
	}
	ts := a.Timestamp.UTC().Format("15:04:05Z")
	if a.Timestamp.IsZero() {
		ts = "-"
	}
	target := a.Process.Filename
	if target == "" {
		target = a.Process.Comm
	}
	return fmt.Sprintf("[%s] %-8s %-24s container=%s proc=%s pid=%d",
		ts, strings.ToUpper(a.Severity), a.RuleID, cname, target, a.Process.PID)
}

// TailReader reads JSON-line alerts from r and writes matching alerts to out.
func TailReader(ctx context.Context, r io.Reader, out io.Writer, filter TailFilter) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for scanner.Scan() {
		if ctx.Err() != nil {
			return nil
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var a Alert
		if err := json.Unmarshal([]byte(line), &a); err != nil {
			continue
		}
		if !filter.Matches(a) {
			continue
		}
		if filter.JSON {
			fmt.Fprintln(out, line)
		} else {
			fmt.Fprintln(out, FormatAlertPretty(a))
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read alert stream: %w", err)
	}
	return nil
}
