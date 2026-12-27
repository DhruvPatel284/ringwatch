package policy

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/DhruvPatel284/ringwatch/internal/alert"
)

type mockKiller struct {
	calls  atomic.Int32
	lastID atomic.Uint32
	err    error
}

func (m *mockKiller) KillProcess(pid uint32) error {
	m.calls.Add(1)
	m.lastID.Store(pid)
	return m.err
}

type mockPauser struct {
	calls atomic.Int32
	err   error
}

func (m *mockPauser) PauseContainer(_ context.Context, _ string) error {
	m.calls.Add(1)
	return m.err
}

func TestContainmentDisabledByDefault(t *testing.T) {
	killer := &mockKiller{}
	pauser := &mockPauser{}

	// Zero-value ContainmentConfig has Enabled=false.
	exec := NewContainmentExecutor(ContainmentConfig{
		Killer: killer,
		Pauser: pauser,
	})

	st := exec.Execute(context.Background(), alert.Alert{
		RuleID:  "r-kill",
		Action:  ActionKillProcess,
		Process: alert.ProcessInfo{PID: 1234},
	})
	if st.Status != ContainmentStatusSkippedDisabled {
		t.Fatalf("kill status = %q, want %q", st.Status, ContainmentStatusSkippedDisabled)
	}

	st = exec.Execute(context.Background(), alert.Alert{
		RuleID:    "r-pause",
		Action:    ActionPauseContainer,
		Container: &alert.ContainerMetadata{ID: "cid-1"},
	})
	if st.Status != ContainmentStatusSkippedDisabled {
		t.Fatalf("pause status = %q, want %q", st.Status, ContainmentStatusSkippedDisabled)
	}

	if killer.calls.Load() != 0 || pauser.calls.Load() != 0 {
		t.Fatalf("expected 0 containment calls when disabled, got killer=%d pauser=%d", killer.calls.Load(), pauser.calls.Load())
	}
}

func TestContainmentOptInAndPIDSafetyGuards(t *testing.T) {
	killer := &mockKiller{}
	pauser := &mockPauser{}
	exec := NewContainmentExecutor(ContainmentConfig{
		Enabled: true,
		Killer:  killer,
		Pauser:  pauser,
	})

	// PID 0 and PID 1 must never be signaled.
	for _, protectedPID := range []uint32{0, 1} {
		st := exec.Execute(context.Background(), alert.Alert{
			Action:  ActionKillProcess,
			Process: alert.ProcessInfo{PID: protectedPID},
		})
		if st.Status != ContainmentStatusFailed {
			t.Fatalf("PID %d status = %q, want failed", protectedPID, st.Status)
		}
	}
	if killer.calls.Load() != 0 {
		t.Fatalf("protected PIDs triggered killer %d times", killer.calls.Load())
	}

	// Valid PID > 1 succeeds when enabled.
	st := exec.Execute(context.Background(), alert.Alert{
		Action:  ActionKillProcess,
		Process: alert.ProcessInfo{PID: 4321},
	})
	if st.Status != ContainmentStatusApplied || killer.lastID.Load() != 4321 {
		t.Fatalf("valid kill failed: status=%+v lastPID=%d", st, killer.lastID.Load())
	}

	// Pause without container ID fails cleanly.
	st = exec.Execute(context.Background(), alert.Alert{Action: ActionPauseContainer})
	if st.Status != ContainmentStatusFailed {
		t.Fatalf("pause without container status = %q, want failed", st.Status)
	}

	// Pause with container ID succeeds.
	st = exec.Execute(context.Background(), alert.Alert{
		Action:    ActionPauseContainer,
		Container: &alert.ContainerMetadata{ID: "cid-99"},
	})
	if st.Status != ContainmentStatusApplied || pauser.calls.Load() != 1 {
		t.Fatalf("valid pause failed: status=%+v calls=%d", st, pauser.calls.Load())
	}

	// Underlying error is surfaced as failed status.
	failExec := NewContainmentExecutor(ContainmentConfig{
		Enabled: true,
		Killer:  &mockKiller{err: errors.New("eperm")},
	})
	st = failExec.Execute(context.Background(), alert.Alert{
		Action:  ActionKillProcess,
		Process: alert.ProcessInfo{PID: 999},
	})
	if st.Status != ContainmentStatusFailed || st.Message != "eperm" {
		t.Fatalf("expected failed eperm status, got %+v", st)
	}
}

func TestContainmentRuleValidationAndConcurrency(t *testing.T) {
	const validYAML = `
version: "1"
rules:
  - id: r-kill
    name: Kill Shell
    type: exec
    severity: critical
    action: kill
    match:
      binaries: [/bin/sh]
`
	pf, err := ParsePolicy([]byte(validYAML))
	if err != nil {
		t.Fatalf("ParsePolicy(valid action) error = %v", err)
	}
	if pf.Rules[0].Action != ActionKillProcess {
		t.Fatalf("Action = %q, want %q", pf.Rules[0].Action, ActionKillProcess)
	}

	const invalidYAML = `
version: "1"
rules:
  - id: r-bad
    name: Bad Action
    type: exec
    severity: high
    action: reboot
    match:
      binaries: [/bin/sh]
`
	if _, err := ParsePolicy([]byte(invalidYAML)); err == nil {
		t.Fatal("ParsePolicy(invalid action) = nil, want error")
	}

	// Concurrent Execute calls under -race.
	killer := &mockKiller{}
	pauser := &mockPauser{}
	exec := NewContainmentExecutor(ContainmentConfig{
		Enabled: true,
		Killer:  killer,
		Pauser:  pauser,
	})

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 50 {
				_ = exec.Execute(context.Background(), alert.Alert{
					Action:  ActionKillProcess,
					Process: alert.ProcessInfo{PID: uint32(100 + i)},
				})
				_ = exec.Execute(context.Background(), alert.Alert{
					Action:    ActionPauseContainer,
					Container: &alert.ContainerMetadata{ID: "c-race"},
				})
			}
		}()
	}
	wg.Wait()
}

func TestContainmentDryRun(t *testing.T) {
	killer := &mockKiller{}
	pauser := &mockPauser{}
	exec := NewContainmentExecutor(ContainmentConfig{
		Enabled: true,
		DryRun:  true,
		Killer:  killer,
		Pauser:  pauser,
	})

	st := exec.Execute(context.Background(), alert.Alert{
		Action:  ActionKillProcess,
		Process: alert.ProcessInfo{PID: 4321},
	})
	if st.Status != ContainmentStatusDryRun {
		t.Fatalf("dry-run kill status = %q, want %q", st.Status, ContainmentStatusDryRun)
	}

	st = exec.Execute(context.Background(), alert.Alert{
		Action:    ActionPauseContainer,
		Container: &alert.ContainerMetadata{ID: "cid-dry"},
	})
	if st.Status != ContainmentStatusDryRun {
		t.Fatalf("dry-run pause status = %q, want %q", st.Status, ContainmentStatusDryRun)
	}

	// Precondition guards still fail in dry-run mode.
	st = exec.Execute(context.Background(), alert.Alert{
		Action:  ActionKillProcess,
		Process: alert.ProcessInfo{PID: 1},
	})
	if st.Status != ContainmentStatusFailed {
		t.Fatalf("dry-run protected PID status = %q, want %q", st.Status, ContainmentStatusFailed)
	}

	if killer.calls.Load() != 0 || pauser.calls.Load() != 0 {
		t.Fatalf("expected 0 mutating containment calls in dry-run, got killer=%d pauser=%d", killer.calls.Load(), pauser.calls.Load())
	}
}
