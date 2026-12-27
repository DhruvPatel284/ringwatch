package policy

import (
	"context"
	"fmt"
	"math"
	"sync"

	"github.com/DhruvPatel284/ringwatch/internal/alert"
)

const (
	ContainmentStatusNone            = "none"
	ContainmentStatusApplied         = "applied"
	ContainmentStatusDryRun          = "dry_run"
	ContainmentStatusSkippedDisabled = "skipped_disabled"
	ContainmentStatusFailed          = "failed"
)

// ProcessKiller terminates a process by PID.
type ProcessKiller interface {
	KillProcess(pid uint32) error
}

// ContainerPauser pauses a running container by container ID.
type ContainerPauser interface {
	PauseContainer(ctx context.Context, containerID string) error
}

// ContainmentExecutor executes optional disruptive containment actions for alerts.
type ContainmentExecutor interface {
	Execute(ctx context.Context, a alert.Alert) alert.ContainmentStatus
}

// ContainmentConfig configures optional containment execution.
// Enabled defaults to false (observe-and-alert only).
type ContainmentConfig struct {
	Enabled bool
	DryRun  bool
	Killer  ProcessKiller
	Pauser  ContainerPauser
}

// SafeContainmentExecutor enforces global + per-rule opt-in and PID safety guards.
type SafeContainmentExecutor struct {
	mu      sync.RWMutex
	enabled bool
	dryRun  bool
	killer  ProcessKiller
	pauser  ContainerPauser
}

// NewContainmentExecutor constructs a SafeContainmentExecutor.
func NewContainmentExecutor(cfg ContainmentConfig) *SafeContainmentExecutor {
	return &SafeContainmentExecutor{
		enabled: cfg.Enabled,
		dryRun:  cfg.DryRun,
		killer:  cfg.Killer,
		pauser:  cfg.Pauser,
	}
}

// Execute evaluates the alert's requested action and applies containment only
// when both global containment and the rule's explicit action are enabled.
func (e *SafeContainmentExecutor) Execute(ctx context.Context, a alert.Alert) alert.ContainmentStatus {
	action := a.Action
	if action == "" || action == ActionNone {
		return alert.ContainmentStatus{
			Action: ActionNone,
			Status: ContainmentStatusNone,
		}
	}

	e.mu.RLock()
	enabled := e.enabled
	dryRun := e.dryRun
	killer := e.killer
	pauser := e.pauser
	e.mu.RUnlock()

	if !enabled && !dryRun {
		return alert.ContainmentStatus{
			Action:  action,
			Status:  ContainmentStatusSkippedDisabled,
			Message: "global containment is disabled",
		}
	}

	switch action {
	case ActionKillProcess:
		pid := a.Process.PID
		if pid <= 1 || pid > math.MaxInt32 {
			return alert.ContainmentStatus{
				Action:  action,
				Status:  ContainmentStatusFailed,
				Message: fmt.Sprintf("refusing to signal protected or out-of-range PID %d", pid),
			}
		}
		if dryRun {
			return alert.ContainmentStatus{
				Action:  action,
				Status:  ContainmentStatusDryRun,
				Message: fmt.Sprintf("dry-run: would kill PID %d", pid),
			}
		}
		if killer == nil {
			return alert.ContainmentStatus{
				Action:  action,
				Status:  ContainmentStatusFailed,
				Message: "process killer is not configured",
			}
		}
		if err := killer.KillProcess(pid); err != nil {
			return alert.ContainmentStatus{
				Action:  action,
				Status:  ContainmentStatusFailed,
				Message: err.Error(),
			}
		}
		return alert.ContainmentStatus{
			Action: action,
			Status: ContainmentStatusApplied,
		}

	case ActionPauseContainer:
		if a.Container == nil || a.Container.ID == "" {
			return alert.ContainmentStatus{
				Action:  action,
				Status:  ContainmentStatusFailed,
				Message: "missing container ID for pause action",
			}
		}
		if dryRun {
			return alert.ContainmentStatus{
				Action:  action,
				Status:  ContainmentStatusDryRun,
				Message: fmt.Sprintf("dry-run: would pause container %s", a.Container.ID),
			}
		}
		if pauser == nil {
			return alert.ContainmentStatus{
				Action:  action,
				Status:  ContainmentStatusFailed,
				Message: "container pauser is not configured",
			}
		}
		if err := pauser.PauseContainer(ctx, a.Container.ID); err != nil {
			return alert.ContainmentStatus{
				Action:  action,
				Status:  ContainmentStatusFailed,
				Message: err.Error(),
			}
		}
		return alert.ContainmentStatus{
			Action: action,
			Status: ContainmentStatusApplied,
		}

	default:
		return alert.ContainmentStatus{
			Action:  action,
			Status:  ContainmentStatusFailed,
			Message: fmt.Sprintf("unknown containment action %q", action),
		}
	}
}
