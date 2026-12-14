//go:build linux

package policy

import (
	"fmt"
	"math"
	"syscall"
)

// OSProcessKiller sends SIGKILL to container processes on Linux,
// refusing protected PIDs (<= 1) or out-of-range values.
type OSProcessKiller struct{}

// KillProcess sends SIGKILL to pid after verifying pid > 1.
func (OSProcessKiller) KillProcess(pid uint32) error {
	if pid <= 1 || pid > math.MaxInt32 {
		return fmt.Errorf("refusing to signal protected or out-of-range PID %d", pid)
	}
	if err := syscall.Kill(int(pid), syscall.SIGKILL); err != nil {
		return fmt.Errorf("sigkill pid %d: %w", pid, err)
	}
	return nil
}
