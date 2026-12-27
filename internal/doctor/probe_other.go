//go:build !linux

package doctor

import (
	"context"
	"fmt"
	"runtime"
)

// RunChecks returns a non-Linux preflight report indicating Linux is required.
func RunChecks(_ context.Context, _ string) Report {
	checks := []CheckResult{
		{
			Name:     "os",
			Status:   StatusFail,
			Blocking: true,
			Detail:   fmt.Sprintf("ringwatch runtime requires Linux (kernel >= %d.%d with BTF); current host is %s/%s", MinKernelMajor, MinKernelMinor, runtime.GOOS, runtime.GOARCH),
		},
	}
	return Report{
		GOOS:    runtime.GOOS,
		GOARCH:  runtime.GOARCH,
		Healthy: !HasBlockingFailure(checks),
		Checks:  checks,
	}
}
