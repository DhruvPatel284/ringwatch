package doctor

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

const (
	StatusPass = "pass"
	StatusWarn = "warn"
	StatusFail = "fail"

	MinKernelMajor = 5
	MinKernelMinor = 8
)

// CheckResult describes the outcome of a single host preflight check.
type CheckResult struct {
	Name     string `json:"name"`
	Status   string `json:"status"`
	Detail   string `json:"detail"`
	Blocking bool   `json:"blocking"`
}

// Report aggregates all preflight checks for the current host.
type Report struct {
	GOOS    string        `json:"goos"`
	GOARCH  string        `json:"goarch"`
	Healthy bool          `json:"healthy"`
	Checks  []CheckResult `json:"checks"`
}

// HasBlockingFailure reports whether any check failed with Blocking=true.
func HasBlockingFailure(checks []CheckResult) bool {
	for _, c := range checks {
		if c.Blocking && c.Status == StatusFail {
			return true
		}
	}
	return false
}

// ParseKernelVersion extracts major and minor numbers from a kernel release string
// (e.g., "5.15.0-101-generic" -> 5, 15, true).
func ParseKernelVersion(release string) (int, int, bool) {
	release = strings.TrimSpace(release)
	if release == "" {
		return 0, 0, false
	}
	core := strings.SplitN(release, "-", 2)[0]
	parts := strings.Split(core, ".")
	if len(parts) < 2 {
		return 0, 0, false
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, 0, false
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, 0, false
	}
	return major, minor, true
}

// CheckKernelVersion evaluates whether release meets the minimum Linux 5.8 requirement.
func CheckKernelVersion(release string) CheckResult {
	major, minor, ok := ParseKernelVersion(release)
	if !ok {
		return CheckResult{
			Name:   "kernel",
			Status: StatusWarn,
			Detail: fmt.Sprintf("unable to parse kernel release %q (minimum %d.%d)", release, MinKernelMajor, MinKernelMinor),
		}
	}
	if major < MinKernelMajor || (major == MinKernelMajor && minor < MinKernelMinor) {
		return CheckResult{
			Name:     "kernel",
			Status:   StatusFail,
			Blocking: true,
			Detail:   fmt.Sprintf("kernel %s is below minimum %d.%d", release, MinKernelMajor, MinKernelMinor),
		}
	}
	return CheckResult{
		Name:   "kernel",
		Status: StatusPass,
		Detail: fmt.Sprintf("kernel %s (>= %d.%d)", release, MinKernelMajor, MinKernelMinor),
	}
}

// FormatText renders Report as human-readable status lines.
func FormatText(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "ringwatch doctor (%s/%s)\n", r.GOOS, r.GOARCH)
	for _, c := range r.Checks {
		tag := strings.ToUpper(c.Status)
		fmt.Fprintf(&b, "[%s] %-14s %s\n", tag, c.Name, c.Detail)
	}
	if r.Healthy {
		b.WriteString("result: READY\n")
	} else {
		b.WriteString("result: NOT READY (blocking check failed)\n")
	}
	return b.String()
}

// FormatJSON renders Report as indented JSON.
func FormatJSON(r Report) ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}
