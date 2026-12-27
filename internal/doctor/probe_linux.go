//go:build linux

package doctor

import (
	"context"
	"fmt"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	defaultBTFPath      = "/sys/kernel/btf/vmlinux"
	defaultCgroupV2File = "/sys/fs/cgroup/cgroup.controllers"
	defaultDockerSock   = "/var/run/docker.sock"
)

// RunChecks executes Linux host preflight checks for ringwatch.
func RunChecks(ctx context.Context, dockerSock string) Report {
	if strings.TrimSpace(dockerSock) == "" {
		dockerSock = defaultDockerSock
	}

	checks := []CheckResult{
		{
			Name:   "os",
			Status: StatusPass,
			Detail: fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH),
		},
		checkLinuxKernel(),
		checkFileReadable("btf", defaultBTFPath, true, "CO-RE BTF available", "missing /sys/kernel/btf/vmlinux (CONFIG_DEBUG_INFO_BTF=y required)"),
		checkFileReadable("cgroup_v2", defaultCgroupV2File, false, "cgroup v2 unified hierarchy available", "cgroup v2 controller file not found (falling back to cgroup v1 if present)"),
		checkPrivileges(),
		checkDockerSocket(ctx, dockerSock),
	}

	return Report{
		GOOS:    runtime.GOOS,
		GOARCH:  runtime.GOARCH,
		Healthy: !HasBlockingFailure(checks),
		Checks:  checks,
	}
}

func checkLinuxKernel() CheckResult {
	data, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return CheckResult{
			Name:   "kernel",
			Status: StatusWarn,
			Detail: fmt.Sprintf("read /proc/sys/kernel/osrelease: %v", err),
		}
	}
	return CheckKernelVersion(strings.TrimSpace(string(data)))
}

func checkFileReadable(name, path string, blocking bool, okMsg, failMsg string) CheckResult {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		status := StatusWarn
		if blocking {
			status = StatusFail
		}
		return CheckResult{
			Name:     name,
			Status:   status,
			Blocking: blocking,
			Detail:   failMsg,
		}
	}
	return CheckResult{
		Name:   name,
		Status: StatusPass,
		Detail: fmt.Sprintf("%s (%s)", okMsg, path),
	}
}

func checkPrivileges() CheckResult {
	if os.Geteuid() == 0 {
		return CheckResult{
			Name:   "privileges",
			Status: StatusPass,
			Detail: "running as root (euid=0)",
		}
	}
	capEff, err := readCapEff("/proc/self/status")
	if err == nil {
		const capSysAdmin = uint64(1) << 21
		const capBPF = uint64(1) << 39
		if (capEff&capBPF) != 0 || (capEff&capSysAdmin) != 0 {
			return CheckResult{
				Name:   "privileges",
				Status: StatusPass,
				Detail: fmt.Sprintf("non-root with required eBPF capabilities (CapEff=0x%x)", capEff),
			}
		}
	}
	return CheckResult{
		Name:     "privileges",
		Status:   StatusFail,
		Blocking: true,
		Detail:   "requires root or CAP_BPF/CAP_SYS_ADMIN capabilities",
	}
}

func readCapEff(statusPath string) (uint64, error) {
	data, err := os.ReadFile(statusPath)
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			hexStr := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
			return strconv.ParseUint(hexStr, 16, 64)
		}
	}
	return 0, fmt.Errorf("CapEff not found in %s", statusPath)
}

func checkDockerSocket(ctx context.Context, sockPath string) CheckResult {
	if _, err := os.Stat(sockPath); err != nil {
		return CheckResult{
			Name:     "docker_socket",
			Status:   StatusFail,
			Blocking: true,
			Detail:   fmt.Sprintf("docker socket %s not found: %v", sockPath, err),
		}
	}
	dialer := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(ctx, "unix", sockPath)
	if err != nil {
		return CheckResult{
			Name:     "docker_socket",
			Status:   StatusFail,
			Blocking: true,
			Detail:   fmt.Sprintf("docker socket %s unreachable: %v", sockPath, err),
		}
	}
	_ = conn.Close()
	return CheckResult{
		Name:   "docker_socket",
		Status: StatusPass,
		Detail: fmt.Sprintf("docker socket reachable (%s)", sockPath),
	}
}
