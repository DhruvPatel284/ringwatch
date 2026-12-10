//go:build linux

package container

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const cgroupMountRoot = "/sys/fs/cgroup"

// resolveCgroupIDByPID reads /proc/<pid>/cgroup and stats the corresponding
// cgroup directory under /sys/fs/cgroup to obtain the kernfs inode number,
// which matches bpf_get_current_cgroup_id().
func resolveCgroupIDByPID(pid int) (uint64, error) {
	if pid <= 0 {
		return 0, fmt.Errorf("invalid pid %d", pid)
	}

	procPath := fmt.Sprintf("/proc/%d/cgroup", pid)
	data, err := os.ReadFile(procPath)
	if err != nil {
		return 0, fmt.Errorf("read %s: %w", procPath, err)
	}

	candidates := cgroupDirCandidates(string(data))
	for _, dir := range candidates {
		fi, err := os.Stat(dir)
		if err != nil {
			continue
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			continue
		}
		return uint64(st.Ino), nil
	}

	return 0, fmt.Errorf("no accessible cgroup directory found for pid %d", pid)
}

func cgroupDirCandidates(procCgroupContent string) []string {
	var v2Candidates []string
	var v1Candidates []string

	for _, line := range strings.Split(procCgroupContent, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		hierarchyID, controllers, relPath := parts[0], parts[1], parts[2]
		if relPath == "" {
			continue
		}

		// Cgroup v2 unified hierarchy entry: "0::<path>"
		if hierarchyID == "0" && controllers == "" {
			v2Candidates = append(v2Candidates, filepath.Join(cgroupMountRoot, relPath))
			continue
		}

		// Cgroup v1 fallback candidates.
		for _, ctrl := range strings.Split(controllers, ",") {
			ctrl = strings.TrimPrefix(ctrl, "name=")
			if ctrl == "" {
				continue
			}
			v1Candidates = append(v1Candidates, filepath.Join(cgroupMountRoot, ctrl, relPath))
		}
	}

	return append(v2Candidates, v1Candidates...)
}
