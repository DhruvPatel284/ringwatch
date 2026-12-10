//go:build !linux

package container

import "errors"

func resolveCgroupIDByPID(pid int) (uint64, error) {
	return 0, errors.New("cgroup ID resolution is only supported on Linux")
}
