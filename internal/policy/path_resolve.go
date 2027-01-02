package policy

import (
	"fmt"
	"os"
	"path"
	"strings"
)

// ResolvePath resolves relative exec or file paths against /proc/<pid>/cwd.
// If the path is already absolute, empty, or /proc/<pid>/cwd is unavailable
// (e.g., short-lived process exited), filename is returned cleaned/unchanged.
func ResolvePath(pid uint32, filename string) string {
	return resolvePathWith(pid, filename, os.Readlink)
}

func resolvePathWith(pid uint32, filename string, readlink func(string) (string, error)) string {
	filename = strings.TrimSpace(filename)
	if filename == "" || strings.HasPrefix(filename, "/") || pid == 0 || readlink == nil {
		return filename
	}

	cwd, err := readlink(fmt.Sprintf("/proc/%d/cwd", pid))
	if err != nil || !strings.HasPrefix(cwd, "/") {
		return filename
	}
	return path.Clean(cwd + "/" + filename)
}
