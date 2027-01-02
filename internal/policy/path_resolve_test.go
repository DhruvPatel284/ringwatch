package policy

import (
	"errors"
	"testing"
)

func TestResolvePathWith(t *testing.T) {
	mockReadlink := func(target string) (string, error) {
		if target == "/proc/4242/cwd" {
			return "/tmp/work", nil
		}
		return "", errors.New("no such process")
	}

	tests := []struct {
		name string
		pid  uint32
		in   string
		want string
	}{
		{name: "already absolute", pid: 4242, in: "/bin/sh", want: "/bin/sh"},
		{name: "relative dot slash", pid: 4242, in: "./evil", want: "/tmp/work/evil"},
		{name: "relative parent", pid: 4242, in: "../evil.sh", want: "/tmp/evil.sh"},
		{name: "exited process fallback", pid: 9999, in: "./evil", want: "./evil"},
		{name: "zero pid fallback", pid: 0, in: "./evil", want: "./evil"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolvePathWith(tc.pid, tc.in, mockReadlink); got != tc.want {
				t.Fatalf("resolvePathWith(%d, %q) = %q, want %q", tc.pid, tc.in, got, tc.want)
			}
		})
	}
}
