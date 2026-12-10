package container

import "time"

// ContainerInfo holds metadata for a tracked running container.
type ContainerInfo struct {
	ID        string
	Name      string
	Image     string
	CgroupID  uint64
	Labels    map[string]string
	StartedAt time.Time
}

// RuntimeResolver decouples event consumers and policy/alert layers from any
// specific container runtime implementation (e.g., Docker Engine SDK).
type RuntimeResolver interface {
	LookupByCgroup(cgroupID uint64) (ContainerInfo, bool)
	TrackedCgroups() []uint64
	Close() error
}
