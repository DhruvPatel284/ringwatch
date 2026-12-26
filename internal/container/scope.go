package container

import (
	"path"
	"strings"
)

// ScopeFilter restricts which containers are tracked by name and image patterns.
// ExcludeContainers takes precedence over IncludeContainers and IncludeImages.
type ScopeFilter struct {
	IncludeImages     []string
	IncludeContainers []string
	ExcludeContainers []string
}

// Matches reports whether a container with the given name and image should be tracked.
func (f ScopeFilter) Matches(name, image string) bool {
	name = strings.TrimPrefix(strings.TrimSpace(name), "/")
	image = strings.TrimSpace(image)

	if matchesAnyPattern(f.ExcludeContainers, name) {
		return false
	}
	if len(f.IncludeContainers) > 0 && !matchesAnyPattern(f.IncludeContainers, name) {
		return false
	}
	if len(f.IncludeImages) > 0 && !matchesAnyPattern(f.IncludeImages, image) {
		return false
	}
	return true
}

func matchesAnyPattern(patterns []string, value string) bool {
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if p == value {
			return true
		}
		if ok, err := path.Match(p, value); err == nil && ok {
			return true
		}
	}
	return false
}
