package policy

import (
	"path"
	"strings"
	"time"

	"github.com/DhruvPatel284/ringwatch/internal/container"
)

// ExecInput is the domain event passed to Engine.EvaluateExec.
type ExecInput struct {
	Timestamp time.Time
	CgroupID  uint64
	PID       uint32
	PPID      uint32
	UID       uint32
	Comm      string
	Filename  string
	Container *container.ContainerInfo
}

type compiledExecRule struct {
	rule            Rule
	binaries        map[string]struct{}
	comms           map[string]struct{}
	prefixes        []string
	containerImages map[string]struct{}
	containerNames  map[string]struct{}
}

func compileExecRule(r Rule) compiledExecRule {
	return compiledExecRule{
		rule:            r,
		binaries:        toStringSet(r.Match.Binaries),
		comms:           toStringSet(r.Match.Comms),
		prefixes:        trimNonEmpty(r.Match.Prefixes),
		containerImages: toStringSet(r.Match.Containers.Images),
		containerNames:  toStringSet(r.Match.Containers.Names),
	}
}

func (c *compiledExecRule) matches(in ExecInput) bool {
	if !c.matchesContainer(in.Container) {
		return false
	}

	if _, ok := c.binaries[in.Filename]; ok {
		return true
	}

	if len(c.comms) > 0 {
		if _, ok := c.comms[in.Comm]; ok {
			return true
		}
		if in.Filename != "" {
			if _, ok := c.comms[path.Base(in.Filename)]; ok {
				return true
			}
		}
	}

	for _, prefix := range c.prefixes {
		if strings.HasPrefix(in.Filename, prefix) {
			return true
		}
	}

	return false
}

func (c *compiledExecRule) matchesContainer(info *container.ContainerInfo) bool {
	if len(c.containerImages) == 0 && len(c.containerNames) == 0 {
		return true
	}
	if info == nil {
		return false
	}

	if len(c.containerImages) > 0 {
		if _, ok := c.containerImages[info.Image]; ok {
			return true
		}
	}
	if len(c.containerNames) > 0 {
		if _, ok := c.containerNames[info.Name]; ok {
			return true
		}
	}
	return false
}

func toStringSet(items []string) map[string]struct{} {
	if len(items) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item != "" {
			set[item] = struct{}{}
		}
	}
	if len(set) == 0 {
		return nil
	}
	return set
}

func trimNonEmpty(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item != "" {
			out = append(out, item)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
