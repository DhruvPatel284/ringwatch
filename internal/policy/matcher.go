package policy

import (
	"net/netip"
	"path"
	"strings"
	"time"

	"github.com/DhruvPatel284/ringwatch/internal/container"
	"github.com/DhruvPatel284/ringwatch/internal/lineage"
)

// Linux open(2)/openat(2) write/create/truncate/append flags.
const openWriteFlagsMask uint32 = 0x1 | 0x2 | 0x40 | 0x200 | 0x400

// ExecInput is the Phase 1 exec-specific event input (kept for compatibility).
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

// EventInput is the unified domain event passed to Engine.Evaluate.
type EventInput struct {
	Timestamp      time.Time
	EventType      string
	CgroupID       uint64
	PID            uint32
	PPID           uint32
	UID            uint32
	Comm           string
	Filename       string
	ParentComm     string
	ParentFilename string
	Ancestors      []lineage.ProcessNode
	Flags          uint32
	DstIP          netip.Addr
	DstPort        uint16
	Protocol       string
	Container      *container.ContainerInfo
}

type containerMatcher struct {
	images map[string]struct{}
	names  map[string]struct{}
}

func newContainerMatcher(cf ContainerFilter) containerMatcher {
	return containerMatcher{
		images: toStringSet(cf.Images),
		names:  toStringSet(cf.Names),
	}
}

func (cm containerMatcher) matches(info *container.ContainerInfo) bool {
	if len(cm.images) == 0 && len(cm.names) == 0 {
		return true
	}
	if info == nil {
		return false
	}
	if _, ok := cm.images[info.Image]; ok {
		return true
	}
	if _, ok := cm.names[info.Name]; ok {
		return true
	}
	return false
}

type compiledExecRule struct {
	rule           Rule
	binaries       map[string]struct{}
	comms          map[string]struct{}
	prefixes       []string
	parentComms    map[string]struct{}
	parentBinaries map[string]struct{}
	containers     containerMatcher
}

func compileExecRule(r Rule) compiledExecRule {
	return compiledExecRule{
		rule:           r,
		binaries:       toStringSet(r.Match.Binaries),
		comms:          toStringSet(r.Match.Comms),
		prefixes:       trimNonEmpty(r.Match.Prefixes),
		parentComms:    toStringSet(r.Match.ParentComms),
		parentBinaries: toStringSet(r.Match.ParentBinaries),
		containers:     newContainerMatcher(r.Match.Containers),
	}
}

func (c *compiledExecRule) matches(in EventInput) bool {
	if !c.containers.matches(in.Container) {
		return false
	}
	if !c.matchesParent(in) {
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

func (c *compiledExecRule) matchesParent(in EventInput) bool {
	if len(c.parentComms) == 0 && len(c.parentBinaries) == 0 {
		return true
	}
	if c.nodeMatchesParent(in.ParentComm, in.ParentFilename) {
		return true
	}
	for _, anc := range in.Ancestors {
		if c.nodeMatchesParent(anc.Comm, anc.Filename) {
			return true
		}
	}
	return false
}

func (c *compiledExecRule) nodeMatchesParent(comm, filename string) bool {
	if _, ok := c.parentBinaries[filename]; ok && filename != "" {
		return true
	}
	if len(c.parentComms) > 0 {
		if _, ok := c.parentComms[comm]; ok && comm != "" {
			return true
		}
		if filename != "" {
			if _, ok := c.parentComms[path.Base(filename)]; ok {
				return true
			}
		}
	}
	return false
}

type compiledFileRule struct {
	rule         Rule
	paths        map[string]struct{}
	pathPrefixes []string
	globs        []string
	writeOnly    bool
	containers   containerMatcher
}

func compileFileRule(r Rule) compiledFileRule {
	rawPrefixes := trimNonEmpty(r.Match.PathPrefixes)
	normalized := make([]string, 0, len(rawPrefixes))
	for _, p := range rawPrefixes {
		cleaned := path.Clean(p)
		if cleaned != "/" {
			cleaned = strings.TrimSuffix(cleaned, "/")
		}
		normalized = append(normalized, cleaned)
	}

	return compiledFileRule{
		rule:         r,
		paths:        toStringSet(r.Match.Paths),
		pathPrefixes: normalized,
		globs:        trimNonEmpty(r.Match.Globs),
		writeOnly:    r.Match.WriteOnly,
		containers:   newContainerMatcher(r.Match.Containers),
	}
}

func (c *compiledFileRule) matches(in EventInput) bool {
	if !c.containers.matches(in.Container) {
		return false
	}
	if c.writeOnly && (in.Flags&openWriteFlagsMask) == 0 {
		return false
	}

	p := path.Clean(in.Filename)
	if _, ok := c.paths[p]; ok {
		return true
	}
	for _, prefix := range c.pathPrefixes {
		if prefix == "/" {
			if strings.HasPrefix(p, "/") {
				return true
			}
			continue
		}
		if p == prefix || strings.HasPrefix(p, prefix+"/") {
			return true
		}
	}
	for _, g := range c.globs {
		if ok, _ := path.Match(g, p); ok {
			return true
		}
	}
	return false
}

type portRange struct {
	start uint16
	end   uint16
}

type compiledNetRule struct {
	rule       Rule
	cidrs      []netip.Prefix
	ips        map[netip.Addr]struct{}
	ports      map[uint16]struct{}
	portRanges []portRange
	containers containerMatcher
}

func compileNetRule(r Rule) (compiledNetRule, error) {
	cr := compiledNetRule{
		rule:       r,
		containers: newContainerMatcher(r.Match.Containers),
	}

	for _, raw := range r.Match.CIDRs {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return compiledNetRule{}, err
		}
		cr.cidrs = append(cr.cidrs, pfx)
	}
	if len(r.Match.IPs) > 0 {
		cr.ips = make(map[netip.Addr]struct{}, len(r.Match.IPs))
		for _, raw := range r.Match.IPs {
			addr, err := netip.ParseAddr(strings.TrimSpace(raw))
			if err != nil {
				return compiledNetRule{}, err
			}
			cr.ips[addr.Unmap()] = struct{}{}
		}
	}
	if len(r.Match.Ports) > 0 {
		cr.ports = make(map[uint16]struct{}, len(r.Match.Ports))
		for _, p := range r.Match.Ports {
			cr.ports[uint16(p)] = struct{}{}
		}
	}
	for _, raw := range r.Match.PortRanges {
		start, end, err := parsePortRange(raw)
		if err != nil {
			return compiledNetRule{}, err
		}
		cr.portRanges = append(cr.portRanges, portRange{start: start, end: end})
	}
	return cr, nil
}

func (c *compiledNetRule) matches(in EventInput) bool {
	if !c.containers.matches(in.Container) {
		return false
	}

	hasIPFilter := len(c.cidrs) > 0 || len(c.ips) > 0
	if hasIPFilter {
		if !in.DstIP.IsValid() {
			return false
		}
		addr := in.DstIP.Unmap()
		ipMatched := false
		if _, ok := c.ips[addr]; ok {
			ipMatched = true
		}
		if !ipMatched {
			for _, pfx := range c.cidrs {
				if pfx.Contains(addr) {
					ipMatched = true
					break
				}
			}
		}
		if !ipMatched {
			return false
		}
	}

	hasPortFilter := len(c.ports) > 0 || len(c.portRanges) > 0
	if hasPortFilter {
		portMatched := false
		if _, ok := c.ports[in.DstPort]; ok {
			portMatched = true
		}
		if !portMatched {
			for _, pr := range c.portRanges {
				if in.DstPort >= pr.start && in.DstPort <= pr.end {
					portMatched = true
					break
				}
			}
		}
		if !portMatched {
			return false
		}
	}

	return true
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
