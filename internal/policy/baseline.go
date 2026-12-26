package policy

import (
	"fmt"
	"net/netip"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DhruvPatel284/ringwatch/internal/alert"
	"github.com/DhruvPatel284/ringwatch/internal/container"
	"go.yaml.in/yaml/v3"
)

const (
	defaultMaxScopes          = 256
	defaultMaxEntriesPerScope = 1024
	defaultScopeName          = "default"
)

// DefaultNoiseFilePatterns lists common ephemeral/runtime file paths filtered
// from baseline learning and drift alerts unless DisableDefaultNoiseFilter is true.
var DefaultNoiseFilePatterns = []string{
	"/proc/self/fd/*",
	"/proc/*/fd/*",
	"/dev/pts/ptmx",
	"/dev/pts/*",
	"*.so",
	"*.so.*",
}

// BaselineConfig bounds memory usage and configures drift alert severity.
type BaselineConfig struct {
	MaxScopes                 int
	MaxEntriesPerScope        int
	DriftSeverity             string
	FlagUnknownScope          bool
	IgnoreFilePatterns        []string
	DisableDefaultNoiseFilter bool
}

type netEndpoint struct {
	ip   netip.Addr
	port uint16
}

type scopeBaseline struct {
	execBinaries map[string]struct{}
	filePaths    map[string]struct{}
	netEndpoints map[netEndpoint]struct{}
}

func newScopeBaseline() *scopeBaseline {
	return &scopeBaseline{
		execBinaries: make(map[string]struct{}),
		filePaths:    make(map[string]struct{}),
		netEndpoints: make(map[netEndpoint]struct{}),
	}
}

func (s *scopeBaseline) totalEntries() int {
	return len(s.execBinaries) + len(s.filePaths) + len(s.netEndpoints)
}

// Baseline is a thread-safe, bounded learner and drift detector for container behavior.
type Baseline struct {
	mu                        sync.RWMutex
	scopes                    map[string]*scopeBaseline
	maxScopes                 int
	maxEntriesPerScope        int
	driftSeverity             string
	flagUnknownScope          bool
	ignoreFilePatterns        []string
	disableDefaultNoiseFilter bool
	dropped                   atomic.Uint64
}

// NewBaseline creates an initialized Baseline tracker.
func NewBaseline(cfg BaselineConfig) *Baseline {
	maxScopes := cfg.MaxScopes
	if maxScopes <= 0 {
		maxScopes = defaultMaxScopes
	}
	maxEntries := cfg.MaxEntriesPerScope
	if maxEntries <= 0 {
		maxEntries = defaultMaxEntriesPerScope
	}
	sev := strings.ToLower(strings.TrimSpace(cfg.DriftSeverity))
	if !isValidSeverity(sev) {
		sev = SeverityMedium
	}

	var patterns []string
	if !cfg.DisableDefaultNoiseFilter {
		patterns = append(patterns, DefaultNoiseFilePatterns...)
	}
	for _, p := range cfg.IgnoreFilePatterns {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			patterns = append(patterns, trimmed)
		}
	}

	return &Baseline{
		scopes:                    make(map[string]*scopeBaseline),
		maxScopes:                 maxScopes,
		maxEntriesPerScope:        maxEntries,
		driftSeverity:             sev,
		flagUnknownScope:          cfg.FlagUnknownScope,
		ignoreFilePatterns:        patterns,
		disableDefaultNoiseFilter: cfg.DisableDefaultNoiseFilter,
	}
}

// LoadBaselineFromFile loads an exported YAML policy file into a Baseline for drift detection.
func LoadBaselineFromFile(filePath string, cfg BaselineConfig) (*Baseline, error) {
	pf, err := LoadPolicyFile(filePath)
	if err != nil {
		return nil, err
	}

	b := NewBaseline(cfg)
	for _, r := range pf.Rules {
		if !r.IsEnabled() {
			continue
		}
		scopes := r.Match.Containers.Images
		if len(scopes) == 0 {
			scopes = []string{defaultScopeName}
		}

		for _, scope := range scopes {
			sb := b.getOrCreateScopeLocked(scope)
			if sb == nil {
				continue
			}
			switch r.Type {
			case RuleTypeExec:
				for _, bin := range r.Match.Binaries {
					if sb.totalEntries() < b.maxEntriesPerScope {
						sb.execBinaries[bin] = struct{}{}
					}
				}
				for _, comm := range r.Match.Comms {
					if sb.totalEntries() < b.maxEntriesPerScope {
						sb.execBinaries[comm] = struct{}{}
					}
				}
			case RuleTypeFile:
				for _, p := range r.Match.Paths {
					if sb.totalEntries() < b.maxEntriesPerScope {
						sb.filePaths[path.Clean(p)] = struct{}{}
					}
				}
			case RuleTypeNet:
				for _, ipStr := range r.Match.IPs {
					addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
					if err != nil {
						continue
					}
					addr = addr.Unmap()
					if len(r.Match.Ports) == 0 {
						if sb.totalEntries() < b.maxEntriesPerScope {
							sb.netEndpoints[netEndpoint{ip: addr, port: 0}] = struct{}{}
						}
						continue
					}
					for _, port := range r.Match.Ports {
						if sb.totalEntries() < b.maxEntriesPerScope {
							sb.netEndpoints[netEndpoint{ip: addr, port: uint16(port)}] = struct{}{}
						}
					}
				}
			}
		}
	}
	return b, nil
}

// Observe records a normal event into the baseline. Returns false if dropped due
// to MaxScopes or MaxEntriesPerScope capacity bounds.
func (b *Baseline) Observe(in EventInput) bool {
	scope := scopeKey(in.Container)

	b.mu.Lock()
	defer b.mu.Unlock()

	sb := b.getOrCreateScopeLocked(scope)
	if sb == nil {
		b.dropped.Add(1)
		return false
	}

	switch in.EventType {
	case RuleTypeExec:
		val := execTarget(in)
		if val == "" {
			return true
		}
		if _, exists := sb.execBinaries[val]; exists {
			return true
		}
		if sb.totalEntries() >= b.maxEntriesPerScope {
			b.dropped.Add(1)
			return false
		}
		sb.execBinaries[val] = struct{}{}
		return true

	case RuleTypeFile:
		if in.Filename == "" {
			return true
		}
		p := path.Clean(in.Filename)
		if IsNoisyFilePath(p, b.ignoreFilePatterns) {
			return true
		}
		if _, exists := sb.filePaths[p]; exists {
			return true
		}
		if sb.totalEntries() >= b.maxEntriesPerScope {
			b.dropped.Add(1)
			return false
		}
		sb.filePaths[p] = struct{}{}
		return true

	case RuleTypeNet:
		if !in.DstIP.IsValid() {
			return true
		}
		ep := netEndpoint{ip: in.DstIP.Unmap(), port: in.DstPort}
		if _, exists := sb.netEndpoints[ep]; exists {
			return true
		}
		if sb.totalEntries() >= b.maxEntriesPerScope {
			b.dropped.Add(1)
			return false
		}
		sb.netEndpoints[ep] = struct{}{}
		return true

	default:
		return true
	}
}

// CheckDrift compares an incoming event against the learned baseline and returns
// a drift Alert if the behavior has not been observed for that container scope.
func (b *Baseline) CheckDrift(in EventInput) *alert.Alert {
	scope := scopeKey(in.Container)

	b.mu.RLock()
	sb, ok := b.scopes[scope]
	if !ok {
		b.mu.RUnlock()
		if !b.flagUnknownScope {
			return nil
		}
		return b.buildDriftAlert(in, "unbaselined container scope")
	}

	drifted := false
	switch in.EventType {
	case RuleTypeExec:
		val := execTarget(in)
		if val != "" {
			_, known := sb.execBinaries[val]
			drifted = !known
		}
	case RuleTypeFile:
		if in.Filename != "" {
			p := path.Clean(in.Filename)
			if !IsNoisyFilePath(p, b.ignoreFilePatterns) {
				_, known := sb.filePaths[p]
				drifted = !known
			}
		}
	case RuleTypeNet:
		if in.DstIP.IsValid() {
			ep := netEndpoint{ip: in.DstIP.Unmap(), port: in.DstPort}
			_, knownExact := sb.netEndpoints[ep]
			_, knownAnyPort := sb.netEndpoints[netEndpoint{ip: in.DstIP.Unmap(), port: 0}]
			drifted = !knownExact && !knownAnyPort
		}
	}
	b.mu.RUnlock()

	if !drifted {
		return nil
	}
	return b.buildDriftAlert(in, fmt.Sprintf("unseen %s activity outside learned baseline", in.EventType))
}

// ExportPolicy renders the learned baseline into a validated PolicyFile.
func (b *Baseline) ExportPolicy() *PolicyFile {
	b.mu.RLock()
	defer b.mu.RUnlock()

	scopeNames := make([]string, 0, len(b.scopes))
	for name := range b.scopes {
		scopeNames = append(scopeNames, name)
	}
	slices.Sort(scopeNames)

	pf := &PolicyFile{Version: "1"}
	for idx, scope := range scopeNames {
		sb := b.scopes[scope]
		slug := sanitizeSlug(scope)
		var cfilter ContainerFilter
		if scope != defaultScopeName {
			cfilter.Images = []string{scope}
		}

		if len(sb.execBinaries) > 0 {
			bins := sortedKeys(sb.execBinaries)
			pf.Rules = append(pf.Rules, Rule{
				ID:          fmt.Sprintf("baseline-exec-%d-%s", idx+1, slug),
				Name:        fmt.Sprintf("Baseline Exec Allowlist (%s)", scope),
				Description: "Auto-generated baseline allowlist for observed exec binaries",
				Type:        RuleTypeExec,
				Severity:    SeverityLow,
				Match: MatchSpec{
					Binaries:   bins,
					Containers: cfilter,
				},
			})
		}

		if len(sb.filePaths) > 0 {
			paths := sortedKeys(sb.filePaths)
			pf.Rules = append(pf.Rules, Rule{
				ID:          fmt.Sprintf("baseline-file-%d-%s", idx+1, slug),
				Name:        fmt.Sprintf("Baseline File Allowlist (%s)", scope),
				Description: "Auto-generated baseline allowlist for observed file paths",
				Type:        RuleTypeFile,
				Severity:    SeverityLow,
				Match: MatchSpec{
					Paths:      paths,
					Containers: cfilter,
				},
			})
		}

		if len(sb.netEndpoints) > 0 {
			ipSet := make(map[string]struct{})
			portSet := make(map[int]struct{})
			for ep := range sb.netEndpoints {
				ipSet[ep.ip.String()] = struct{}{}
				if ep.port > 0 {
					portSet[int(ep.port)] = struct{}{}
				}
			}
			ips := sortedKeys(ipSet)
			ports := make([]int, 0, len(portSet))
			for p := range portSet {
				ports = append(ports, p)
			}
			slices.Sort(ports)

			pf.Rules = append(pf.Rules, Rule{
				ID:          fmt.Sprintf("baseline-net-%d-%s", idx+1, slug),
				Name:        fmt.Sprintf("Baseline Network Allowlist (%s)", scope),
				Description: "Auto-generated baseline allowlist for observed outbound endpoints",
				Type:        RuleTypeNet,
				Severity:    SeverityLow,
				Match: MatchSpec{
					IPs:        ips,
					Ports:      ports,
					Containers: cfilter,
				},
			})
		}
	}

	return pf
}

// ExportYAML marshals the learned baseline into starter YAML bytes.
func (b *Baseline) ExportYAML() ([]byte, error) {
	pf := b.ExportPolicy()
	if err := pf.Validate(); err != nil {
		return nil, fmt.Errorf("validate exported baseline: %w", err)
	}
	data, err := yaml.Marshal(pf)
	if err != nil {
		return nil, fmt.Errorf("marshal baseline yaml: %w", err)
	}
	return data, nil
}

// ExportToFile writes the learned baseline YAML to filePath.
func (b *Baseline) ExportToFile(filePath string) error {
	data, err := b.ExportYAML()
	if err != nil {
		return err
	}
	if err := os.WriteFile(filePath, data, 0o644); err != nil {
		return fmt.Errorf("write baseline file %q: %w", filePath, err)
	}
	return nil
}

// DroppedObservations returns the count of observations skipped due to capacity limits.
func (b *Baseline) DroppedObservations() uint64 {
	return b.dropped.Load()
}

// ScopeCount returns the number of tracked container scopes.
func (b *Baseline) ScopeCount() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.scopes)
}

func (b *Baseline) getOrCreateScopeLocked(scope string) *scopeBaseline {
	if sb, ok := b.scopes[scope]; ok {
		return sb
	}
	if len(b.scopes) >= b.maxScopes {
		return nil
	}
	sb := newScopeBaseline()
	b.scopes[scope] = sb
	return sb
}

func (b *Baseline) buildDriftAlert(in EventInput, desc string) *alert.Alert {
	ts := in.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	a := buildAlert(Rule{
		ID:          "baseline-drift-" + in.EventType,
		Name:        "Baseline Drift Detected",
		Description: desc,
		Type:        in.EventType,
		Severity:    b.driftSeverity,
	}, ts, in)
	return &a
}

func scopeKey(info *container.ContainerInfo) string {
	if info != nil && strings.TrimSpace(info.Image) != "" {
		return strings.TrimSpace(info.Image)
	}
	return defaultScopeName
}

func execTarget(in EventInput) string {
	if in.Filename != "" {
		return in.Filename
	}
	return in.Comm
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func sanitizeSlug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		return defaultScopeName
	}
	return slug
}

// IsNoisyFilePath reports whether cleanPath matches any configured noise pattern
// (matching both full path and base filename for patterns like "*.so*").
func IsNoisyFilePath(cleanPath string, patterns []string) bool {
	if cleanPath == "" || len(patterns) == 0 {
		return false
	}
	base := path.Base(cleanPath)
	for _, pat := range patterns {
		if pat == "" {
			continue
		}
		if pat == cleanPath || pat == base {
			return true
		}
		if ok, err := path.Match(pat, cleanPath); err == nil && ok {
			return true
		}
		if !strings.Contains(pat, "/") {
			if ok, err := path.Match(pat, base); err == nil && ok {
				return true
			}
		}
	}
	return false
}

// ScopeDiff lists entries present in a candidate baseline that are absent in the base baseline.
type ScopeDiff struct {
	Scope        string   `json:"scope"`
	AddedExec    []string `json:"added_exec,omitempty"`
	AddedFiles   []string `json:"added_files,omitempty"`
	AddedNetwork []string `json:"added_network,omitempty"`
}

// BaselineDiff aggregates per-scope differences between two baselines.
type BaselineDiff struct {
	Scopes []ScopeDiff `json:"scopes,omitempty"`
}

// IsEmpty reports whether no differences were found.
func (d BaselineDiff) IsEmpty() bool {
	return len(d.Scopes) == 0
}

// DiffBaselines compares candidate against base and returns newly observed entries per scope.
func DiffBaselines(base, candidate *Baseline) BaselineDiff {
	if candidate == nil {
		return BaselineDiff{}
	}
	candidate.mu.RLock()
	defer candidate.mu.RUnlock()

	if base != nil {
		base.mu.RLock()
		defer base.mu.RUnlock()
	}

	var scopeNames []string
	for name := range candidate.scopes {
		scopeNames = append(scopeNames, name)
	}
	slices.Sort(scopeNames)

	var diff BaselineDiff
	for _, scope := range scopeNames {
		candScope := candidate.scopes[scope]
		var baseScope *scopeBaseline
		if base != nil {
			baseScope = base.scopes[scope]
		}

		var sd ScopeDiff
		sd.Scope = scope

		for bin := range candScope.execBinaries {
			if baseScope == nil {
				sd.AddedExec = append(sd.AddedExec, bin)
			} else if _, ok := baseScope.execBinaries[bin]; !ok {
				sd.AddedExec = append(sd.AddedExec, bin)
			}
		}
		slices.Sort(sd.AddedExec)

		for fp := range candScope.filePaths {
			if baseScope == nil {
				sd.AddedFiles = append(sd.AddedFiles, fp)
			} else if _, ok := baseScope.filePaths[fp]; !ok {
				sd.AddedFiles = append(sd.AddedFiles, fp)
			}
		}
		slices.Sort(sd.AddedFiles)

		for ep := range candScope.netEndpoints {
			if baseScope == nil {
				sd.AddedNetwork = append(sd.AddedNetwork, fmt.Sprintf("%s:%d", ep.ip.String(), ep.port))
			} else if _, ok := baseScope.netEndpoints[ep]; !ok {
				sd.AddedNetwork = append(sd.AddedNetwork, fmt.Sprintf("%s:%d", ep.ip.String(), ep.port))
			}
		}
		slices.Sort(sd.AddedNetwork)

		if len(sd.AddedExec) > 0 || len(sd.AddedFiles) > 0 || len(sd.AddedNetwork) > 0 {
			diff.Scopes = append(diff.Scopes, sd)
		}
	}
	return diff
}
