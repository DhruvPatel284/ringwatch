package policy

import (
	"fmt"
	"net/netip"
	"os"
	"path"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	// RuleTypeExec identifies process execution rules (sched_process_exec).
	RuleTypeExec = "exec"
	// RuleTypeFile identifies file-access rules (sys_enter_openat).
	RuleTypeFile = "file"
	// RuleTypeNet identifies outbound network connection rules (sys_enter_connect).
	RuleTypeNet = "net"

	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"

	ActionNone           = "alert"
	ActionKillProcess    = "kill"
	ActionPauseContainer = "pause"
)

// PolicyFile is the top-level YAML structure for ringwatch policy rules.
type PolicyFile struct {
	Version string `yaml:"version"`
	Rules   []Rule `yaml:"rules"`
}

// Rule defines a single detection rule in a policy file.
type Rule struct {
	ID          string    `yaml:"id"`
	Name        string    `yaml:"name"`
	Description string    `yaml:"description"`
	Type        string    `yaml:"type"`
	Severity    string    `yaml:"severity"`
	Action      string    `yaml:"action,omitempty"`
	Enabled     *bool     `yaml:"enabled,omitempty"`
	Match       MatchSpec `yaml:"match"`
}

// IsEnabled reports whether the rule is enabled (defaults to true when omitted).
func (r Rule) IsEnabled() bool {
	if r.Enabled == nil {
		return true
	}
	return *r.Enabled
}

// MatchSpec defines matching criteria for exec, file, and net rules.
type MatchSpec struct {
	// Exec matchers
	Binaries       []string `yaml:"binaries"`
	Comms          []string `yaml:"comms"`
	Prefixes       []string `yaml:"prefixes"`
	ParentComms    []string `yaml:"parent_comms"`
	ParentBinaries []string `yaml:"parent_binaries"`

	// File matchers
	Paths        []string `yaml:"paths"`
	PathPrefixes []string `yaml:"path_prefixes"`
	Globs        []string `yaml:"globs"`
	WriteOnly    bool     `yaml:"write_only"`

	// Network matchers
	CIDRs      []string `yaml:"cidrs"`
	IPs        []string `yaml:"ips"`
	Ports      []int    `yaml:"ports"`
	PortRanges []string `yaml:"port_ranges"`

	// Optional container scope filter
	Containers ContainerFilter `yaml:"containers"`
}

// ContainerFilter optionally scopes a rule to specific container images or names.
type ContainerFilter struct {
	Images []string `yaml:"images"`
	Names  []string `yaml:"names"`
}

// LoadPolicyFile reads and parses a YAML policy file from disk.
func LoadPolicyFile(path string) (*PolicyFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy file %q: %w", path, err)
	}
	return ParsePolicy(data)
}

// ParsePolicy decodes and validates YAML policy bytes.
func ParsePolicy(data []byte) (*PolicyFile, error) {
	var pf PolicyFile
	if err := yaml.Unmarshal(data, &pf); err != nil {
		return nil, fmt.Errorf("parse policy yaml: %w", err)
	}
	if err := pf.Validate(); err != nil {
		return nil, err
	}
	return &pf, nil
}

// Validate checks schema version, rule uniqueness, required fields, and matchers.
func (p *PolicyFile) Validate() error {
	if p == nil {
		return fmt.Errorf("policy file must not be nil")
	}
	if p.Version != "" && p.Version != "1" {
		return fmt.Errorf("unsupported policy version %q (expected \"1\")", p.Version)
	}

	seenIDs := make(map[string]struct{}, len(p.Rules))
	for i := range p.Rules {
		r := &p.Rules[i]
		r.ID = strings.TrimSpace(r.ID)
		r.Name = strings.TrimSpace(r.Name)
		r.Type = strings.ToLower(strings.TrimSpace(r.Type))
		r.Severity = strings.ToLower(strings.TrimSpace(r.Severity))
		r.Action = strings.ToLower(strings.TrimSpace(r.Action))
		if r.Action == "" {
			r.Action = ActionNone
		}

		if r.ID == "" {
			return fmt.Errorf("rule[%d]: id is required", i)
		}
		if _, dup := seenIDs[r.ID]; dup {
			return fmt.Errorf("rule[%d]: duplicate rule id %q", i, r.ID)
		}
		seenIDs[r.ID] = struct{}{}

		if r.Name == "" {
			return fmt.Errorf("rule %q: name is required", r.ID)
		}
		if !isValidSeverity(r.Severity) {
			return fmt.Errorf("rule %q: invalid severity %q", r.ID, r.Severity)
		}
		if !isValidAction(r.Action) {
			return fmt.Errorf("rule %q: invalid action %q (expected alert, kill, or pause)", r.ID, r.Action)
		}

		if err := validateRuleMatch(r); err != nil {
			return err
		}
	}

	return nil
}

func validateRuleMatch(r *Rule) error {
	switch r.Type {
	case RuleTypeExec:
		if len(r.Match.Binaries) == 0 && len(r.Match.Comms) == 0 && len(r.Match.Prefixes) == 0 {
			return fmt.Errorf("rule %q: exec rule must specify at least one of binaries, comms, or prefixes", r.ID)
		}
		return nil

	case RuleTypeFile:
		if len(r.Match.Paths) == 0 && len(r.Match.PathPrefixes) == 0 && len(r.Match.Globs) == 0 {
			return fmt.Errorf("rule %q: file rule must specify at least one of paths, path_prefixes, or globs", r.ID)
		}
		for _, g := range r.Match.Globs {
			g = strings.TrimSpace(g)
			if g == "" {
				return fmt.Errorf("rule %q: empty glob pattern", r.ID)
			}
			if _, err := path.Match(g, ""); err != nil {
				return fmt.Errorf("rule %q: invalid glob pattern %q: %w", r.ID, g, err)
			}
		}
		return nil

	case RuleTypeNet:
		if len(r.Match.CIDRs) == 0 && len(r.Match.IPs) == 0 && len(r.Match.Ports) == 0 && len(r.Match.PortRanges) == 0 {
			return fmt.Errorf("rule %q: net rule must specify at least one of cidrs, ips, ports, or port_ranges", r.ID)
		}
		for _, c := range r.Match.CIDRs {
			if _, err := netip.ParsePrefix(strings.TrimSpace(c)); err != nil {
				return fmt.Errorf("rule %q: invalid CIDR %q: %w", r.ID, c, err)
			}
		}
		for _, ip := range r.Match.IPs {
			if _, err := netip.ParseAddr(strings.TrimSpace(ip)); err != nil {
				return fmt.Errorf("rule %q: invalid IP %q: %w", r.ID, ip, err)
			}
		}
		for _, port := range r.Match.Ports {
			if port < 1 || port > 65535 {
				return fmt.Errorf("rule %q: invalid port %d (must be 1..65535)", r.ID, port)
			}
		}
		for _, pr := range r.Match.PortRanges {
			if _, _, err := parsePortRange(pr); err != nil {
				return fmt.Errorf("rule %q: %w", r.ID, err)
			}
		}
		return nil

	default:
		return fmt.Errorf("rule %q: unsupported type %q", r.ID, r.Type)
	}
}

func parsePortRange(raw string) (uint16, uint16, error) {
	parts := strings.Split(strings.TrimSpace(raw), "-")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("invalid port range %q (expected start-end)", raw)
	}
	start, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil || start < 1 || start > 65535 {
		return 0, 0, fmt.Errorf("invalid port range start in %q", raw)
	}
	end, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil || end < 1 || end > 65535 || end < start {
		return 0, 0, fmt.Errorf("invalid port range end in %q", raw)
	}
	return uint16(start), uint16(end), nil
}

func isValidSeverity(s string) bool {
	switch s {
	case SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
		return true
	default:
		return false
	}
}

func isValidAction(a string) bool {
	switch a {
	case ActionNone, ActionKillProcess, ActionPauseContainer:
		return true
	default:
		return false
	}
}
