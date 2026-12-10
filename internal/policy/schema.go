package policy

import (
	"fmt"
	"os"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	// RuleTypeExec identifies process execution rules (Phase 1).
	RuleTypeExec = "exec"

	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"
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

// MatchSpec defines Phase 1 exec matching criteria.
type MatchSpec struct {
	Binaries   []string        `yaml:"binaries"`
	Comms      []string        `yaml:"comms"`
	Prefixes   []string        `yaml:"prefixes"`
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
		if r.Type != RuleTypeExec {
			return fmt.Errorf("rule %q: unsupported type %q", r.ID, r.Type)
		}
		if !isValidSeverity(r.Severity) {
			return fmt.Errorf("rule %q: invalid severity %q", r.ID, r.Severity)
		}
		if len(r.Match.Binaries) == 0 && len(r.Match.Comms) == 0 && len(r.Match.Prefixes) == 0 {
			return fmt.Errorf("rule %q: must specify at least one of binaries, comms, or prefixes", r.ID)
		}
	}

	return nil
}

func isValidSeverity(s string) bool {
	switch s {
	case SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
		return true
	default:
		return false
	}
}
