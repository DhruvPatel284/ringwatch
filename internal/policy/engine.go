package policy

import (
	"fmt"
	"time"

	"github.com/DhruvPatel284/ringwatch/internal/alert"
)

// Engine holds pre-compiled policy matchers indexed by event type.
type Engine struct {
	execRules []compiledExecRule
}

// NewEngine validates pf and compiles all enabled rules into fast in-memory matchers.
func NewEngine(pf *PolicyFile) (*Engine, error) {
	if err := pf.Validate(); err != nil {
		return nil, err
	}

	eng := &Engine{}
	for _, r := range pf.Rules {
		if !r.IsEnabled() {
			continue
		}
		switch r.Type {
		case RuleTypeExec:
			eng.execRules = append(eng.execRules, compileExecRule(r))
		default:
			return nil, fmt.Errorf("unsupported rule type %q", r.Type)
		}
	}
	return eng, nil
}

// LoadEngineFromFile reads, validates, and compiles a YAML policy file.
func LoadEngineFromFile(path string) (*Engine, error) {
	pf, err := LoadPolicyFile(path)
	if err != nil {
		return nil, err
	}
	return NewEngine(pf)
}

// RuleCount returns the number of active compiled exec rules.
func (e *Engine) RuleCount() int {
	return len(e.execRules)
}

// EvaluateExec evaluates an exec event against all compiled exec rules and
// returns an Alert for each match, enriched with container metadata if present.
func (e *Engine) EvaluateExec(in ExecInput) []alert.Alert {
	if len(e.execRules) == 0 {
		return nil
	}

	ts := in.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	var matched []alert.Alert
	for i := range e.execRules {
		cr := &e.execRules[i]
		if !cr.matches(in) {
			continue
		}

		var cmeta *alert.ContainerMetadata
		if in.Container != nil {
			cmeta = &alert.ContainerMetadata{
				ID:       in.Container.ID,
				Name:     in.Container.Name,
				Image:    in.Container.Image,
				CgroupID: in.Container.CgroupID,
			}
		}

		matched = append(matched, alert.Alert{
			Timestamp:   ts,
			RuleID:      cr.rule.ID,
			RuleName:    cr.rule.Name,
			Severity:    cr.rule.Severity,
			Description: cr.rule.Description,
			EventType:   RuleTypeExec,
			Process: alert.ProcessInfo{
				PID:      in.PID,
				PPID:     in.PPID,
				UID:      in.UID,
				Comm:     in.Comm,
				Filename: in.Filename,
			},
			Container: cmeta,
		})
	}
	return matched
}
