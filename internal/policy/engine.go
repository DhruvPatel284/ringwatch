package policy

import (
	"fmt"
	"time"

	"github.com/DhruvPatel284/ringwatch/internal/alert"
)

// Engine holds pre-compiled policy matchers indexed by event type.
type Engine struct {
	execRules []compiledExecRule
	fileRules []compiledFileRule
	netRules  []compiledNetRule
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
		case RuleTypeFile:
			eng.fileRules = append(eng.fileRules, compileFileRule(r))
		case RuleTypeNet:
			nr, err := compileNetRule(r)
			if err != nil {
				return nil, fmt.Errorf("compile net rule %q: %w", r.ID, err)
			}
			eng.netRules = append(eng.netRules, nr)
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

// RuleCount returns the total number of active compiled rules across all types.
func (e *Engine) RuleCount() int {
	return len(e.execRules) + len(e.fileRules) + len(e.netRules)
}

// EvaluateExec evaluates a Phase 1 ExecInput against compiled exec rules.
func (e *Engine) EvaluateExec(in ExecInput) []alert.Alert {
	return e.Evaluate(EventInput{
		Timestamp: in.Timestamp,
		EventType: RuleTypeExec,
		CgroupID:  in.CgroupID,
		PID:       in.PID,
		PPID:      in.PPID,
		UID:       in.UID,
		Comm:      in.Comm,
		Filename:  in.Filename,
		Container: in.Container,
	})
}

// Evaluate evaluates an EventInput against pre-compiled rules for its EventType.
func (e *Engine) Evaluate(in EventInput) []alert.Alert {
	ts := in.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	var matched []alert.Alert
	switch in.EventType {
	case RuleTypeExec:
		for i := range e.execRules {
			if e.execRules[i].matches(in) {
				matched = append(matched, buildAlert(e.execRules[i].rule, ts, in))
			}
		}
	case RuleTypeFile:
		for i := range e.fileRules {
			if e.fileRules[i].matches(in) {
				matched = append(matched, buildAlert(e.fileRules[i].rule, ts, in))
			}
		}
	case RuleTypeNet:
		for i := range e.netRules {
			if e.netRules[i].matches(in) {
				matched = append(matched, buildAlert(e.netRules[i].rule, ts, in))
			}
		}
	}
	return matched
}

func buildAlert(rule Rule, ts time.Time, in EventInput) alert.Alert {
	var cmeta *alert.ContainerMetadata
	if in.Container != nil {
		cmeta = &alert.ContainerMetadata{
			ID:       in.Container.ID,
			Name:     in.Container.Name,
			Image:    in.Container.Image,
			CgroupID: in.Container.CgroupID,
		}
	}

	a := alert.Alert{
		Timestamp:   ts,
		RuleID:      rule.ID,
		RuleName:    rule.Name,
		Severity:    rule.Severity,
		Description: rule.Description,
		EventType:   in.EventType,
		Action:      rule.Action,
		Process: alert.ProcessInfo{
			PID:            in.PID,
			PPID:           in.PPID,
			UID:            in.UID,
			Comm:           in.Comm,
			Filename:       in.Filename,
			ParentComm:     in.ParentComm,
			ParentFilename: in.ParentFilename,
		},
		Container: cmeta,
	}

	switch in.EventType {
	case RuleTypeFile:
		a.File = &alert.FileInfo{
			Path:  in.Filename,
			Flags: in.Flags,
		}
	case RuleTypeNet:
		dstIP := ""
		if in.DstIP.IsValid() {
			dstIP = in.DstIP.Unmap().String()
		}
		a.Network = &alert.NetworkInfo{
			DstIP:    dstIP,
			DstPort:  in.DstPort,
			Protocol: in.Protocol,
		}
	}

	return a
}
