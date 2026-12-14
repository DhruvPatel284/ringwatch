package policy

import (
	"net/netip"
	"testing"

	"github.com/DhruvPatel284/ringwatch/internal/container"
)

func BenchmarkEngineEvaluateExec(b *testing.B) {
	pf, err := ParsePolicy([]byte(samplePolicyYAML))
	if err != nil {
		b.Fatal(err)
	}
	eng, err := NewEngine(pf)
	if err != nil {
		b.Fatal(err)
	}

	in := EventInput{
		EventType: RuleTypeExec,
		PID:       1234,
		PPID:      1,
		Comm:      "sh",
		Filename:  "/bin/sh",
		Container: &container.ContainerInfo{ID: "cid-1", Name: "web", Image: "nginx:1.27", CgroupID: 10},
	}

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		_ = eng.Evaluate(in)
	}
}

func BenchmarkEngineEvaluateNetCIDR(b *testing.B) {
	pf, err := ParsePolicy([]byte(samplePolicyYAML))
	if err != nil {
		b.Fatal(err)
	}
	eng, err := NewEngine(pf)
	if err != nil {
		b.Fatal(err)
	}

	in := EventInput{
		EventType: RuleTypeNet,
		PID:       5678,
		Comm:      "nc",
		DstIP:     netip.MustParseAddr("10.20.1.5"),
		DstPort:   4444,
	}

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		_ = eng.Evaluate(in)
	}
}
