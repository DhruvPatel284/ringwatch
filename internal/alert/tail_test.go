package alert

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestTailReaderFiltering(t *testing.T) {
	input := strings.Join([]string{
		`{"rule_id":"r-low","severity":"low","process":{"pid":10,"comm":"ls"},"container":{"id":"c1","name":"web-1"}}`,
		`{"rule_id":"r-high","severity":"high","process":{"pid":20,"comm":"sh","filename":"/bin/sh"},"container":{"id":"c2","name":"api-1"}}`,
		`{"rule_id":"r-crit","severity":"critical","process":{"pid":30,"comm":"curl"},"container":{"id":"c3","name":"web-2"}}`,
		`not-valid-json`,
	}, "\n")

	var out bytes.Buffer
	err := TailReader(context.Background(), strings.NewReader(input), &out, TailFilter{
		MinSeverity: "high",
		Container:   "api",
	})
	if err != nil {
		t.Fatalf("TailReader error = %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "r-high") || strings.Contains(got, "r-low") || strings.Contains(got, "r-crit") {
		t.Fatalf("unexpected TailReader output:\n%s", got)
	}
}
