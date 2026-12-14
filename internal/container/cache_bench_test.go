package container

import (
	"fmt"
	"testing"
)

func BenchmarkCacheLookupByCgroup(b *testing.B) {
	c := NewCache()
	for i := range 1000 {
		c.Upsert(ContainerInfo{
			ID:       fmt.Sprintf("cid-%d", i),
			Name:     fmt.Sprintf("svc-%d", i),
			Image:    "nginx:1.27",
			CgroupID: uint64(i + 1),
			Labels:   map[string]string{"env": "prod"},
		})
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		var idx uint64
		for pb.Next() {
			idx++
			_, _ = c.LookupByCgroup((idx % 1000) + 1)
		}
	})
}
