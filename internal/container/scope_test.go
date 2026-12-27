package container

import "testing"

func TestScopeFilterMatches(t *testing.T) {
	tests := []struct {
		name      string
		filter    ScopeFilter
		cname     string
		image     string
		wantMatch bool
	}{
		{
			name:      "empty filter matches all",
			filter:    ScopeFilter{},
			cname:     "web-1",
			image:     "nginx:1.27",
			wantMatch: true,
		},
		{
			name: "exclude overrides include",
			filter: ScopeFilter{
				IncludeContainers: []string{"web-*"},
				ExcludeContainers: []string{"web-canary"},
			},
			cname:     "/web-canary",
			image:     "nginx:1.27",
			wantMatch: false,
		},
		{
			name: "include container glob matches",
			filter: ScopeFilter{
				IncludeContainers: []string{"web-*"},
			},
			cname:     "web-prod",
			image:     "nginx:1.27",
			wantMatch: true,
		},
		{
			name: "include image glob rejects non-matching",
			filter: ScopeFilter{
				IncludeImages: []string{"nginx:*", "alpine:3.20"},
			},
			cname:     "worker-1",
			image:     "redis:7",
			wantMatch: false,
		},
		{
			name: "include image glob matches",
			filter: ScopeFilter{
				IncludeImages: []string{"nginx:*", "alpine:3.20"},
			},
			cname:     "worker-1",
			image:     "alpine:3.20",
			wantMatch: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.filter.Matches(tc.cname, tc.image); got != tc.wantMatch {
				t.Fatalf("Matches(%q, %q) = %v, want %v", tc.cname, tc.image, got, tc.wantMatch)
			}
		})
	}
}
