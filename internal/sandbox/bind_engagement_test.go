package sandbox

import (
	"context"
	"testing"
)

func TestBindEngagement(t *testing.T) {
	cases := []struct {
		name      string
		raw       string
		wantErr   bool
		wantHosts int
	}{
		{"scoped", `{"hostnames":["app.example.com"],"cidrs":["198.51.100.0/24"]}`, false, 1},
		{"null scope", `null`, false, 0},
		{"empty scope", ``, false, 0},
		{"malformed", `{"hostnames":`, true, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, err := BindEngagement(context.Background(), 42, "tid", "app.example.com", []byte(tc.raw), EngagementState{})
			if tc.wantErr {
				if err == nil {
					t.Fatal("want error for malformed scope")
				}
				if BinderFromContext(ctx) != nil {
					t.Fatal("a failed bind must not leave a binder on the context")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			sc, engID := ScopeFromContext(ctx)
			if engID != 42 {
				t.Errorf("engagement = %d, want 42", engID)
			}
			if len(sc.Hostnames) != tc.wantHosts {
				t.Errorf("hostnames = %v", sc.Hostnames)
			}
			if id, tid, tgt := AttributionFromContext(ctx); id != 42 || tid != "tid" || tgt != "app.example.com" {
				t.Errorf("attribution = %d %q %q", id, tid, tgt)
			}
		})
	}
}
