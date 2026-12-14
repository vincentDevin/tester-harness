package httpapi

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	pgdb "tester-harness/internal/database/postgres"
)

func TestAttachRefusesAnAuthorizationTheScopeReachesOutside(t *testing.T) {
	t.Parallel()
	f := newAuthzFixture(t)
	fields := letterFields("alice")
	fields["scope"] = apiScope
	auth := decodeView(t, f.upload(t, "%PDF scoped", fields))
	eng, err := f.eng.Start(f.ctx, pgdb.Engagement{Name: "outside", Target: "app.other.test",
		Scope: []byte(`{"hostnames":["app.other.test"]}`), Status: pgdb.EngagementInProgress})
	if err != nil {
		t.Fatal(err)
	}
	rec := f.put(fmt.Sprintf("/api/engagements/%d/authorization", eng.ID), fmt.Sprintf(`{"authorization_id":%d}`, auth.ID))
	if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "app.other.test is outside") {
		t.Errorf("attach = %d %s, want 422 naming the entry", rec.Code, rec.Body)
	}
}
