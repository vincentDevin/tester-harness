package postgres

import (
	"context"
	"sort"
	"strconv"
	"testing"
)

func TestTargetRefsResolveEveryKind(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := newTestPool(t)
	engs := NewEngagements(pool)
	engs.SetTargets(NewTargets(pool))
	a, err := engs.Start(ctx, Engagement{Name: "a", Target: "a.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	a2, err := engs.Start(ctx, Engagement{Name: "a-retest", Target: "a.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	b, err := engs.Start(ctx, Engagement{Name: "b", Target: "b.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	tA, tB := a.TargetIDString(), b.TargetIDString()
	if tA == "" || tA != a2.TargetIDString() || tA == tB {
		t.Fatalf("fixture targets: a=%q a2=%q b=%q", tA, a2.TargetIDString(), tB)
	}

	var jobA, jobNone, objA, objShared, findB, findNone, attB, obsB int64
	scan := func(q string, dst *int64, args ...any) {
		t.Helper()
		if err := pool.QueryRow(ctx, q, args...).Scan(dst); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	scan(`INSERT INTO harness.scheduled_jobs (name, kind, spec, cron, engagement_id) VALUES ('j','discovery','{}','@every 1h',$1) RETURNING id`, &jobA, a.ID)
	scan(`INSERT INTO harness.scheduled_jobs (name, kind, spec, cron) VALUES ('j','trigger','{}','@every 1h') RETURNING id`, &jobNone)
	scan(`INSERT INTO harness.objectives (title, phase, engagement_id) VALUES ('o','recon',$1) RETURNING id`, &objA, a.ID)
	scan(`INSERT INTO harness.objectives (title, phase) VALUES ('shared','recon') RETURNING id`, &objShared)
	scan(`INSERT INTO harness.vulnerabilities (fingerprint, title, severity, engagement_id, target_id) VALUES ('fp-b','f','high',$1,$2::uuid) RETURNING id`, &findB, b.ID, tB)
	scan(`INSERT INTO harness.vulnerabilities (fingerprint, title, severity, target_id) VALUES ('fp-none','f','low',$1::uuid) RETURNING id`, &findNone, tA)
	scan(`INSERT INTO harness.exploit_attempts (engagement_id, target_asset, technique, mode, outcome) VALUES ($1,'b.example.com','t','dry_run','planned') RETURNING id`, &attB, b.ID)
	scan(`INSERT INTO harness.technique_observations (engagement_id, kind, ref_id, attck_technique_id, started_at) VALUES ($1,'beacon_test',1,'T1053.003',now()) RETURNING id`, &obsB, b.ID)

	refs := NewTargetRefs(pool)
	itoa := func(v int64) string { return strconv.FormatInt(v, 10) }
	cases := []struct {
		kind, ref string
		want      []string
	}{
		{"engagement", itoa(a.ID), []string{tA}},
		{"engagement", itoa(b.ID), []string{tB}},
		{"engagement", "999999", nil},
		{"job", itoa(jobA), []string{tA}},
		{"job", itoa(jobNone), []string{""}},
		{"objective", itoa(objA), []string{tA}},
		{"objective", itoa(objShared), nil},
		{"finding", itoa(findB), []string{tB}},
		{"finding", itoa(findNone), []string{""}},
		{"attempt", itoa(attB), []string{tB}},
		{"observation", itoa(obsB), []string{tB}},
		{"observation", "999999", nil},
		{"target", "a.example.com", []string{tA}},
		{"target", "nobody.example.com", nil},
	}
	for _, c := range cases {
		got, err := refs.TargetIDs(ctx, c.kind, c.ref)
		if err != nil {
			t.Errorf("%s %s: %v", c.kind, c.ref, err)
			continue
		}
		sort.Strings(got)
		if len(got) != len(c.want) || (len(got) > 0 && got[0] != c.want[0]) {
			t.Errorf("%s %s = %q, want %q", c.kind, c.ref, got, c.want)
		}
	}
	if _, err := refs.TargetIDs(ctx, "engagement", "not-a-number"); err == nil {
		t.Error("a non-integer id must be an error, not a silent miss")
	}
	if _, err := refs.TargetIDs(ctx, "bogus", "1"); err == nil {
		t.Error("an unknown kind must be an error")
	}
}
