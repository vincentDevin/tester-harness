package alerting

import (
	"context"
	"regexp"
	"slices"
	"testing"
)

// The column accepts exactly the formats the dispatcher implements.
func TestFormatConstraintMatchesRegistry(t *testing.T) {
	t.Parallel()
	pool, _ := newWebhookStore(t)
	var def string
	if err := pool.QueryRow(context.Background(),
		`SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'alert_webhooks_format_check'`).Scan(&def); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range regexp.MustCompile(`'([^']*)'`).FindAllStringSubmatch(def, -1) {
		got = append(got, m[1])
	}
	slices.Sort(got)
	want := slices.Clone(Formats)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("constraint allows %v, registry has %v (%s)", got, want, def)
	}
}
