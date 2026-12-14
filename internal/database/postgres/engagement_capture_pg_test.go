package postgres

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// The evidence clause of the RoE in force reaches the state sessions bind
// with; a draft that asks for capture does not.
func TestEngagementBindStateCarriesHTTPCapture(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newSignoffFixture(t, "bind-capture")
	capturing := strings.Replace(signableRoE, `"opsec":"stealth",`, `"opsec":"stealth","evidence":{"http_capture":true},`, 1)
	if _, err := f.roes.SaveDraft(ctx, f.eng.ID, json.RawMessage(capturing), "", "agent"); err != nil {
		t.Fatal(err)
	}
	if e, err := f.engs.Get(ctx, f.eng.ID); err != nil || e.BindState().RoE.HTTPCapture {
		t.Fatalf("an unsigned draft turned capture on: %+v, %v", e.BindState().RoE, err)
	}
	if _, err := f.submit(mustSign(t, f.priv, f.prepare(t).Statement)); err != nil {
		t.Fatal(err)
	}
	e, err := f.engs.Get(ctx, f.eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ref := e.BindState().RoE; !ref.HTTPCapture || ref.RoEID == 0 {
		t.Errorf("signed with capture: %+v", ref)
	}
	list, _, err := f.engs.List(ctx, "", "", nil, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range list {
		if l.ID == e.ID && !l.BindState().RoE.HTTPCapture {
			t.Error("a listed engagement lost its capture clause")
		}
	}
}
