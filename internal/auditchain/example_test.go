package auditchain_test

import (
	"fmt"
	"slices"
	"time"

	"tester-harness/internal/auditchain"
)

func ExampleVerify() {
	first := auditchain.Row{ID: 1, EventType: "tool_call", Source: "agent", Payload: "{}", CreatedAt: time.Unix(0, 0).UTC()}
	e1 := auditchain.Entry{Version: auditchain.V1, RowID: 1, Row: &first, Hash: auditchain.HashV1(first, "")}
	second := first
	second.ID = 2
	e2 := auditchain.Entry{Version: auditchain.V1, RowID: 2, Row: &second, PrevHash: e1.Hash, Hash: auditchain.HashV1(second, e1.Hash)}

	res := auditchain.Verify(slices.Values([]auditchain.Entry{e1, e2}))
	fmt.Println(res.Intact, res.Checked, res.FirstID, res.LastID)
	// Output:
	// true 2 1 2
}
