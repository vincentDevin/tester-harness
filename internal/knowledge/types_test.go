package knowledge

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestKnowledgeItemMarshalJSON(t *testing.T) {
	t.Parallel()
	ts := time.Date(2022, 3, 4, 5, 6, 7, 0, time.UTC)
	b, err := json.Marshal(&KnowledgeItem{ID: "1", Title: "t", CreatedAt: ts, UpdatedAt: ts})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"createdAt":"`+ts.Format(time.RFC3339)+`"`) {
		t.Errorf("KnowledgeItem createdAt not RFC3339: %s", b)
	}
	// Zero times render as empty strings.
	b2, _ := json.Marshal(&KnowledgeItem{ID: "1"})
	if !strings.Contains(string(b2), `"createdAt":""`) || !strings.Contains(string(b2), `"updatedAt":""`) || !strings.Contains(string(b2), `"fetchedAt":""`) {
		t.Errorf("zero times should render as empty strings: %s", b2)
	}
	// A fetched item carries its source and fetch time in RFC3339.
	b3, _ := json.Marshal(&KnowledgeItem{ID: "1", SourceURL: "https://example.test/a", FetchedAt: ts})
	if !strings.Contains(string(b3), `"fetchedAt":"`+ts.Format(time.RFC3339)+`"`) || !strings.Contains(string(b3), `"sourceUrl":"https://example.test/a"`) {
		t.Errorf("fetched provenance not rendered: %s", b3)
	}
}
