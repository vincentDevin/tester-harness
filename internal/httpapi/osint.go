package httpapi

import (
	"net/http"
	"time"

	"tester-harness/internal/osint"
)

const researchAPIAssetCap = 500

// engagementOSINTAssets lists an engagement's OSINT assets (subdomains, URLs, …),
// optionally filtered by ?kind=.
func (a *API) engagementOSINTAssets(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	if a.d.OSINTAssets == nil {
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	items, err := a.d.OSINTAssets.ListByEngagement(ctx, id, r.URL.Query().Get("kind"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// engagementResearch renders an engagement's research document. JSON by default
// (asset counts + notes + a capped asset sample); ?format=markdown returns the
// rendered document; ?topic= filters to one topic.
func (a *API) engagementResearch(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	if a.d.Research == nil || a.d.OSINTAssets == nil {
		writeJSON(w, http.StatusOK, map[string]any{"engagement_id": id, "asset_counts": map[string]int{}, "assets": []any{}, "notes": []any{}})
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()

	topic := r.URL.Query().Get("topic")
	notes, err := a.d.Research.List(ctx, id, topic)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	counts, err := a.d.OSINTAssets.CountsByKind(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	assets, err := a.d.OSINTAssets.ListByEngagement(ctx, id, "")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(assets) > researchAPIAssetCap {
		assets = assets[:researchAPIAssetCap]
	}

	if r.URL.Query().Get("format") == "markdown" {
		doc := osint.ResearchDoc{
			EngagementID: id,
			Topic:        topic,
			AssetCounts:  counts,
			Assets:       assets,
			Notes:        notes,
			GeneratedAt:  time.Now(),
		}
		if a.d.Engagements != nil {
			if eng, err := a.d.Engagements.Get(ctx, id); err == nil {
				doc.Name = eng.Name
				doc.Target = eng.Target
			}
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(osint.RenderResearchMarkdown(doc)))
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"engagement_id": id,
		"asset_counts":  counts,
		"assets":        assets,
		"notes":         notes,
	})
}
