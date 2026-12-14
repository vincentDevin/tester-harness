package httpapi

import (
	"net/http"
	"sort"
	"strings"
	"time"

	"tester-harness/internal/opsecprofile"
	"tester-harness/internal/vantage"
)

// VantageSurface is one network vantage of an engagement as the console shows
// it: the derived footprint/pacing profile, the operator egress chain, and the
// captured material bound to it. It never carries a captured value.
type VantageSurface struct {
	Vantage        string                      `json:"vantage"`
	Profile        opsecprofile.VantageProfile `json:"profile"`
	EgressChain    string                      `json:"egress_chain,omitempty"`
	Credentials    int                         `json:"credentials"`
	Sessions       int                         `json:"sessions"`
	CapabilityURLs int                         `json:"capability_urls"`
	Artifacts      int                         `json:"artifacts"`
	LastUsedAt     *time.Time                  `json:"last_used_at,omitempty"`
	Captured       []vantage.Artifact          `json:"captured"`
}

// engagementVantages lists each vantage of the engagement with the footprint,
// pacing and egress chain it uses, and the credentials and sessions bound to
// it. Captured values never appear: only their metadata.
func (a *API) engagementVantages(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	if a.d.Engagements != nil {
		if _, err := a.d.Engagements.Get(ctx, id); err != nil {
			writeLookupErr(w, err, "engagement not found")
			return
		}
	}
	var captured []vantage.Artifact
	if a.d.VantageArtifacts != nil {
		var err error
		captured, err = a.d.VantageArtifacts.ListForEngagement(ctx, id, "", 500)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "list captured vantage artifacts: "+err.Error())
			return
		}
	}
	byVantage := map[string][]vantage.Artifact{}
	names := map[string]bool{}
	for _, name := range a.d.VantageNames {
		if v := strings.TrimSpace(name); v != "" {
			names[v] = true
		}
	}
	for _, art := range captured {
		byVantage[art.Vantage] = append(byVantage[art.Vantage], art)
		names[art.Vantage] = true
	}
	if len(names) == 0 {
		names["default"] = true
	}
	sorted := make([]string, 0, len(names))
	for name := range names {
		sorted = append(sorted, name)
	}
	sort.Strings(sorted)

	items := make([]VantageSurface, 0, len(sorted))
	for _, name := range sorted {
		surface := VantageSurface{
			Vantage:     name,
			Profile:     opsecprofile.NewVantageProfile([]byte(a.d.FootprintSeed), id, name),
			EgressChain: a.d.EgressChain,
			Captured:    byVantage[name],
		}
		if surface.Captured == nil {
			surface.Captured = []vantage.Artifact{}
		}
		for _, art := range surface.Captured {
			switch art.Kind {
			case vantage.KindCredential:
				surface.Credentials++
			case vantage.KindSession:
				surface.Sessions++
			case vantage.KindCapabilityURL:
				surface.CapabilityURLs++
			default:
				surface.Artifacts++
			}
			if art.LastUsedAt != nil && (surface.LastUsedAt == nil || art.LastUsedAt.After(*surface.LastUsedAt)) {
				surface.LastUsedAt = art.LastUsedAt
			}
		}
		items = append(items, surface)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// engagementCreatedArtifacts lists the engagement's created-artifact ledger:
// what was created, how to remove it, and whether teardown is verified.
func (a *API) engagementCreatedArtifacts(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	if a.d.CreatedArtifacts == nil {
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		return
	}
	items, err := a.d.CreatedArtifacts.ListByEngagement(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list created artifacts: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// engagementCapturedSecrets lists the engagement's captured-secret metadata:
// kind, label, status and destruction, never a value.
func (a *API) engagementCapturedSecrets(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	if a.d.Secrets == nil {
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		return
	}
	items, err := a.d.Secrets.ListForEngagement(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list captured secrets: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}
