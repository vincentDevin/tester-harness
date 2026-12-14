package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"tester-harness/internal/beacontest"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/detection"
	"tester-harness/internal/mcp"
	"tester-harness/internal/opsecprofile"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/selfpack"
	"tester-harness/internal/toolapi"
)

// detectionRulesList browses the imported rules by technique, format, pack
// or a title substring. Rule titles and log sources are third-party text.
func (a *API) detectionRulesList(w http.ResponseWriter, r *http.Request) {
	if a.d.Packs == nil {
		writeErr(w, http.StatusServiceUnavailable, "detection packs need Postgres")
		return
	}
	q := r.URL.Query()
	f := pgdb.RuleFilter{Technique: q.Get("technique"), Format: q.Get("format"), Query: q.Get("query")}
	if id, err := strconv.ParseInt(q.Get("pack"), 10, 64); err == nil {
		f.PackID = id
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	rules, err := a.d.Packs.ListRules(ctx, f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": rules})
}

// detectionsSelfTable is the harness's own pack against every opsec posture,
// the postures in increasing strictness.
func (a *API) detectionsSelfTable(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"items": selfpack.PostureTable(), "postures": opsecprofile.Postures()})
}

// observationVerdicts is an observation with the verdicts recorded on it.
type observationVerdicts struct {
	pgdb.TechniqueObservation
	Verdicts []pgdb.DetectionResult `json:"verdicts"`
}

// engagementObservations lists an engagement's technique observations with
// their verdicts, newest first; pending counts those with none yet.
func (a *API) engagementObservations(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	if a.d.Observations == nil || a.d.Detections == nil {
		writeErr(w, http.StatusServiceUnavailable, "observations need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	obs, err := a.d.Observations.ListForEngagement(ctx, id, qInt(r, "limit", 500))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	results, err := a.d.Detections.ListForEngagement(ctx, id, 5000)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	byObs := map[int64][]pgdb.DetectionResult{}
	for _, res := range results {
		byObs[res.ObservationID] = append(byObs[res.ObservationID], res)
	}
	items := make([]observationVerdicts, 0, len(obs))
	pending := 0
	for _, o := range obs {
		v := byObs[o.ID]
		if v == nil {
			v, pending = []pgdb.DetectionResult{}, pending+1
		}
		items = append(items, observationVerdicts{TechniqueObservation: o, Verdicts: v})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "pending": pending})
}

// observationAdjudicate records an operator's manual verdict on an
// observation, through the same gated adjudicate tool an agent calls, so it
// is recorded, labelled manual and attributed to the operator.
func (a *API) observationAdjudicate(w http.ResponseWriter, r *http.Request) {
	id, okE := pathInt64(r, "id")
	oid, okO := pathInt64(r, "oid")
	if !okE || !okO {
		writeErr(w, http.StatusBadRequest, "invalid engagement or observation id")
		return
	}
	if a.d.Observations == nil || a.d.Engagements == nil || a.d.Server == nil {
		writeErr(w, http.StatusServiceUnavailable, "adjudication needs Postgres")
		return
	}
	var body struct {
		Detected  *bool  `json:"detected"`
		AlertRef  string `json:"alert_ref"`
		Severity  string `json:"severity"`
		Ambiguous bool   `json:"ambiguous"`
		By        string `json:"by"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil || body.Detected == nil {
		writeErr(w, http.StatusBadRequest, `expected JSON {"detected":true|false,"alert_ref":"...","by":"..."}`)
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	eng, err := a.d.Engagements.Get(ctx, id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "engagement not found")
		return
	}
	obs, err := a.d.Observations.Get(ctx, oid)
	if err != nil || obs.EngagementID != id {
		writeErr(w, http.StatusNotFound, "no such observation in this engagement")
		return
	}
	bound, err := sandbox.BindEngagement(ctx, eng.ID, eng.TargetIDString(), eng.Target, eng.Scope, eng.BindState())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	res, _, err := a.d.Server.CallToolAsOperator(bound, mcp.ToolAdjudicate, map[string]any{
		"observation_id": oid, "source": detection.SourceManual, "detected": *body.Detected,
		"alert_ref": body.AlertRef, "severity": body.Severity, "ambiguous": body.Ambiguous,
		"adjudicated_by": actorOr(body.By),
	})
	text := toolText(res)
	switch {
	case err != nil:
		writeErr(w, http.StatusInternalServerError, err.Error())
	case res.IsError:
		writeErr(w, http.StatusUnprocessableEntity, text)
	default:
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(text))
	}
}

// engagementSelfDetectability reports how detectable an engagement's own
// recorded activity was.
func (a *API) engagementSelfDetectability(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	if a.d.EvidenceEvents == nil || a.d.Packs == nil {
		writeErr(w, http.StatusServiceUnavailable, "self-detectability needs Postgres and recorded evidence")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	rep, err := a.d.EvidenceEvents.SelfDetectability(ctx, a.d.Packs, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

// beaconTechniques is the beacon-test catalogue.
func (a *API) beaconTechniques(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"items": beacontest.Catalog()})
}

// engagementBeaconTests lists an engagement's beacon tests and their status.
func (a *API) engagementBeaconTests(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	if a.d.Beacons == nil {
		writeErr(w, http.StatusServiceUnavailable, "beacon tests need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	tests, err := a.d.Beacons.List(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	items := make([]beaconTestView, 0, len(tests))
	for _, t := range tests {
		items = append(items, viewBeaconTest(t))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// beaconTestView is a beacon test as the console reads it.
type beaconTestView struct {
	ID          int64      `json:"id"`
	Box         string     `json:"box"`
	Target      string     `json:"target,omitempty"`
	TechniqueID string     `json:"technique_id"`
	ATTCK       string     `json:"attck_technique_id"`
	Marker      string     `json:"marker"`
	Status      string     `json:"status"`
	DeployedAt  *time.Time `json:"deployed_at,omitempty"`
	ExpiresAt   time.Time  `json:"expires_at"`
	ProvenAt    *time.Time `json:"proven_at,omitempty"`
	TornDownAt  *time.Time `json:"torn_down_at,omitempty"`
	Note        string     `json:"note,omitempty"`
}

func viewBeaconTest(t pgdb.PersistenceTest) beaconTestView {
	return beaconTestView{ID: t.ID, Box: t.Box, Target: t.Target, TechniqueID: t.TechniqueID, ATTCK: t.ATTCK, Marker: t.Marker,
		Status: t.Status, DeployedAt: t.DeployedAt, ExpiresAt: t.ExpiresAt, ProvenAt: t.ProvenAt, TornDownAt: t.TornDownAt, Note: t.Note}
}

// beaconTestTeardown removes a beacon test's artifact now and verifies it.
func (a *API) beaconTestTeardown(w http.ResponseWriter, r *http.Request) {
	id, okE := pathInt64(r, "id")
	tid, okT := pathInt64(r, "tid")
	if !okE || !okT {
		writeErr(w, http.StatusBadRequest, "invalid engagement or test id")
		return
	}
	if a.d.Beacons == nil {
		writeErr(w, http.StatusServiceUnavailable, "beacon tests need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	row, err := a.d.Beacons.ProveAndTeardown(ctx, tid, id)
	switch {
	case errors.Is(err, beacontest.ErrNotOwned):
		writeErr(w, http.StatusNotFound, "no such beacon test in this engagement")
	case err != nil:
		writeErr(w, http.StatusBadGateway, "teardown reported a problem; check the box: "+err.Error())
	default:
		writeJSON(w, http.StatusOK, viewBeaconTest(row))
	}
}

func toolText(res *toolapi.ToolResult) string {
	if res == nil {
		return ""
	}
	var b strings.Builder
	for _, c := range res.Content {
		b.WriteString(c.Text)
	}
	return b.String()
}
