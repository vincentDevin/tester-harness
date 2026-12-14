package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/execgate"
	"tester-harness/internal/intercept"
)

// interceptRuleRequest is the body for creating or replacing a rule. Omitted
// enabled means true and omitted priority means 100, so a rule never lands
// ahead of the built-in denies by accident.
type interceptRuleRequest struct {
	Name         string `json:"name"`
	Enabled      *bool  `json:"enabled"`
	Priority     *int   `json:"priority"`
	EngagementID *int64 `json:"engagement_id"`
	MatchType    string `json:"match_type"`
	Pattern      string `json:"pattern"`
	Action       string `json:"action"`
	Reason       string `json:"reason"`
}

const defaultRulePriority = 100

func (r interceptRuleRequest) rule() intercept.Rule {
	out := intercept.Rule{
		Name:         strings.TrimSpace(r.Name),
		Enabled:      r.Enabled == nil || *r.Enabled,
		Priority:     defaultRulePriority,
		EngagementID: r.EngagementID,
		MatchType:    intercept.MatchType(r.MatchType),
		Pattern:      r.Pattern,
		Action:       intercept.Action(r.Action),
		Reason:       strings.TrimSpace(r.Reason),
		CreatedBy:    "operator",
	}
	if r.Priority != nil {
		out.Priority = *r.Priority
	}
	return out
}

func (a *API) interceptFallback() string {
	if a.d.InterceptStrict {
		return "ask"
	}
	return "high-risk"
}

// interceptRulesList returns every rule in evaluation order, with the
// fallback in force for commands no rule decides.
func (a *API) interceptRulesList(w http.ResponseWriter, r *http.Request) {
	resp := map[string]any{"items": []intercept.Rule{}, "fallback": a.interceptFallback(), "enforced": a.d.InterceptRules != nil}
	if a.d.InterceptRules == nil {
		writeJSON(w, http.StatusOK, resp)
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	rules, err := a.d.InterceptRules.List(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp["items"] = rules
	writeJSON(w, http.StatusOK, resp)
}

func (a *API) interceptRulesCreate(w http.ResponseWriter, r *http.Request) {
	var req interceptRuleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if a.d.InterceptRules == nil {
		writeErr(w, http.StatusServiceUnavailable, "intercept rules need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	rule, err := a.d.InterceptRules.Create(ctx, req.rule())
	if err != nil {
		writeRuleErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, rule)
}

func (a *API) interceptRulesUpdate(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid rule id")
		return
	}
	var req interceptRuleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if a.d.InterceptRules == nil {
		writeErr(w, http.StatusServiceUnavailable, "intercept rules need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	rule, err := a.d.InterceptRules.Update(ctx, id, req.rule())
	if err != nil {
		writeRuleErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rule)
}

func (a *API) interceptRulesDelete(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid rule id")
		return
	}
	if a.d.InterceptRules == nil {
		writeErr(w, http.StatusServiceUnavailable, "intercept rules need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	if err := a.d.InterceptRules.Delete(ctx, id); err != nil {
		writeRuleErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

// interceptTestRequest is a call to preview: a command line (judged as the
// given shell tool, exec by default) or a registered tool and its arguments.
type interceptTestRequest struct {
	Tool         string   `json:"tool"`
	Args         []string `json:"args"`
	Line         string   `json:"line"`
	EngagementID int64    `json:"engagement_id"`
}

const maxTestLine = 16 << 10

// interceptRulesTest reports what the rules decide for a call, with the
// engagement's rules when one is given. Scope, time window, rate limits and
// the engagement's approval clauses are separate checks the gate also runs.
func (a *API) interceptRulesTest(w http.ResponseWriter, r *http.Request) {
	var req interceptTestRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	req.Tool, req.Line = strings.TrimSpace(req.Tool), strings.TrimSpace(req.Line)
	switch {
	case req.Line == "" && req.Tool == "":
		writeErr(w, http.StatusBadRequest, "give a command line or a tool")
		return
	case len(req.Line) > maxTestLine:
		writeErr(w, http.StatusBadRequest, "command line is too long")
		return
	case req.Line != "" && req.Tool == "":
		req.Tool = "exec"
	}
	if a.d.InterceptRules == nil {
		writeErr(w, http.StatusServiceUnavailable, "intercept rules need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	rules, err := a.d.InterceptRules.Active(ctx, req.EngagementID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	call := intercept.Call{Tool: req.Tool, Args: req.Args, Line: req.Line}
	v, err := intercept.Evaluate(rules, call, execgate.InterceptOptions(a.d.InterceptStrict))
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"action": intercept.Deny, "reason": err.Error(), "decided": false, "error": true})
		return
	}
	resp := map[string]any{"action": v.Action, "reason": v.Reason, "decided": v.Decided, "fallback": a.interceptFallback()}
	if v.Rule != nil {
		resp["rule"] = map[string]any{"id": v.Rule.ID, "name": v.Rule.Name}
	}
	writeJSON(w, http.StatusOK, resp)
}

func writeRuleErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, intercept.ErrInvalid):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, pgdb.ErrNotFound):
		writeErr(w, http.StatusNotFound, "rule not found")
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}
