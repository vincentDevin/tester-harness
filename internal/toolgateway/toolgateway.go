// Package toolgateway exposes the harness tool layer over non-MCP protocols so
// that any HTTP client / LLM harness, on any OS, can drive it and bring its own
// tooling. It is a thin protocol translation and nothing more: every call goes
// through mcp.Server.CallToolFromGateway — the SAME gated path the MCP wire uses
// — so the per-role tool-ACL, the governor, scope, approval, redaction and
// recording all apply. An adapter authenticates (via the shared inbound-auth
// adapter, which binds the th_ key's role ACL + opsec posture onto the request
// context), maps the foreign request to (toolName, args), calls the gated path,
// and maps the result back. It never re-implements dispatch or skips a gate.
package toolgateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

// engagementLookup is the part of the engagements store the gateway needs.
type engagementLookup interface {
	Get(ctx context.Context, id int64) (pgdb.Engagement, error)
}

// Gateway serves the REST / OpenAPI / OpenAI-compatible tool surfaces.
type Gateway struct {
	server      *mcp.Server
	engagements engagementLookup
	// approval holds a credential's switch to an engagement on another target.
	approval execgate.OperatorApproval
	logger   *zap.Logger
}

func New(server *mcp.Server, engagements *pgdb.Engagements, approvals *pgdb.Approvals, logger *zap.Logger) *Gateway {
	if logger == nil {
		logger = zap.NewNop()
	}
	g := &Gateway{server: server, approval: execgate.NewOperatorApproval(approvals), logger: logger}
	if engagements != nil {
		g.engagements = engagements
	}
	return g
}

// Handler returns the /tools/v1/* router. Mount it behind the inbound-auth
// adapter so the caller's role ACL + posture are bound onto the request context.
func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /tools/v1/tools", g.listTools)
	mux.HandleFunc("POST /tools/v1/call", g.callGeneric)
	mux.HandleFunc("POST /tools/v1/tool/{name}", g.callNamed)
	mux.HandleFunc("GET /tools/v1/openapi.json", g.openapi)
	mux.HandleFunc("GET /tools/v1/openai.json", g.openaiTools)
	return mux
}

// --- surface 1: generic REST list + call ---

type toolView struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	InputSchema map[string]interface{} `json:"input_schema"`
}

func (g *Gateway) listTools(w http.ResponseWriter, r *http.Request) {
	defs := g.server.ToolDefsForContext(r.Context())
	out := make([]toolView, 0, len(defs))
	for _, d := range defs {
		out = append(out, toolView{Name: d.Name, Description: descOf(d), InputSchema: d.InputSchema})
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"tools": out, "count": len(out)})
}

type callRequest struct {
	Name         string                 `json:"name"`
	Arguments    map[string]interface{} `json:"arguments"`
	EngagementID int64                  `json:"engagement_id,omitempty"`
}

func (g *Gateway) callGeneric(w http.ResponseWriter, r *http.Request) {
	var req callRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeErr(w, http.StatusBadRequest, "missing `name`")
		return
	}
	g.execute(w, r, req.Name, req.Arguments, req.EngagementID)
}

func (g *Gateway) callNamed(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if strings.TrimSpace(name) == "" {
		writeErr(w, http.StatusBadRequest, "missing tool name in path")
		return
	}
	var args map[string]interface{}
	if err := decodeJSON(r, &args); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body (expected an arguments object): "+err.Error())
		return
	}
	var engID int64
	if v := strings.TrimSpace(r.URL.Query().Get("engagement_id")); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid engagement_id: "+v)
			return
		}
		engID = id
	}
	g.execute(w, r, name, args, engID)
}

// execute is the single translation point: bind engagement scope (so scope is
// enforced exactly as on the wire path), run through the gated path, map back.
func (g *Gateway) execute(w http.ResponseWriter, r *http.Request, name string, args map[string]interface{}, engagementID int64) {
	if args == nil {
		args = map[string]interface{}{}
	}
	conn := g.server.GatewayConnection(mcp.ClientIdentityFromContext(r.Context()), r.RemoteAddr)
	ctx, status, err := g.bindScope(r.Context(), conn, name, engagementID)
	if err != nil {
		writeErr(w, status, err.Error())
		return
	}

	result, _, err := g.server.CallToolFromGateway(ctx, conn, name, args)
	if err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "not permitted") {
			status = http.StatusForbidden
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"result":   result,
		"is_error": result != nil && result.IsError,
	})
}

// bindScope binds the engagement's scope onto the context (same shape and
// mechanism start_engagement uses), so scope-gated tools are enforced exactly as
// on the wire path. With no engagement_id the context is unchanged, identical to
// the agent path. A requested engagement that cannot be bound fails closed: the
// call is refused rather than run with an empty (allow-all) scope. On error the
// returned int is the HTTP status to send.
func (g *Gateway) bindScope(ctx context.Context, conn *mcp.Connection, tool string, engagementID int64) (context.Context, int, error) {
	if engagementID == 0 {
		return ctx, 0, nil
	}
	if engagementID < 0 {
		return nil, http.StatusBadRequest, fmt.Errorf("invalid engagement_id %d", engagementID)
	}
	if g.engagements == nil {
		return nil, http.StatusServiceUnavailable, errors.New("engagement store unavailable; cannot bind engagement scope")
	}
	eng, err := g.engagements.Get(ctx, engagementID)
	if errors.Is(err, pgdb.ErrNotFound) {
		return nil, http.StatusNotFound, fmt.Errorf("engagement %d not found", engagementID)
	}
	if err != nil {
		g.logger.Warn("toolgateway: load engagement failed; refusing call",
			zap.Int64("engagement_id", engagementID), zap.Error(err))
		return nil, http.StatusServiceUnavailable, fmt.Errorf("cannot load engagement %d", engagementID)
	}
	bound, err := sandbox.BindEngagement(ctx, eng.ID, eng.TargetIDString(), eng.Target, eng.Scope, eng.BindState())
	if err != nil {
		g.logger.Warn("toolgateway: engagement scope JSON failed to parse; refusing call",
			zap.Int64("engagement_id", engagementID), zap.Error(err))
		return nil, http.StatusInternalServerError, fmt.Errorf("engagement %d scope is malformed", engagementID)
	}
	if status, err := g.pinSession(ctx, conn, tool, eng); err != nil {
		return nil, status, err
	}
	return bound, 0, nil
}

// pinSession pins the credential's gateway session to the target of the first
// engagement it binds, as an MCP session is pinned. Binding an engagement on
// another target is held for operator approval and, once approved, moves the
// pin; otherwise the request is refused.
func (g *Gateway) pinSession(ctx context.Context, conn *mcp.Connection, tool string, eng pgdb.Engagement) (int, error) {
	targetID := eng.TargetIDString()
	if targetID == "" {
		return http.StatusInternalServerError, fmt.Errorf("engagement %d has no target identity; refusing to bind it", eng.ID)
	}
	if conn == nil || conn.PinTo(eng.ID, targetID, eng.Target) {
		return 0, nil
	}
	_, pinName, pinEng := conn.Pin()
	ok, why := g.approval.Request(ctx, pinEng, tool, execgate.RuleTargetSwitch, map[string]any{
		"action": "switch_target", "from_target": pinName, "to_target": eng.Target, "engagement_id": eng.ID,
	}, fmt.Sprintf("a tool-gateway session pinned to target %q requests engagement %d on a different target %q (calling %s)",
		pinName, eng.ID, eng.Target, tool))
	if !ok {
		reason := fmt.Sprintf("this credential's gateway session is pinned to target %q; engagement %d is on %q, "+
			"and switching targets needs operator approval (%s)", pinName, eng.ID, eng.Target, why)
		g.server.NotifyTargetPinRefusal(conn, tool, reason)
		return http.StatusForbidden, errors.New(reason)
	}
	conn.Repin(eng.ID, targetID, eng.Target)
	return 0, nil
}

// --- surface 2: OpenAPI 3 descriptor ---

func (g *Gateway) openapi(w http.ResponseWriter, r *http.Request) {
	defs := g.server.ToolDefsForContext(r.Context())
	paths := map[string]interface{}{}
	for _, d := range defs {
		schema := d.InputSchema
		if schema == nil {
			schema = map[string]interface{}{"type": "object"}
		}
		paths["/tools/v1/tool/"+d.Name] = map[string]interface{}{
			"post": map[string]interface{}{
				"operationId": d.Name,
				"summary":     shortOf(d),
				"description": descOf(d),
				"requestBody": map[string]interface{}{
					"required": true,
					"content": map[string]interface{}{
						"application/json": map[string]interface{}{"schema": schema},
					},
				},
				"responses": map[string]interface{}{
					"200": map[string]interface{}{"description": "tool result"},
				},
			},
		}
	}
	doc := map[string]interface{}{
		"openapi": "3.0.3",
		"info": map[string]interface{}{
			"title":       "tester-harness tool gateway",
			"version":     "v1",
			"description": "Each operation runs a harness tool through the gated executor (ACL, governor, scope, approval, redaction). Pass ?engagement_id=<id> to bind an engagement's scope.",
		},
		"paths": paths,
	}
	writeJSON(w, http.StatusOK, doc)
}

// --- surface 3: OpenAI-compatible tool/function specs ---

func (g *Gateway) openaiTools(w http.ResponseWriter, r *http.Request) {
	defs := g.server.ToolDefsForContext(r.Context())
	tools := make([]map[string]interface{}, 0, len(defs))
	for _, d := range defs {
		params := d.InputSchema
		if params == nil {
			params = map[string]interface{}{"type": "object"}
		}
		tools = append(tools, map[string]interface{}{
			"type": "function",
			"function": map[string]interface{}{
				"name":        d.Name,
				"description": descOf(d),
				"parameters":  params,
			},
		})
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"tools": tools})
}

// --- helpers ---

func descOf(d toolapi.Tool) string {
	if strings.TrimSpace(d.Description) != "" {
		return d.Description
	}
	return d.ShortDescription
}

func shortOf(d toolapi.Tool) string {
	if strings.TrimSpace(d.ShortDescription) != "" {
		return d.ShortDescription
	}
	return d.Name
}

func decodeJSON(r *http.Request, v interface{}) error {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	return dec.Decode(v)
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]interface{}{"error": msg})
}
