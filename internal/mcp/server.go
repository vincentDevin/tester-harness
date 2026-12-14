// Package mcp implements the Model Context Protocol server that fronts the
// harness's tools. Server registers tools, serves them over HTTP (streamable
// sessions) and stdio, and funnels every call — whether from an MCP client, the
// REST/OpenAI gateway, or an internal agent — through one gated executor that
// enforces the per-context tool ACL and records executions and stats.
package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"go.uber.org/zap"

	"tester-harness/internal/boundary"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

type MonitorStorage interface {
	SaveToolExecution(exec *ToolExecution) error
	LoadToolExecutions() ([]*ToolExecution, error)
	GetToolExecution(id string) (*ToolExecution, error)
	SaveToolStats(toolName string, stats *ToolStats) error
	LoadToolStats() (map[string]*ToolStats, error)
	UpdateToolStats(toolName string, totalCalls, successCalls, failedCalls int, lastCallTime *time.Time) error
}

type Server struct {
	sdk *sdk.Server

	streamHandler *sdk.StreamableHTTPHandler

	bySession map[string]*Connection

	tools                 map[string]toolapi.ToolHandler
	toolDefs              map[string]toolapi.Tool
	baseToolDefs          map[string]toolapi.Tool
	promptFragments       map[string]string
	executions            map[string]*toolapi.ToolExecution
	execSeq               map[string]uint64 // insertion order of executions
	nextExecSeq           uint64
	stats                 map[string]*toolapi.ToolStats
	storage               MonitorStorage
	mu                    sync.RWMutex
	logger                *zap.Logger
	maxExecutionsInMemory int

	onExec          func(info toolapi.ExecInfo)
	admit           func(ctx context.Context, info toolapi.ExecInfo) error
	connections     map[string]*Connection
	onConnect       func(c *Connection)
	onDisconnect    func(c *Connection)
	onToolACLReject func(ctx context.Context, toolName, reason string)
	paceGate        func(ctx context.Context, engagementID int64, toolName string) error
	callContext     func(ctx context.Context, engagementID int64) context.Context
	frameUntrusted  bool
	targetRefs      TargetRefResolver
	onTargetPin     func(ctx context.Context, toolName, reason string)
	sandboxRouter   SandboxRouter
}

// SandboxRouter places a call in its engagement's sandbox: it returns ctx
// carrying that sandbox's config. create is false for control-plane tools,
// which attach to an engagement's sandbox only if it already exists.
type SandboxRouter func(ctx context.Context, engagementID int64, create bool) (context.Context, error)

// SetSandboxRouter wires per-engagement sandbox placement (nil = one shared
// sandbox).
func (s *Server) SetSandboxRouter(fn SandboxRouter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sandboxRouter = fn
}

// alwaysAllowedTools are the builtins any session may call whatever its role's
// tool ACL, and that skip the pacing/containment gate: managing the engagement
// record, objectives, findings, reports and the knowledge base. The list is
// explicit so a new builtin is paced and ACL-checked unless deliberately added.
// discovery_sweep and schedule_run_now are wrappers: every tool they run goes
// back through CallTool and is paced and gated on its own.
var alwaysAllowedTools = toolSet(
	ToolRecordVulnerability, ToolListKnowledgeRiskTypes, ToolSearchKnowledgeBase,
	ToolListSkills, ToolReadSkill,
	ToolAddObjective, ToolGetObjective, ToolListObjectives, ToolUpdateObjective,
	ToolStartEngagement, ToolFinishEngagement, ToolGetEngagement, ToolEngagementOutcome, ToolLinkFindings,
	ToolSetEngagementOpsec, ToolListAuthorizations, ToolProposeRoE, ToolGetRoE, ToolRecordScopeCoverage,
	ToolAskOperator, ToolGetCheckpoint, ToolListCheckpoints, ToolWithdrawCheckpoint,
	ToolExploitCandidates, ToolAdjudicateAttempt, ToolAdjudicate, ToolRenderReport,
	ToolSelfDetectability, ToolCoverageGaps, ToolCoverageGrid, ToolOpsecProfile, ToolDetectionRules, ToolValidationRuns, ToolDiffEngagements, ToolEngagementHistory,
	ToolPrioritizeFinding, ToolPrioritizeEngagement,
	ToolTraverseKillChain, ToolGetAssetGraph, ToolTmuxCapture, ToolListHTTPExchanges, ToolRecordVantageArtifact, ToolListVantageArtifacts, ToolAnalyzeCookies, ToolRegisterCreatedArtifact, ToolListCreatedArtifacts, ToolCaptureSecret, ToolListCapturedSecrets, ToolAnnotateAttempt, ToolRetestEngagement,
	ToolCVEMatches, ToolCVELookup, ToolAssertCVE,
	ToolScheduleCreate, ToolScheduleList, ToolScheduleDelete, ToolScheduleSetEnabled, ToolJobRuns,
	ToolDiscoverySweep, ToolScheduleRunNow,
	ToolDraftPoC, ToolSubmitPoC, ToolListPoCs,
	ToolProposeMitigation, ToolListMitigations, ToolListLessonCandidates,
	ToolStageCapabilityRevision, ToolListCapabilityRevisions, ToolGetCapabilityRevision,
)

// pacedBuiltins run commands or reach targets directly, so they are paced and
// ACL-checked like any execution tool.
var pacedBuiltins = toolSet(ToolTmuxSend, ToolCaptureScreenshot, ToolUseCapturedSecret)

func toolSet(names ...string) map[string]struct{} {
	m := make(map[string]struct{}, len(names))
	for _, n := range names {
		m[n] = struct{}{}
	}
	return m
}

func allowedTool(conn *Connection, name string) bool {
	if conn == nil {
		return true
	}
	acl, bound := conn.ToolACLIfBound()
	if !bound {
		return true
	}
	if _, ok := alwaysAllowedTools[name]; ok {
		return true
	}
	for _, t := range acl {
		if t == name {
			return true
		}
	}
	return false
}

// SetTargetPinObserver receives every refusal of a pinned session reaching
// another target, for the security feed.
func (s *Server) SetTargetPinObserver(fn func(ctx context.Context, toolName, reason string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onTargetPin = fn
}

// NotifyTargetPinRefusal reports a cross-target refusal for conn, from the wire
// path or the tool gateway.
func (s *Server) NotifyTargetPinRefusal(conn *Connection, toolName, reason string) {
	s.mu.RLock()
	fn := s.onTargetPin
	s.mu.RUnlock()
	if fn == nil {
		return
	}
	ctx := context.Background()
	if conn != nil {
		ctx = WithConnection(ctx, conn)
	}
	fn(ctx, toolName, reason)
}

func (s *Server) SetToolACLObserver(fn func(ctx context.Context, toolName, reason string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onToolACLReject = fn
}

func (s *Server) notifyToolACLReject(conn *Connection, toolName, reason string) {
	s.mu.RLock()
	fn := s.onToolACLReject
	s.mu.RUnlock()
	if fn == nil {
		return
	}
	ctx := context.Background()
	if conn != nil {
		ctx = WithConnection(ctx, conn)
	}
	fn(ctx, toolName, reason)
}

const (
	execSourceMCPExternal = "mcp_external"
	execSourceAgent       = "agent"
)

func (s *Server) SetExecObserver(fn func(info toolapi.ExecInfo)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onExec = fn
}

// SetAdmission installs fn, which records the admission of every call routed
// to a sandbox before it runs: a call whose admission cannot be recorded is
// refused (audit_unavailable) and never reaches its target. Control-plane
// tools are not routed, and are not held to it.
func (s *Server) SetAdmission(fn func(ctx context.Context, info toolapi.ExecInfo) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.admit = fn
}

// ErrAuditUnavailable refuses a call whose admission could not be recorded.
var ErrAuditUnavailable = errors.New("refused (audit_unavailable): the call could not be recorded in the audit log, so it did not run")

// SetCallContext installs a hook that derives each gated call's context from
// the engagement it runs under, before the pace gate and the handler see it.
// Used to bind the resolved opsec posture.
func (s *Server) SetCallContext(fn func(ctx context.Context, engagementID int64) context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.callContext = fn
}

// SetPaceGate installs a pre-execution gate run before every tool call (both the
// inbound-MCP and agent paths). It receives the calling connection's engagement
// id (0 when none) and the tool name; a non-nil error rejects the call before it
// runs. Used to wire the containment governor (pacing + per-engagement ceiling).
// A nil gate is a no-op.
// SetUntrustedBoundary toggles framing of untrustedOutputTools results as
// untrusted data, the same boundary sandbox tool output gets.
func (s *Server) SetUntrustedBoundary(enabled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.frameUntrusted = enabled
}

// frameUntrustedOutput wraps a successful result's text when the tool returns
// target- or third-party-derived data. Errors stay unframed: they are
// harness-authored guidance.
func frameUntrustedOutput(enabled bool, name string, res *toolapi.ToolResult) {
	if !enabled || res == nil || res.IsError {
		return
	}
	if _, ok := untrustedOutputTools[name]; !ok {
		return
	}
	for i := range res.Content {
		if res.Content[i].Type == "text" && res.Content[i].Text != "" {
			res.Content[i].Text = boundary.Wrap(name, res.Content[i].Text)
		}
	}
}

func (s *Server) SetPaceGate(fn func(ctx context.Context, engagementID int64, toolName string) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.paceGate = fn
}

// emitExec reports an execution to the observer. roe is the Rules of
// Engagement captured when the call was admitted, so the running and the
// terminal event of one call name the same version.
func (s *Server) emitExec(ctx context.Context, exec *toolapi.ToolExecution, source string, conn *Connection, roe sandbox.RoERef, admitted bool) {
	s.mu.RLock()
	fn := s.onExec
	s.mu.RUnlock()
	if fn == nil {
		return
	}
	info := execInfo(ctx, exec, source, conn, roe)
	info.Admitted = admitted
	fn(info)
}

func execInfo(ctx context.Context, exec *toolapi.ToolExecution, source string, conn *Connection, roe sandbox.RoERef) toolapi.ExecInfo {
	info := toolapi.ExecInfo{Source: source, Exec: exec, RoEID: roe.RoEID, SignoffID: roe.SignoffID}
	if conn != nil {
		info.ConnID = conn.ID
	}
	if eng, tid, tgt := sandbox.AttributionFromContext(ctx); eng != 0 {
		info.EngagementID = eng
		info.TargetID = tid
		info.Target = tgt
	}
	return info
}

func NewServer(logger *zap.Logger) *Server {
	return NewServerWithStorage(logger, nil)
}

func NewServerWithStorage(logger *zap.Logger, storage MonitorStorage) *Server {
	s := &Server{
		tools:                 make(map[string]toolapi.ToolHandler),
		toolDefs:              make(map[string]toolapi.Tool),
		baseToolDefs:          make(map[string]toolapi.Tool),
		promptFragments:       make(map[string]string),
		executions:            make(map[string]*toolapi.ToolExecution),
		execSeq:               make(map[string]uint64),
		stats:                 make(map[string]*toolapi.ToolStats),
		storage:               storage,
		logger:                logger,
		maxExecutionsInMemory: 1000,
		connections:           make(map[string]*Connection),
		bySession:             make(map[string]*Connection),
	}

	s.sdk = sdk.NewServer(&sdk.Implementation{Name: "tester-harness", Version: "1.0.0"}, &sdk.ServerOptions{
		InitializedHandler: s.onInitialized,
	})

	s.sdk.AddReceivingMiddleware(s.aclMiddleware)

	s.streamHandler = sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return s.sdk }, &sdk.StreamableHTTPOptions{

		SessionTimeout: streamableSessionTimeout,
	})

	return s
}

func (s *Server) onInitialized(ctx context.Context, req *sdk.InitializedRequest) {
	conn := ConnectionFromContext(ctx)
	if conn == nil {
		return
	}
	if ss := req.Session; ss != nil {
		if ip := ss.InitializeParams(); ip != nil && ip.ClientInfo != nil {
			conn.SetClientInfo(ip.ClientInfo.Name, ip.ClientInfo.Version)
		}

		s.bindSession(ss.ID(), conn)
	}
	s.notifyConnect(conn)
}

func (s *Server) RegisterTool(tool toolapi.Tool, handler toolapi.ToolHandler) {
	s.mu.Lock()
	s.tools[tool.Name] = handler
	s.toolDefs[tool.Name] = tool
	s.baseToolDefs[tool.Name] = tool
	s.mu.Unlock()
	s.addSDKTool(tool)
}

// addSDKTool publishes one tool definition on the MCP wire. Its handler routes
// through executeTool by name, so a metadata-only replacement keeps the same
// gate, handler and record.
func (s *Server) addSDKTool(tool toolapi.Tool) {
	name := tool.Name
	s.sdk.AddTool(&sdk.Tool{
		Name:        name,
		Description: tool.Description,
		InputSchema: objectSchema(tool.InputSchema),
	}, func(ctx context.Context, req *sdk.CallToolRequest) (*sdk.CallToolResult, error) {
		args := map[string]interface{}{}
		if len(req.Params.Arguments) > 0 {
			if err := json.Unmarshal(req.Params.Arguments, &args); err != nil {
				return nil, fmt.Errorf("invalid arguments: %w", err)
			}
		}

		ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		conn := ConnectionFromContext(ctx)
		res, executionID, err := s.executeTool(ctx, name, args, execSourceMCPExternal, conn)
		if err != nil {
			return &sdk.CallToolResult{
				IsError: true,
				Content: []sdk.Content{&sdk.TextContent{Text: fmt.Sprintf("tool execution failed: %v", err)}},
			}, nil
		}
		out := toolResultToSDK(res)
		if executionID != "" {
			out.Meta = sdk.Meta{"execution_id": executionID}
		}
		return out, nil
	})
}

func (s *Server) ClearTools() {
	s.mu.Lock()
	names := make([]string, 0, len(s.toolDefs))
	for name := range s.toolDefs {
		names = append(names, name)
	}
	s.tools = make(map[string]toolapi.ToolHandler)
	s.toolDefs = make(map[string]toolapi.Tool)
	s.baseToolDefs = make(map[string]toolapi.Tool)
	s.mu.Unlock()

	if len(names) > 0 {
		s.sdk.RemoveTools(names...)
	}
}

func objectSchema(in map[string]interface{}) map[string]interface{} {
	out := map[string]interface{}{}
	for k, v := range in {
		out[k] = v
	}
	if out["type"] != "object" {
		out["type"] = "object"
	}
	return out
}

func toolResultToSDK(r *toolapi.ToolResult) *sdk.CallToolResult {
	if r == nil {
		return &sdk.CallToolResult{
			Content: []sdk.Content{&sdk.TextContent{Text: "tool execution completed, but no result returned"}},
		}
	}
	content := make([]sdk.Content, 0, len(r.Content))
	for _, c := range r.Content {
		content = append(content, &sdk.TextContent{Text: c.Text})
	}
	return &sdk.CallToolResult{Content: content, IsError: r.IsError}
}

func (s *Server) aclMiddleware(next sdk.MethodHandler) sdk.MethodHandler {
	return func(ctx context.Context, method string, req sdk.Request) (sdk.Result, error) {
		switch method {
		case "tools/call":
			if p, ok := req.GetParams().(*sdk.CallToolParamsRaw); ok {
				conn := ConnectionFromContext(ctx)
				if !allowedTool(conn, p.Name) {
					s.notifyToolACLReject(conn, p.Name, "tool not in this connection's role allow-list")
					return nil, &jsonrpc.Error{Code: -32601, Message: "Tool not permitted for this connection"}
				}
			}
		case "tools/list":
			res, err := next(ctx, method, req)
			if err != nil {
				return res, err
			}
			if ltr, ok := res.(*sdk.ListToolsResult); ok {
				conn := ConnectionFromContext(ctx)
				filtered := make([]*sdk.Tool, 0, len(ltr.Tools))
				for _, t := range ltr.Tools {
					if allowedTool(conn, t.Name) {
						filtered = append(filtered, t)
					}
				}
				ltr.Tools = filtered
			}
			return res, err
		}
		return next(ctx, method, req)
	}
}

func (s *Server) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	if sid := r.Header.Get(sessionIDHeader); sid != "" {
		s.serveExistingSession(w, r, sid)
		return
	}
	s.serveNewSession(w, r)
}

func (s *Server) serveExistingSession(w http.ResponseWriter, r *http.Request, sessionID string) {
	conn := s.connectionBySession(sessionID)
	if conn == nil {

		s.streamHandler.ServeHTTP(w, r)
		return
	}

	if r.Method == http.MethodDelete {
		defer s.removeConnection(conn.ID)
	}
	s.streamHandler.ServeHTTP(w, r.WithContext(WithConnection(r.Context(), conn)))
}

// SessionClientKey is the credential that opened an MCP session, if the
// session is live.
func (s *Server) SessionClientKey(sessionID string) (ClientIdentity, bool) {
	conn := s.connectionBySession(sessionID)
	if conn == nil {
		return ClientIdentity{}, false
	}
	return conn.ClientKey(), true
}

func (s *Server) serveNewSession(w http.ResponseWriter, r *http.Request) {
	conn := newConnection(uuid.New().String(), "", transportStreamableHTTP, r.RemoteAddr, time.Now())
	conn.SetClientKey(ClientIdentityFromContext(r.Context()))
	if acl := DefaultToolACLFromContext(r.Context()); len(acl) > 0 {
		conn.SetDefaultToolACL(acl)
	}
	s.addConnection(conn)

	cw := &sessionCapturingWriter{ResponseWriter: w, onSession: func(sid string) {
		s.bindSession(sid, conn)
	}}
	s.streamHandler.ServeHTTP(cw, r.WithContext(WithConnection(r.Context(), conn)))

	if conn.SessionID() == "" {
		s.removeConnection(conn.ID)
	}
}

func (s *Server) HandleStdio() error {
	conn := newConnection(uuid.New().String(), "stdio", transportStdio, "stdio", time.Now())
	conn.SetClientKey(ClientIdentity{Key: "stdio", Name: "local stdio"})
	s.addConnection(conn)
	defer s.removeConnection(conn.ID)
	ctx := WithConnection(context.Background(), conn)
	return s.sdk.Run(ctx, &sdk.StdioTransport{})
}

func (s *Server) executeTool(ctx context.Context, name string, args map[string]interface{}, source string, conn *Connection) (*toolapi.ToolResult, string, error) {
	s.mu.RLock()
	handler, exists := s.tools[name]
	gate := s.paceGate
	decorate := s.callContext
	frame := s.frameUntrusted
	route := s.sandboxRouter
	admit := s.admit
	s.mu.RUnlock()
	if !exists {
		return nil, "", fmt.Errorf("tool %s not found", name)
	}
	_, controlPlane := alwaysAllowedTools[name]

	// A nested call made by an ACL-exempt wrapper is held to the caller's role.
	if err := checkInheritedACL(ctx, name); err != nil {
		s.notifyToolACLReject(ConnectionFromContext(ctx), name, err.Error())
		return nil, "", err
	}
	ctx = withInheritedACL(ctx, conn, name)

	// A session pinned to a target may not reference another target's
	// engagements, whatever the tool (control-plane tools included).
	if err := s.checkTargetPin(ctx, conn, name, args); err != nil {
		s.logger.Warn("Refused a cross-target reference from a pinned session",
			zap.String("tool", name), zap.Error(err))
		s.NotifyTargetPinRefusal(conn, name, err.Error())
		return nil, "", err
	}

	// Every call runs in its engagement's own sandbox; only execution tools
	// create it.
	if route != nil {
		routed, err := route(ctx, callEngagement(ctx, conn), !controlPlane)
		if err != nil {
			return nil, "", err
		}
		ctx = routed
	}

	// Per-call context (the resolved opsec posture) and the containment gate
	// (pacing + per-engagement ceiling) before any execution. Control-plane
	// tools skip both so an engagement can always be managed.
	if !controlPlane {
		engagementID := callEngagement(ctx, conn)
		if decorate != nil {
			ctx = decorate(ctx, engagementID)
		}
		if gate != nil {
			if err := gate(ctx, engagementID, name); err != nil {
				return nil, "", err
			}
		}
	}

	executionID := uuid.New().String()
	execution := &toolapi.ToolExecution{
		ID:        executionID,
		ToolName:  name,
		Arguments: args,
		Status:    "running",
		StartTime: time.Now(),
	}
	if conn != nil {
		execution.ConnID, execution.APIKeyID = conn.ID, conn.APIKeyID()
	}
	execution.EngagementID, _, _ = sandbox.AttributionFromContext(ctx)
	roe := sandbox.RoEFromContext(ctx)

	// No record, no run: a call that reaches a target is admitted only once
	// its admission is written.
	admitted := false
	if admit != nil && !controlPlane {
		if err := admit(ctx, execInfo(ctx, execution, source, conn, roe)); err != nil {
			s.logger.Error("Refused a call whose admission could not be recorded", zap.String("tool", name), zap.Error(err))
			return nil, "", ErrAuditUnavailable
		}
		admitted = true
	}

	s.mu.Lock()
	s.addExecution(execution)
	s.mu.Unlock()

	if s.storage != nil {
		if err := s.storage.SaveToolExecution(execution); err != nil {
			s.logger.Warn("Failed to save execution record to database", zap.Error(err))
		}
	}

	if conn != nil {
		conn.BumpToolCall()
	}

	s.emitExec(ctx, execution, source, conn, roe, admitted)

	result, err := handler(ctx, args)
	// The frame is for a model reading the result; an operator reads it as text.
	frameUntrustedOutput(frame && source != ExecSourceOperator, name, result)
	now := time.Now()

	s.mu.Lock()
	execution.EndTime = &now
	execution.Duration = now.Sub(execution.StartTime)
	var failed bool
	switch {
	case err != nil:
		execution.Status = "failed"
		execution.Error = err.Error()
		failed = true
	case result != nil && result.IsError:
		execution.Status = "failed"
		if len(result.Content) > 0 {
			execution.Error = result.Content[0].Text
		} else {
			execution.Error = "tool execution returned error result"
		}
		execution.Result = result
		failed = true
	default:
		execution.Status = "completed"
		if result == nil {
			result = &toolapi.ToolResult{
				Content: []toolapi.Content{{Type: "text", Text: "tool execution completed, but no result returned"}},
			}
		}
		execution.Result = result
		failed = false
	}
	finalResult := execution.Result
	s.mu.Unlock()

	if s.storage != nil {
		if err := s.storage.SaveToolExecution(execution); err != nil {
			s.logger.Warn("Failed to save execution record to database", zap.Error(err))
		}
	}

	s.updateStats(name, failed)
	s.emitExec(ctx, execution, source, conn, roe, false)

	if s.storage != nil {
		s.mu.Lock()
		s.dropExecution(executionID)
		s.mu.Unlock()
	}

	if err != nil {
		s.logger.Error("Tool execution failed", zap.String("toolName", name), zap.Error(err))
		return nil, executionID, err
	}
	return finalResult, executionID, nil
}

// callEngagement resolves the engagement a call runs under: the connection's
// binding on the MCP wire, otherwise the binder on the context (sweeps,
// scheduled jobs and the tool gateway bind their engagement there).
func callEngagement(ctx context.Context, conn *Connection) int64 {
	if conn != nil {
		if id, _, _ := conn.Snapshot(); id != 0 {
			return id
		}
	}
	id, _, _ := sandbox.AttributionFromContext(ctx)
	return id
}

func (s *Server) CallTool(ctx context.Context, toolName string, args map[string]interface{}) (*toolapi.ToolResult, string, error) {
	return s.executeTool(ctx, toolName, args, execSourceAgent, nil)
}

func (s *Server) updateStats(toolName string, failed bool) {
	now := time.Now()
	if s.storage != nil {
		successCalls := 0
		failedCalls := 0
		if failed {
			failedCalls = 1
		} else {
			successCalls = 1
		}
		if err := s.storage.UpdateToolStats(toolName, 1, successCalls, failedCalls, &now); err != nil {
			s.logger.Warn("Failed to save statistics to database", zap.Error(err))
		}
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.stats[toolName] == nil {
		s.stats[toolName] = &toolapi.ToolStats{ToolName: toolName}
	}
	stats := s.stats[toolName]
	stats.TotalCalls++
	stats.LastCallTime = &now
	if failed {
		stats.FailedCalls++
	} else {
		stats.SuccessCalls++
	}
}

func (s *Server) GetExecution(id string) (*toolapi.ToolExecution, bool) {
	s.mu.RLock()
	exec, exists := s.executions[id]
	s.mu.RUnlock()
	if exists {
		return exec, true
	}
	if s.storage != nil {
		if exec, err := s.storage.GetToolExecution(id); err == nil {
			return exec, true
		}
	}
	return nil, false
}

func (s *Server) GetAllExecutions() []*toolapi.ToolExecution {
	if s.storage != nil {
		dbExecutions, err := s.storage.LoadToolExecutions()
		if err == nil {
			execMap := make(map[string]*toolapi.ToolExecution)
			for _, exec := range dbExecutions {
				if _, exists := execMap[exec.ID]; !exists {
					execMap[exec.ID] = exec
				}
			}
			s.mu.RLock()
			for id, exec := range s.executions {
				if _, exists := execMap[id]; !exists {
					execMap[id] = exec
				}
			}
			s.mu.RUnlock()
			result := make([]*toolapi.ToolExecution, 0, len(execMap))
			for _, exec := range execMap {
				result = append(result, exec)
			}
			return result
		}
		s.logger.Warn("Failed to load execution records from database", zap.Error(err))
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	memExecutions := make([]*toolapi.ToolExecution, 0, len(s.executions))
	for _, exec := range s.executions {
		memExecutions = append(memExecutions, exec)
	}
	return memExecutions
}

func (s *Server) GetStats() map[string]*toolapi.ToolStats {
	if s.storage != nil {
		dbStats, err := s.storage.LoadToolStats()
		if err == nil {
			return dbStats
		}
		s.logger.Warn("Failed to load statistics from database", zap.Error(err))
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	memStats := make(map[string]*toolapi.ToolStats)
	for k, v := range s.stats {
		statCopy := *v
		memStats[k] = &statCopy
	}
	return memStats
}

func (s *Server) GetAllTools() []toolapi.Tool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	tools := make([]toolapi.Tool, 0, len(s.toolDefs))
	for _, tool := range s.toolDefs {
		tools = append(tools, tool)
	}
	return tools
}

// addExecution records a new execution and evicts the oldest ones past the
// cap. Callers hold s.mu.
func (s *Server) addExecution(e *toolapi.ToolExecution) {
	s.nextExecSeq++
	s.executions[e.ID] = e
	s.execSeq[e.ID] = s.nextExecSeq
	s.cleanupOldExecutions()
}

// dropExecution forgets an execution. Callers hold s.mu.
func (s *Server) dropExecution(id string) {
	delete(s.executions, id)
	delete(s.execSeq, id)
}

// cleanupOldExecutions evicts the oldest executions once the history exceeds
// its cap. Age is insertion order: start times tie on coarse clocks.
func (s *Server) cleanupOldExecutions() {
	excess := len(s.executions) - s.maxExecutionsInMemory
	if excess <= 0 {
		return
	}
	ids := make([]string, 0, len(s.executions))
	for id := range s.executions {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return s.execSeq[ids[i]] < s.execSeq[ids[j]] })
	for _, id := range ids[:excess] {
		s.dropExecution(id)
	}
}

const (
	transportStreamableHTTP = "streamable-http"
	transportStdio          = "stdio"
)

const sessionIDHeader = "Mcp-Session-Id"

const streamableSessionTimeout = 30 * time.Minute

type sessionCapturingWriter struct {
	http.ResponseWriter
	onSession func(string)
	captured  bool
}

func (w *sessionCapturingWriter) WriteHeader(code int) {
	w.capture()
	w.ResponseWriter.WriteHeader(code)
}

func (w *sessionCapturingWriter) Write(b []byte) (int, error) {
	w.capture()
	return w.ResponseWriter.Write(b)
}

func (w *sessionCapturingWriter) Flush() {
	w.capture()
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *sessionCapturingWriter) capture() {
	if w.captured {
		return
	}
	w.captured = true
	if sid := w.Header().Get(sessionIDHeader); sid != "" && w.onSession != nil {
		w.onSession(sid)
	}
}
