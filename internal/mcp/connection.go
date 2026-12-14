package mcp

import (
	"context"
	"strings"
	"sync"
	"time"

	"tester-harness/internal/sandbox"
)

type Connection struct {
	ID          string
	Transport   string
	RemoteAddr  string
	ConnectedAt time.Time

	mu            sync.RWMutex
	sessionID     string
	clientName    string
	clientVersion string
	lastActivity  time.Time
	toolCalls     int64
	engagementID  int64
	targetID      string
	target        string
	// The session is pinned to the target of the engagement it binds. The pin
	// outlives finish_engagement, so finishing cannot widen what it may touch.
	pinnedTargetID     string
	pinnedTarget       string
	pinnedEngagementID int64
	scope              sandbox.Scope
	planned            bool
	held               bool
	holdReason         string
	roe                sandbox.RoERef
	toolACL            []string

	defaultToolACL []string

	// clientKey is the credential that opened the session: every later
	// request on it must present the same one.
	clientKey ClientIdentity
}

func newConnection(id, sessionID, transport, remoteAddr string, now time.Time) *Connection {
	return &Connection{
		ID:           id,
		sessionID:    sessionID,
		Transport:    transport,
		RemoteAddr:   remoteAddr,
		ConnectedAt:  now,
		lastActivity: now,
	}
}

func (c *Connection) SessionID() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.sessionID
}

func (c *Connection) setSessionID(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sessionID = id
}

func (c *Connection) SetClientInfo(name, version string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.clientName = name
	c.clientVersion = version
}

// SetClientKey records the credential that opened the session.
func (c *Connection) SetClientKey(id ClientIdentity) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.clientKey = id
}

// APIKeyID is the client key behind the session, or "" for the shared admin
// token and local stdio.
func (c *Connection) APIKeyID() string {
	if id, ok := strings.CutPrefix(c.ClientKey().Key, "key:"); ok {
		return id
	}
	return ""
}

// APIKeyIDFromContext is the client key behind the call's session, if any.
func APIKeyIDFromContext(ctx context.Context) string {
	if c := ConnectionFromContext(ctx); c != nil {
		return c.APIKeyID()
	}
	return ""
}

// ClientKey is the credential that opened the session.
func (c *Connection) ClientKey() ClientIdentity {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.clientKey
}

func (c *Connection) Bind(engagementID int64, targetID, target string, scope sandbox.Scope) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.engagementID = engagementID
	c.targetID = targetID
	c.target = target
	c.scope = scope
	c.lastActivity = time.Now()
	if targetID != "" {
		c.pinnedTargetID, c.pinnedTarget, c.pinnedEngagementID = targetID, target, engagementID
	}
}

// PinTo pins an unpinned session to targetID, or confirms a session already
// pinned there, and reports whether the session may use the engagement. A
// session pinned to another target is left unchanged.
func (c *Connection) PinTo(engagementID int64, targetID, target string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if targetID == "" || (c.pinnedTargetID != "" && c.pinnedTargetID != targetID) {
		return false
	}
	c.pinnedTargetID, c.pinnedTarget, c.pinnedEngagementID = targetID, target, engagementID
	return true
}

// Repin moves the session's pin after an operator approved the switch.
func (c *Connection) Repin(engagementID int64, targetID, target string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pinnedTargetID, c.pinnedTarget, c.pinnedEngagementID = targetID, target, engagementID
}

// Pin reports the target this session is pinned to ("" if it never bound an
// engagement) and the engagement that last bound it.
func (c *Connection) Pin() (targetID, target string, engagementID int64) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.pinnedTargetID, c.pinnedTarget, c.pinnedEngagementID
}

func (c *Connection) Unbind() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.engagementID = 0
	c.targetID = ""
	c.target = ""
	c.scope = sandbox.Scope{}
	c.planned = false
	c.held, c.holdReason = false, ""
	c.roe = sandbox.RoERef{}
	c.toolACL = c.defaultToolACL
}

func (c *Connection) SetPlanned(planned bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.planned = planned
}

func (c *Connection) Planned() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.engagementID != 0 && c.planned
}

func (c *Connection) SetHold(held bool, reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.held, c.holdReason = held, reason
	if !held {
		c.holdReason = ""
	}
}

func (c *Connection) Hold() (bool, string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.engagementID != 0 && c.held, c.holdReason
}

func (c *Connection) SetRoE(r sandbox.RoERef) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.roe = r
}

func (c *Connection) RoE() sandbox.RoERef {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.roe
}

func (c *Connection) SetDefaultToolACL(tools []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(tools) == 0 {
		c.defaultToolACL = nil
		c.toolACL = nil
		return
	}
	cp := make([]string, len(tools))
	copy(cp, tools)
	c.defaultToolACL = cp
	c.toolACL = cp
}

func (c *Connection) SetToolACL(tools []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(tools) == 0 {
		c.toolACL = nil
		return
	}
	cp := make([]string, len(tools))
	copy(cp, tools)
	c.toolACL = cp
}

func (c *Connection) ToolACLIfBound() ([]string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if len(c.toolACL) == 0 {
		return nil, false
	}
	out := make([]string, len(c.toolACL))
	copy(out, c.toolACL)
	return out, true
}

func (c *Connection) Snapshot() (engagementID int64, targetID, target string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.engagementID, c.targetID, c.target
}

func (c *Connection) ScopeIfBound() (sandbox.Scope, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.engagementID == 0 {
		return sandbox.Scope{}, false
	}
	return c.scope, true
}

func (c *Connection) BumpToolCall() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.toolCalls++
	c.lastActivity = time.Now()
}

type ConnectionInfo struct {
	ID            string `json:"id"`
	SessionID     string `json:"session_id,omitempty"`
	Transport     string `json:"transport"`
	RemoteAddr    string `json:"remote_addr,omitempty"`
	ClientName    string `json:"client_name,omitempty"`
	ClientVersion string `json:"client_version,omitempty"`
	// ClientKey and ClientKeyName name the credential that opened the
	// session ("key:<id>", "admin" or "stdio"); the client name and version
	// above are what the client reported about itself.
	ClientKey     string    `json:"client_key,omitempty"`
	ClientKeyName string    `json:"client_key_name,omitempty"`
	ConnectedAt   time.Time `json:"connected_at"`
	LastActivity  time.Time `json:"last_activity_at"`
	ToolCalls     int64     `json:"tool_calls"`
	EngagementID  int64     `json:"engagement_id,omitempty"`
	TargetID      string    `json:"target_id,omitempty"`
	Target        string    `json:"target,omitempty"`
}

func (c *Connection) Info() ConnectionInfo {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return ConnectionInfo{
		ID:            c.ID,
		SessionID:     c.sessionID,
		Transport:     c.Transport,
		RemoteAddr:    c.RemoteAddr,
		ClientName:    c.clientName,
		ClientVersion: c.clientVersion,
		ClientKey:     c.clientKey.Key,
		ClientKeyName: c.clientKey.Name,
		ConnectedAt:   c.ConnectedAt,
		LastActivity:  c.lastActivity,
		ToolCalls:     c.toolCalls,
		EngagementID:  c.engagementID,
		TargetID:      c.targetID,
		Target:        c.target,
	}
}

var _ sandbox.ScopeBinder = (*Connection)(nil)

type connCtxKey struct{}

func WithConnection(ctx context.Context, c *Connection) context.Context {
	ctx = context.WithValue(ctx, connCtxKey{}, c)
	if c != nil {
		ctx = sandbox.WithBinder(ctx, c)
	}
	return ctx
}

func ConnectionFromContext(ctx context.Context) *Connection {
	c, _ := ctx.Value(connCtxKey{}).(*Connection)
	return c
}

type defaultACLCtxKey struct{}

func WithDefaultToolACL(ctx context.Context, tools []string) context.Context {
	return context.WithValue(ctx, defaultACLCtxKey{}, tools)
}

func DefaultToolACLFromContext(ctx context.Context) []string {
	t, _ := ctx.Value(defaultACLCtxKey{}).([]string)
	return t
}

func (s *Server) addConnection(c *Connection) {
	s.mu.Lock()
	s.connections[c.ID] = c
	s.mu.Unlock()
}

func (s *Server) bindSession(sessionID string, c *Connection) {
	if sessionID == "" || c == nil {
		return
	}
	c.setSessionID(sessionID)
	s.mu.Lock()
	if s.bySession == nil {
		s.bySession = make(map[string]*Connection)
	}
	s.bySession[sessionID] = c
	s.mu.Unlock()
}

func (s *Server) connectionBySession(sessionID string) *Connection {
	if sessionID == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.bySession[sessionID]
}

func (s *Server) removeConnection(id string) {
	s.mu.Lock()
	c := s.connections[id]
	delete(s.connections, id)
	fn := s.onDisconnect
	s.mu.Unlock()
	if c == nil {
		return
	}

	if sid := c.SessionID(); sid != "" {
		s.mu.Lock()
		delete(s.bySession, sid)
		s.mu.Unlock()
	}
	if fn != nil {
		fn(c)
	}
}

func (s *Server) GetConnection(id string) *Connection {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.connections[id]
}

func (s *Server) ListConnections() []ConnectionInfo {
	s.reapIdleGateway(time.Now())
	s.mu.RLock()
	conns := make([]*Connection, 0, len(s.connections))
	for _, c := range s.connections {
		conns = append(conns, c)
	}
	s.mu.RUnlock()

	out := make([]ConnectionInfo, 0, len(conns))
	for _, c := range conns {
		out = append(out, c.Info())
	}
	return out
}

// RebindEngagement gives every session bound to engagementID its new state
// (when the operator signs its Rules of Engagement, or holds or releases it)
// and returns how many sessions it updated.
func (s *Server) RebindEngagement(engagementID int64, st sandbox.EngagementState) int {
	if engagementID <= 0 {
		return 0
	}
	s.mu.RLock()
	conns := make([]*Connection, 0, len(s.connections))
	for _, c := range s.connections {
		conns = append(conns, c)
	}
	s.mu.RUnlock()
	n := 0
	for _, c := range conns {
		if id, targetID, target := c.Snapshot(); id == engagementID {
			sandbox.BindTo(c, id, targetID, target, st)
			n++
		}
	}
	return n
}

// UnbindEngagement removes every session's binding to engagementID, as when
// the operator aborts it, and returns how many sessions it unbound.
func (s *Server) UnbindEngagement(engagementID int64) int {
	if engagementID <= 0 {
		return 0
	}
	s.mu.RLock()
	conns := make([]*Connection, 0, len(s.connections))
	for _, c := range s.connections {
		conns = append(conns, c)
	}
	s.mu.RUnlock()
	n := 0
	for _, c := range conns {
		if id, _, _ := c.Snapshot(); id == engagementID {
			c.Unbind()
			n++
		}
	}
	return n
}

func (s *Server) notifyConnect(c *Connection) {
	s.mu.RLock()
	fn := s.onConnect
	s.mu.RUnlock()
	if fn != nil && c != nil {
		fn(c)
	}
}

func (s *Server) SetConnObserver(onConnect, onDisconnect func(*Connection)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onConnect = onConnect
	s.onDisconnect = onDisconnect
}
