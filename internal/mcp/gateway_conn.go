package mcp

import (
	"context"
	"time"
)

const transportGateway = ExecSourceGateway

// gatewayIdleTimeout is how long a tool-gateway client stays listed under
// Connections after its last call.
const gatewayIdleTimeout = 30 * time.Minute

// ClientIdentity names the authenticated credential behind a request. Stateless
// callers (the tool gateway) are attributed by it instead of by an MCP session.
type ClientIdentity struct {
	Key  string // stable credential key, e.g. "key:<id>" or "admin"
	Name string // display name
}

type clientIdentityCtxKey struct{}

// WithClientIdentity binds the authenticated client identity onto ctx.
func WithClientIdentity(ctx context.Context, id ClientIdentity) context.Context {
	return context.WithValue(ctx, clientIdentityCtxKey{}, id)
}

// ClientIdentityFromContext returns the bound identity, or the zero value.
func ClientIdentityFromContext(ctx context.Context) ClientIdentity {
	id, _ := ctx.Value(clientIdentityCtxKey{}).(ClientIdentity)
	return id
}

// GatewayConnection returns the Connection for a tool-gateway client: one per
// credential, reused across requests (a stateless client making many calls is
// one client, not many connections). It is never bound to an engagement;
// gateway calls bind theirs per request.
func (s *Server) GatewayConnection(id ClientIdentity, remoteAddr string) *Connection {
	key := id.Key
	if key == "" {
		key = "anonymous"
	}
	connID := transportGateway + ":" + key
	now := time.Now()
	s.reapIdleGateway(now)

	s.mu.Lock()
	c, ok := s.connections[connID]
	if !ok {
		c = newConnection(connID, "", transportGateway, remoteAddr, now)
		name := id.Name
		if name == "" {
			name = key
		}
		c.SetClientInfo(name, "")
		c.SetClientKey(ClientIdentity{Key: key, Name: name})
		s.connections[connID] = c
	}
	s.mu.Unlock()
	if !ok {
		s.notifyConnect(c)
	}
	return c
}

// reapIdleGateway removes gateway connections idle past gatewayIdleTimeout.
func (s *Server) reapIdleGateway(now time.Time) {
	s.mu.RLock()
	var gw []*Connection
	for _, c := range s.connections {
		if c.Transport == transportGateway {
			gw = append(gw, c)
		}
	}
	s.mu.RUnlock()
	for _, c := range gw {
		if now.Sub(c.Info().LastActivity) > gatewayIdleTimeout {
			s.removeConnection(c.ID)
		}
	}
}
