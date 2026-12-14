package mcp

import (
	"context"
	"fmt"
)

// Control-plane wrappers (discovery_sweep, schedule_run_now) are exempt from
// role tool ACLs, but the tools they run are not: the caller's ACL travels with
// the wrapper's context and every nested call is checked against it, so a
// wrapper cannot run a tool the caller's role could not call directly.

type inheritedACLKey struct{}

type inheritedACL struct {
	tools []string
	via   string
}

// callerACL is the role ACL of the caller: the wire connection's, else the one
// a client key bound onto the request (gateway). Empty means unrestricted.
func callerACL(ctx context.Context, conn *Connection) []string {
	if conn != nil {
		if acl, bound := conn.ToolACLIfBound(); bound {
			return acl
		}
	}
	return DefaultToolACLFromContext(ctx)
}

// withInheritedACL carries a restricted caller's ACL into an exempt wrapper.
func withInheritedACL(ctx context.Context, conn *Connection, wrapper string) context.Context {
	if _, exempt := alwaysAllowedTools[wrapper]; !exempt {
		return ctx
	}
	if _, already := ctx.Value(inheritedACLKey{}).(inheritedACL); already {
		return ctx
	}
	acl := callerACL(ctx, conn)
	if len(acl) == 0 {
		return ctx
	}
	return context.WithValue(ctx, inheritedACLKey{}, inheritedACL{tools: acl, via: wrapper})
}

// checkInheritedACL refuses a nested call the caller's role does not grant.
func checkInheritedACL(ctx context.Context, name string) error {
	in, ok := ctx.Value(inheritedACLKey{}).(inheritedACL)
	if !ok || allowedToolForACL(in.tools, name) {
		return nil
	}
	return fmt.Errorf("tool %q is not permitted for this client-agent's role (run by %s)", name, in.via)
}
