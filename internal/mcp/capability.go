package mcp

import (
	"context"
	"fmt"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// PromptResourceURI is where an active prompt fragment is served as an MCP
// resource: capability://prompt/<name>.
func PromptResourceURI(name string) string { return "capability://prompt/" + name }

// SetToolMetadata replaces an existing tool's description (and optionally its
// short description) at runtime. The handler, schema, ACL and gates are
// untouched; only what the model is told about the tool changes.
func (s *Server) SetToolMetadata(name, description, shortDescription string) error {
	s.mu.Lock()
	base, ok := s.baseToolDefs[name]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf("mcp: tool %q is not registered", name)
	}
	def := base
	if description != "" {
		def.Description = description
	}
	if shortDescription != "" {
		def.ShortDescription = shortDescription
	}
	s.toolDefs[name] = def
	s.mu.Unlock()
	s.sdk.RemoveTools(name)
	s.addSDKTool(def)
	return nil
}

// ResetToolMetadata restores a tool's built-in description.
func (s *Server) ResetToolMetadata(name string) {
	s.mu.Lock()
	base, ok := s.baseToolDefs[name]
	if !ok {
		s.mu.Unlock()
		return
	}
	s.toolDefs[name] = base
	s.mu.Unlock()
	s.sdk.RemoveTools(name)
	s.addSDKTool(base)
}

// SetPromptFragment publishes or replaces a reloaded prompt fragment as an
// MCP resource. Clients read the current content; nothing else changes.
func (s *Server) SetPromptFragment(name, content string) {
	uri := PromptResourceURI(name)
	s.mu.Lock()
	s.promptFragments[name] = content
	s.mu.Unlock()
	s.sdk.AddResource(&sdk.Resource{
		URI: uri, Name: "prompt/" + name, Title: name,
		Description: "Reloaded prompt fragment from the capability layer",
		MIMEType:    "text/plain", Size: int64(len(content)),
	}, func(_ context.Context, _ *sdk.ReadResourceRequest) (*sdk.ReadResourceResult, error) {
		s.mu.RLock()
		text, ok := s.promptFragments[name]
		s.mu.RUnlock()
		if !ok {
			return nil, sdk.ResourceNotFoundError(uri)
		}
		return &sdk.ReadResourceResult{Contents: []*sdk.ResourceContents{{URI: uri, MIMEType: "text/plain", Text: text}}}, nil
	})
}

// RemovePromptFragment withdraws a prompt fragment resource.
func (s *Server) RemovePromptFragment(name string) {
	s.mu.Lock()
	delete(s.promptFragments, name)
	s.mu.Unlock()
	s.sdk.RemoveResources(PromptResourceURI(name))
}

// PromptFragment returns the current prompt fragment content.
func (s *Server) PromptFragment(name string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	text, ok := s.promptFragments[name]
	return text, ok
}
