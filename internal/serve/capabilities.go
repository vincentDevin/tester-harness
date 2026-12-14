package serve

import (
	"fmt"

	"go.uber.org/zap"

	"tester-harness/internal/capability"
	"tester-harness/internal/mcp"
	"tester-harness/internal/skills"
)

// capabilityApplier turns an active capability snapshot into runtime state:
// tool metadata on the MCP server, skill document overlays and prompt-fragment
// resources. It is called by the capability registry on boot, adopt and
// rollback, and restores the previous snapshot if any part fails.
func capabilityApplier(server *mcp.Server, skillsMgr *skills.Manager, log *zap.Logger) capability.Applier {
	applied := map[string]capability.Active{}
	return func(state map[string]capability.Active) error {
		if server == nil {
			return fmt.Errorf("capability layer: MCP server is unavailable")
		}
		// Remove entries that are no longer active first.
		for key, old := range applied {
			if _, ok := state[key]; ok {
				continue
			}
			if err := removeCapability(server, skillsMgr, old); err != nil {
				return err
			}
			delete(applied, key)
		}
		for key, active := range state {
			if prev, ok := applied[key]; ok && prev.ID == active.ID && prev.ContentHash == active.ContentHash {
				continue
			}
			if err := applyCapability(server, skillsMgr, active); err != nil {
				return err
			}
			applied[key] = active
		}
		if log != nil {
			log.Debug("Capability layer snapshot applied", zap.Int("active", len(state)))
		}
		return nil
	}
}

func applyCapability(server *mcp.Server, skillsMgr *skills.Manager, a capability.Active) error {
	switch a.Kind {
	case capability.KindTool:
		meta, err := a.Manifest.ToolMetadata()
		if err != nil {
			return fmt.Errorf("capability: tool %s metadata: %w", a.Name, err)
		}
		if err := server.SetToolMetadata(a.Name, meta.Description, meta.ShortDescription); err != nil {
			return fmt.Errorf("capability: tool %s: %w", a.Name, err)
		}
	case capability.KindSkill:
		doc, err := a.Manifest.Document()
		if err != nil {
			return fmt.Errorf("capability: skill %s document: %w", a.Name, err)
		}
		if skillsMgr == nil {
			return fmt.Errorf("capability: skills manager is unavailable")
		}
		skillsMgr.SetOverlay(a.Name, doc)
	case capability.KindPrompt:
		doc, err := a.Manifest.Document()
		if err != nil {
			return fmt.Errorf("capability: prompt %s document: %w", a.Name, err)
		}
		server.SetPromptFragment(a.Name, doc)
	default:
		return fmt.Errorf("capability: kind %q is not reloadable", a.Kind)
	}
	return nil
}

func removeCapability(server *mcp.Server, skillsMgr *skills.Manager, a capability.Active) error {
	switch a.Kind {
	case capability.KindTool:
		server.ResetToolMetadata(a.Name)
	case capability.KindSkill:
		if skillsMgr != nil {
			skillsMgr.ClearOverlay(a.Name)
		}
	case capability.KindPrompt:
		server.RemovePromptFragment(a.Name)
	default:
		return fmt.Errorf("capability: kind %q is not reloadable", a.Kind)
	}
	return nil
}
