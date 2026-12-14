package builtin

import (
	"context"
	"fmt"
	"strings"
	"time"

	"tester-harness/internal/mcp"
	"tester-harness/internal/skills"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

func RegisterSkillsToolWithStorage(
	mcpServer *mcp.Server,
	manager *skills.Manager,
	storage SkillStatsStorage,
	logger *zap.Logger,
) {

	listSkillsTool := toolapi.Tool{
		Name:             mcp.ToolListSkills,
		Description:      "Get a list of all available skills. Skills are professional knowledge documents that can be read before executing tasks to gain relevant expertise. Use this tool to view all available skills in the system, then use the read_skill tool to read the content of a specific skill.",
		ShortDescription: "List all available skills",
		InputSchema: map[string]interface{}{
			"type":       "object",
			"properties": map[string]interface{}{},
			"required":   []string{},
		},
	}

	listSkillsHandler := func(_ context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		skills, err := manager.ListSkills()
		if err != nil {
			logger.Error("Failed to get skills list", zap.Error(err))
			return &toolapi.ToolResult{
				Content: []toolapi.Content{
					{
						Type: "text",
						Text: fmt.Sprintf("Failed to get skills list: %v", err),
					},
				},
				IsError: true,
			}, nil
		}

		if len(skills) == 0 {
			return &toolapi.ToolResult{
				Content: []toolapi.Content{
					{
						Type: "text",
						Text: "No skills are currently available.\n\nSkills are professional knowledge documents that can be read before executing tasks to gain relevant expertise. You can create new skills in the skills directory.",
					},
				},
				IsError: false,
			}, nil
		}

		var result strings.Builder
		fmt.Fprintf(&result, "There are %d available skills:\n\n", len(skills))
		for i, skill := range skills {
			fmt.Fprintf(&result, "%d. %s\n", i+1, skill)
		}
		result.WriteString("\nUse the read_skill tool to read detailed content of a specific skill.\n")
		result.WriteString("Example: read_skill(skill_name=\"sql-injection-testing\")")

		return &toolapi.ToolResult{
			Content: []toolapi.Content{
				{
					Type: "text",
					Text: result.String(),
				},
			},
			IsError: false,
		}, nil
	}

	mcpServer.RegisterTool(listSkillsTool, listSkillsHandler)
	logger.Info("Skills list tool registered successfully")

	readSkillTool := toolapi.Tool{
		Name:             mcp.ToolReadSkill,
		Description:      "Read detailed content of a specified skill. Skills are professional knowledge documents containing testing methods, tool usage, best practices, etc. Before executing related tasks, you can call this tool to read the relevant skill content for professional knowledge and guidance.",
		ShortDescription: "Read detailed content of a specified skill",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"skill_name": map[string]interface{}{
					"type":        "string",
					"description": "Name of the skill to read (required). Use the list_skills tool to get all available skill names.",
				},
			},
			"required": []string{"skill_name"},
		},
	}

	readSkillHandler := func(_ context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		skillName, ok := args["skill_name"].(string)
		if !ok || skillName == "" {
			return &toolapi.ToolResult{
				Content: []toolapi.Content{
					{
						Type: "text",
						Text: "Error: skill_name parameter is required and cannot be empty. Use the list_skills tool to get all available skill names.",
					},
				},
				IsError: true,
			}, nil
		}

		skill, err := manager.LoadSkill(skillName)
		failed := err != nil
		now := time.Now()

		if storage != nil {
			totalCalls := 1
			successCalls := 0
			failedCalls := 0
			if failed {
				failedCalls = 1
			} else {
				successCalls = 1
			}
			if err := storage.UpdateSkillStats(skillName, totalCalls, successCalls, failedCalls, &now); err != nil {
				logger.Warn("Failed to save Skills statistics", zap.String("skill", skillName), zap.Error(err))
			} else {
				logger.Info("Skills statistics updated",
					zap.String("skill", skillName),
					zap.Int("totalCalls", totalCalls),
					zap.Int("successCalls", successCalls),
					zap.Int("failedCalls", failedCalls))
			}
		} else {
			logger.Warn("Skills statistics storage not configured, unable to record call statistics", zap.String("skill", skillName))
		}

		if err != nil {
			logger.Warn("Failed to read skill", zap.String("skill", skillName), zap.Error(err))
			return &toolapi.ToolResult{
				Content: []toolapi.Content{
					{
						Type: "text",
						Text: fmt.Sprintf("Failed to read skill: %v\n\nPlease use the list_skills tool to confirm the skill name is correct.", err),
					},
				},
				IsError: true,
			}, nil
		}

		var result strings.Builder
		fmt.Fprintf(&result, "## Skill: %s\n\n", skill.Name)
		if skill.Description != "" {
			fmt.Fprintf(&result, "**Description**: %s\n\n", skill.Description)
		}
		result.WriteString("---\n\n")
		result.WriteString(skill.Content)
		result.WriteString("\n\n---\n\n")
		fmt.Fprintf(&result, "*Skill path: %s*", skill.Path)

		return &toolapi.ToolResult{
			Content: []toolapi.Content{
				{
					Type: "text",
					Text: result.String(),
				},
			},
			IsError: false,
		}, nil
	}

	mcpServer.RegisterTool(readSkillTool, readSkillHandler)
	logger.Info("Skill read tool registered successfully")
}

type SkillStatsStorage interface {
	UpdateSkillStats(skillName string, totalCalls, successCalls, failedCalls int, lastCallTime *time.Time) error
	LoadSkillStats() (map[string]*SkillStats, error)
}

type SkillStats struct {
	SkillName    string
	TotalCalls   int
	SuccessCalls int
	FailedCalls  int
	LastCallTime *time.Time
}
