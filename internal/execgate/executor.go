// Package execgate is the harness's tool-execution gate: every MCP tool call —
// each catalogue tool and the free-form exec tool alike — passes through an
// Executor that builds the command argv from tool config, enforces the active
// rules-of-engagement policy (scope, deny lists, time windows, rate limits,
// approval, dry-run), runs the command inside the configured sandbox, and
// redacts and untrusted-wraps the output before returning it. It also holds the
// hashed API-key identities (APIKeyManager).
package execgate

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"tester-harness/internal/attck/toolmap"
	"tester-harness/internal/config"
	"tester-harness/internal/intercept"
	"tester-harness/internal/mcp"
	"tester-harness/internal/opsecprofile"
	"tester-harness/internal/redact"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
	"tester-harness/internal/vantage"

	"go.uber.org/zap"
)

type Executor struct {
	config            *config.SecurityConfig
	sandbox           sandbox.Config
	toolIndex         map[string]*config.ToolConfig
	mcpServer         *mcp.Server
	logger            *zap.Logger
	resultStorage     ResultStorage
	rejectionObserver RejectionObserver
	redactor          *redact.Redactor

	rateLimiter *sandbox.RateLimiter

	approval OperatorApproval
	// deviations is where held off-script calls meet the signed policy.
	deviations Deviations
	roeClasses RoEClassPolicy
	// vantageArtifacts binds captured credentials/sessions/capability URLs to
	// the vantage they came from; cross-vantage reuse is held for an operator.
	vantageArtifacts vantage.Lookup

	safeMode     bool
	planObserver PlanObserver

	boundary bool

	// requireEngagement refuses target-touching tools with no engagement bound.
	requireEngagement bool
	// interceptRules are the operator's allow/ask/deny rules; nil turns them off.
	interceptRules  InterceptRules
	interceptStrict bool
	// refuseLocal refuses tools that would run on the harness host.
	refuseLocal bool
}

// RejectionObserver is told about every call the RoE gate refuses: the tool, the
// rule that refused it (sandbox.Rule* or RuleUnsafeShell), the masked argv and
// the masked reason.
type RejectionObserver func(ctx context.Context, toolName, rule string, args []string, reason string)

// RuleUnsafeShell refuses an exec whose target can't be checked statically
// (shell or command substitution) while a scope policy is active.
const RuleUnsafeShell = "unsafe_shell"

// ResultStorage serves the stored output of past tool executions.
type ResultStorage interface {
	// GetResult returns an execution's stored output and its metadata.
	GetResult(ctx context.Context, executionID string) (string, ResultMetadata, error)
}

func NewExecutor(cfg *config.SecurityConfig, sbx sandbox.Config, mcpServer *mcp.Server, logger *zap.Logger) *Executor {
	executor := &Executor{
		config:        cfg,
		sandbox:       sbx,
		toolIndex:     make(map[string]*config.ToolConfig),
		mcpServer:     mcpServer,
		logger:        logger,
		resultStorage: nil,

		rateLimiter: sandbox.NewRateLimiter(),

		redactor: redact.New(cfg.Tools),
	}
	if sbx.Enabled {
		logger.Info("Tool exec routed through sandbox container",
			zap.String("containerName", sbx.ContainerName),
		)
	}

	executor.buildToolIndex()
	return executor
}

func (e *Executor) sandboxFor(ctx context.Context) sandbox.Config {
	if c, ok := sandbox.ConfigFromContext(ctx); ok {
		return c
	}
	return e.sandbox
}

// sandboxConfigFor is sandboxFor plus the per-vantage opsec environment handed
// to the tool process (native probes read their TLS/HTTP2/header profile from it).
func (e *Executor) sandboxConfigFor(ctx context.Context) sandbox.Config {
	cfg := e.sandboxFor(ctx)
	if env := opsecprofile.ToolEnv(ctx); len(env) > 0 {
		cfg.Env = append(append([]string{}, cfg.Env...), env...)
	}
	return cfg
}

func (e *Executor) SetResultStorage(storage ResultStorage) {
	e.resultStorage = storage
}

func (e *Executor) SetRejectionObserver(o RejectionObserver) {
	e.rejectionObserver = o
}

func (e *Executor) SetRedactor(r *redact.Redactor) {
	e.redactor = r
}

func (e *Executor) maskArgv(tool string, argv []string) []string {

	if e.redactor == nil {
		return argv
	}
	return e.redactor.MaskArgv(tool, argv)
}

func (e *Executor) maskText(s string) string {
	if e.redactor == nil {
		return s
	}
	return e.redactor.MaskText(s)
}

func (e *Executor) maskArgsMap(tool string, args map[string]interface{}) map[string]interface{} {
	if e.redactor == nil {
		return args
	}
	return e.redactor.MaskArgs(tool, args)
}

func (e *Executor) buildToolIndex() {
	e.toolIndex = make(map[string]*config.ToolConfig)
	for i := range e.config.Tools {
		if e.config.Tools[i].Enabled {
			e.toolIndex[e.config.Tools[i].Name] = &e.config.Tools[i]
		}
	}
	e.logger.Info("Tool index built",
		zap.Int("totalTools", len(e.config.Tools)),
		zap.Int("enabledTools", len(e.toolIndex)),
	)
}

func (e *Executor) ExecuteTool(ctx context.Context, toolName string, args map[string]interface{}) (*toolapi.ToolResult, error) {
	e.logger.Info("ExecuteTool called",
		zap.String("toolName", toolName),
		zap.Any("args", e.maskArgsMap(toolName, args)),
	)

	if toolName == "exec" {
		e.logger.Info("Executing exec tool")
		return e.executeSystemCommand(ctx, args)
	}

	toolConfig, exists := e.toolIndex[toolName]
	if !exists {
		e.logger.Error("Tool not found or not enabled",
			zap.String("toolName", toolName),
			zap.Int("totalTools", len(e.config.Tools)),
			zap.Int("enabledTools", len(e.toolIndex)),
		)
		return nil, fmt.Errorf("tool %s not found or not enabled", toolName)
	}

	e.logger.Info("Found tool configuration",
		zap.String("toolName", toolName),
		zap.String("command", toolConfig.Command),
		zap.Strings("args", toolConfig.Args),
	)

	internalTool := strings.HasPrefix(toolConfig.Command, "internal:")
	reachesTargets := !internalTool && toolConfig.ReachesTargets()
	if reachesTargets {
		if blocked := e.requireBoundEngagement(ctx, toolName); blocked != nil {
			return blocked, nil
		}
	}
	if blocked := e.requireNotHeld(ctx, toolName, reachesTargets && !toolConfig.Passive); blocked != nil {
		return blocked, nil
	}
	if blocked := e.requireSignedRoE(ctx, toolName, reachesTargets && !toolConfig.Passive); blocked != nil {
		return blocked, nil
	}
	if blocked := e.requireRoEClass(ctx, toolName); blocked != nil {
		return blocked, nil
	}

	if internalTool {
		e.logger.Info("Executing internal tool",
			zap.String("toolName", toolName),
			zap.String("command", toolConfig.Command),
		)
		return e.executeInternalTool(ctx, toolName, toolConfig.Command, args)
	}

	if err := paramBounds(toolConfig, args); err != nil {
		return errorResult(fmt.Sprintf("Error: %s: %v", toolName, err)), nil
	}
	args, err := e.workspacePaths(ctx, toolConfig, args)
	if err != nil {
		return errorResult(fmt.Sprintf("Error: %s: %v", toolName, err)), nil
	}
	cmdArgs := e.buildCommandArgs(toolName, toolConfig, args)
	cmdArgs = e.applyOpsecUserAgent(ctx, toolConfig, args, cmdArgs)
	if blocked := e.requireNoAntiForensics(ctx, toolName, append([]string{toolConfig.Command}, cmdArgs...)); blocked != nil {
		return blocked, nil
	}
	if blocked := e.requireVantageUse(ctx, toolName, args, append([]string{toolConfig.Command}, cmdArgs...)); blocked != nil {
		return blocked, nil
	}

	e.logger.Info("Command arguments built",
		zap.String("toolName", toolName),
		zap.Strings("cmdArgs", e.maskArgv(toolName, cmdArgs)),
		zap.Int("argsCount", len(cmdArgs)),
	)

	if len(cmdArgs) == 0 {
		e.logger.Warn("Command arguments are empty",
			zap.String("toolName", toolName),
			zap.Any("inputArgs", e.maskArgsMap(toolName, args)),
		)
		return &toolapi.ToolResult{
			Content: []toolapi.Content{
				{
					Type: "text",
					Text: fmt.Sprintf("Error: tool %s is missing required parameters. Received arguments: %v", toolName, args),
				},
			},
			IsError: true,
		}, nil
	}

	decision := e.evaluatePolicy(ctx, toolName, cmdArgs,
		intercept.Call{Tool: toolName, Args: e.maskArgv(toolName, cmdArgs)})

	scopeForRun, _ := sandbox.ScopeFromContext(ctx)
	if e.dryRun(scopeForRun) && (decision.Allowed || decision.RequiresApproval) {
		return e.planInsteadOfExecute(ctx, toolName, cmdArgs, decision), nil
	}

	if decision.RequiresApproval {

		approved, text := e.awaitApproval(ctx, toolName, cmdArgs, decision)
		if !approved {
			return &toolapi.ToolResult{
				Content: []toolapi.Content{{Type: "text", Text: text}},
				IsError: true,
			}, nil
		}
		decision = sandbox.Decision{Allowed: true}
	}
	if !decision.Allowed {
		e.logger.Warn("RoE gate rejected tool exec",
			zap.String("tool", toolName),
			zap.String("rule", decision.Rule),
			zap.String("reason", decision.Reason),
		)
		e.rejected(ctx, toolName, decision.Rule, e.maskArgv(toolName, cmdArgs), e.maskText(decision.Reason))
		return &toolapi.ToolResult{
			Content: []toolapi.Content{{
				Type: "text",
				Text: fmt.Sprintf("Rules of engagement (%s) rejected this tool call: %s\n\n%s",
					decision.Rule, decision.Reason, roeRemedy(decision.Rule)),
			}},
			IsError: true,
		}, nil
	}

	if blocked := e.localTransportRefusal(ctx, toolName); blocked != nil {
		return blocked, nil
	}
	cmd := sandbox.Command(ctx, e.sandboxConfigFor(ctx), toolConfig.Command, cmdArgs...)

	e.logger.Info("Executing security tool",
		zap.String("tool", toolName),
		zap.Strings("args", e.maskArgv(toolName, cmdArgs)),
	)

	output, err := cmd.CombinedOutput()
	if err != nil {

		exitCode := getExitCode(err)
		if exitCode != nil && toolConfig.AllowedExitCodes != nil {
			for _, allowedCode := range toolConfig.AllowedExitCodes {
				if *exitCode == allowedCode {
					e.logger.Info("Tool execution completed (exit code in allowed list)",
						zap.String("tool", toolName),
						zap.Int("exitCode", *exitCode),
						zap.String("output", e.maskText(string(output))),
					)
					return &toolapi.ToolResult{
						Content: []toolapi.Content{
							{
								Type: "text",
								Text: string(output),
							},
						},
						IsError: false,
					}, nil
				}
			}
		}

		noteExecFailure(ctx, exitCode, errors.Is(ctx.Err(), context.DeadlineExceeded))
		e.logger.Error("Tool execution failed",
			zap.String("tool", toolName),
			zap.Error(err),
			zap.Int("exitCode", getExitCodeValue(err)),
			zap.String("output", e.maskText(string(output))),
		)
		return &toolapi.ToolResult{
			Content: []toolapi.Content{
				{
					Type: "text",
					Text: fmt.Sprintf("Tool execution failed: %v\nOutput: %s", err, e.failureOutput(toolName, output)),
				},
			},
			IsError: true,
		}, nil
	}

	e.logger.Info("Tool execution succeeded",
		zap.String("tool", toolName),
		zap.String("output", e.maskText(string(output))),
	)

	return &toolapi.ToolResult{
		Content: []toolapi.Content{
			{
				Type: "text",
				Text: string(output),
			},
		},
		IsError: false,
	}, nil
}

func (e *Executor) RegisterTools(mcpServer *mcp.Server) {
	e.logger.Info("Starting tool registration",
		zap.Int("totalTools", len(e.config.Tools)),
		zap.Int("enabledTools", len(e.toolIndex)),
	)

	e.buildToolIndex()

	for i, toolConfig := range e.config.Tools {
		if !toolConfig.Enabled {
			e.logger.Debug("Skipping disabled tool",
				zap.String("tool", toolConfig.Name),
			)
			continue
		}

		toolName := toolConfig.Name
		toolConfigCopy := toolConfig

		useFullDescription := strings.TrimSpace(strings.ToLower(e.config.ToolDescriptionMode)) == "full"
		shortDesc := toolConfigCopy.ShortDescription
		if shortDesc == "" {

			desc := toolConfigCopy.Description
			if len(desc) > 10000 {
				if idx := strings.Index(desc, "\n"); idx > 0 && idx < 10000 {
					shortDesc = strings.TrimSpace(desc[:idx])
				} else {
					shortDesc = desc[:10000] + "..."
				}
			} else {
				shortDesc = desc
			}
		}
		if useFullDescription {
			shortDesc = ""
		}

		desc := toolConfigCopy.Description
		if ids := toolmap.Techniques(toolName); len(ids) > 0 {
			desc += "\n\nATT&CK techniques: " + strings.Join(ids, ", ")
		}

		tool := toolapi.Tool{
			Name:             toolConfigCopy.Name,
			Description:      desc,
			ShortDescription: shortDesc,
			InputSchema:      e.buildInputSchema(&toolConfigCopy),
		}

		handler := func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
			e.logger.Info("Tool handler called",
				zap.String("toolName", toolName),
				zap.Any("args", args),
			)
			res, err := e.ExecuteTool(ctx, toolName, args)
			e.maybeWrapUntrusted(toolName, res)
			return res, err
		}

		mcpServer.RegisterTool(tool, handler)
		e.logger.Info("Security tool registered successfully",
			zap.String("tool", toolConfigCopy.Name),
			zap.String("command", toolConfigCopy.Command),
			zap.Int("index", i),
		)

		for _, alias := range toolConfigCopy.Aliases {
			aliasTool := toolapi.Tool{
				Name:             alias,
				Description:      desc,
				ShortDescription: "[deprecated alias for " + toolName + "] " + shortDesc,
				InputSchema:      e.buildInputSchema(&toolConfigCopy),
			}
			mcpServer.RegisterTool(aliasTool, handler)
			e.logger.Info("Registered tool transition alias",
				zap.String("alias", alias),
				zap.String("canonical", toolName),
			)
		}
	}

	e.logger.Info("Tool registration completed",
		zap.Int("registeredCount", len(e.config.Tools)),
	)
}

func (e *Executor) buildCommandArgs(toolName string, toolConfig *config.ToolConfig, args map[string]interface{}) []string {
	cmdArgs := make([]string, 0)

	if len(toolConfig.Parameters) > 0 {

		hasScanType := false
		var scanTypeValue string
		if scanType, ok := args["scan_type"].(string); ok && scanType != "" {
			hasScanType = true
			scanTypeValue = scanType
		}

		if !hasScanType || toolName != "nmap" {
			cmdArgs = append(cmdArgs, toolConfig.Args...)
		}

		positionalParams := make([]config.ParameterConfig, 0)
		flagParams := make([]config.ParameterConfig, 0)

		for _, param := range toolConfig.Parameters {
			if param.Position != nil {
				positionalParams = append(positionalParams, param)
			} else {
				flagParams = append(flagParams, param)
			}
		}

		for _, param := range positionalParams {
			if param.Name == "additional_args" || param.Name == "scan_type" || param.Name == "action" {
				continue
			}
			if param.Position != nil && *param.Position == 0 {
				value := e.getParamValue(args, param)
				if value == nil && param.Default != nil {
					value = param.Default
				}
				if value != nil {
					cmdArgs = append(cmdArgs, e.formatParamValue(param, value))
				}
				break
			}
		}

		for _, param := range flagParams {

			if param.Name == "additional_args" || param.Name == "scan_type" || param.Name == "action" {
				continue
			}

			value := e.getParamValue(args, param)
			if value == nil {
				if param.Required {

					e.logger.Warn("Missing required flag parameter",
						zap.String("tool", toolName),
						zap.String("param", param.Name),
					)
					return []string{}
				}
				continue
			}

			if param.Type == "bool" {
				var boolVal bool
				var ok bool
				switch v := value.(type) {
				case bool:
					boolVal, ok = v, true
				case float64:
					boolVal, ok = v != 0, true
				case int:
					boolVal, ok = v != 0, true
				case string:
					boolVal, ok = v == "true" || v == "1" || v == "yes", true
				}

				if ok {
					if !boolVal {
						continue
					}

					if param.Flag != "" {
						cmdArgs = append(cmdArgs, param.Flag)
					}
					continue
				}
			}

			format := param.Format
			if format == "" {
				format = "flag"
			}

			switch format {
			case "flag":

				if param.Flag != "" {
					cmdArgs = append(cmdArgs, param.Flag)
				}
				formattedValue := e.formatParamValue(param, value)
				if formattedValue != "" {
					cmdArgs = append(cmdArgs, formattedValue)
				}
			case "combined":

				if param.Flag != "" {
					cmdArgs = append(cmdArgs, fmt.Sprintf("%s=%s", param.Flag, e.formatParamValue(param, value)))
				} else {
					cmdArgs = append(cmdArgs, e.formatParamValue(param, value))
				}
			case "repeated-flag":

				delim := param.Delimiter
				if delim == "" {
					delim = ";"
				}
				for _, tok := range strings.Split(e.formatParamValue(param, value), delim) {
					tok = strings.TrimSpace(tok)
					if tok == "" {
						continue
					}
					if param.Flag != "" {
						cmdArgs = append(cmdArgs, param.Flag)
					}
					cmdArgs = append(cmdArgs, tok)
				}
			case "template":

				if param.Template != "" {
					template := param.Template
					template = strings.ReplaceAll(template, "{flag}", param.Flag)
					template = strings.ReplaceAll(template, "{value}", e.formatParamValue(param, value))
					template = strings.ReplaceAll(template, "{name}", param.Name)
					cmdArgs = append(cmdArgs, strings.Fields(template)...)
				} else {

					if param.Flag != "" {
						cmdArgs = append(cmdArgs, param.Flag)
					}
					cmdArgs = append(cmdArgs, e.formatParamValue(param, value))
				}
			case "positional":

				cmdArgs = append(cmdArgs, e.formatParamValue(param, value))
			default:

				cmdArgs = append(cmdArgs, e.formatParamValue(param, value))
			}
		}

		maxPosition := -1
		for _, param := range positionalParams {
			if param.Position != nil && *param.Position > maxPosition {
				maxPosition = *param.Position
			}
		}

		for i := 0; i <= maxPosition; i++ {
			if i == 0 {
				continue
			}
			for _, param := range positionalParams {

				if param.Name == "additional_args" || param.Name == "scan_type" || param.Name == "action" {
					continue
				}

				if param.Position != nil && *param.Position == i {
					value := e.getParamValue(args, param)
					if value == nil {
						if param.Required {

							e.logger.Warn("Missing required positional parameter",
								zap.String("tool", toolName),
								zap.String("param", param.Name),
								zap.Int("position", *param.Position),
							)
							return []string{}
						}

						if param.Default != nil {
							value = param.Default
						} else {

							break
						}
					}

					if value != nil {
						cmdArgs = append(cmdArgs, e.formatParamValue(param, value))
					}
					break
				}
			}

		}

		if additionalArgs, ok := args["additional_args"].(string); ok && additionalArgs != "" {

			additionalArgsList := e.parseAdditionalArgs(additionalArgs)
			cmdArgs = append(cmdArgs, additionalArgsList...)
		}

		if hasScanType {
			scanTypeArgs := e.parseAdditionalArgs(scanTypeValue)
			cmdArgs = append(cmdArgs, scanTypeArgs...)
		}

		return cmdArgs
	}

	cmdArgs = append(cmdArgs, toolConfig.Args...)

	for key, value := range args {
		if key == "_tool_name" {
			continue
		}

		cmdArgs = append(cmdArgs, fmt.Sprintf("--%s", key))
		if strValue, ok := value.(string); ok {
			cmdArgs = append(cmdArgs, strValue)
		} else {
			cmdArgs = append(cmdArgs, fmt.Sprintf("%v", value))
		}
	}

	return cmdArgs
}

// applyOpsecUserAgent injects a normalized User-Agent when the active opsec
// posture requests UA normalization and the tool declares a UA flag. It is
// additive and default-off, and never overrides a User-Agent the caller already
// set (via the tool's own flag or through additional_args) — the loudest web
// tell (opsecprofile web-tool-user-agent) made changeable without surprising
// the operator.
func (e *Executor) applyOpsecUserAgent(ctx context.Context, toolConfig *config.ToolConfig, args map[string]interface{}, cmdArgs []string) []string {
	if toolConfig == nil || toolConfig.Opsec == nil {
		return cmdArgs
	}
	flag := strings.TrimSpace(toolConfig.Opsec.UAFlag)
	if flag == "" {
		return cmdArgs
	}
	ua := opsecprofile.EffectiveUserAgent(ctx)
	if ua == "" {
		return cmdArgs
	}

	// Never override a UA the caller already supplied.
	for _, a := range cmdArgs {
		if a == flag {
			return cmdArgs
		}
	}
	if add, ok := args["additional_args"].(string); ok && strings.Contains(add, flag) {
		return cmdArgs
	}

	tmpl := strings.TrimSpace(toolConfig.Opsec.UATemplate)
	if tmpl == "" {
		tmpl = "{ua}"
	}
	if profile, ok := opsecprofile.VantageProfileFromContext(ctx); ok {
		tmpl = opsecprofile.ShapeHeaderTemplate(tmpl, profile)
	}
	rendered := strings.ReplaceAll(tmpl, "{ua}", ua)
	e.logger.Debug("opsec: normalizing user-agent",
		zap.String("tool", toolConfig.Name), zap.String("flag", flag))
	return append(cmdArgs, flag, rendered)
}

func (e *Executor) parseAdditionalArgs(argsStr string) []string {
	if argsStr == "" {
		return []string{}
	}

	result := make([]string, 0)
	var current strings.Builder
	inQuotes := false
	var quoteChar rune
	escapeNext := false

	runes := []rune(argsStr)
	for i := 0; i < len(runes); i++ {
		r := runes[i]

		if escapeNext {
			current.WriteRune(r)
			escapeNext = false
			continue
		}

		if r == '\\' {

			if i+1 < len(runes) && (runes[i+1] == '"' || runes[i+1] == '\'') {

				i++
				current.WriteRune(runes[i])
			} else {

				escapeNext = true
				current.WriteRune(r)
			}
			continue
		}

		if !inQuotes && (r == '"' || r == '\'') {
			inQuotes = true
			quoteChar = r
			continue
		}

		if inQuotes && r == quoteChar {
			inQuotes = false
			quoteChar = 0
			continue
		}

		if !inQuotes && (r == ' ' || r == '\t' || r == '\n') {
			if current.Len() > 0 {
				result = append(result, current.String())
				current.Reset()
			}
			continue
		}

		current.WriteRune(r)
	}

	if current.Len() > 0 {
		result = append(result, current.String())
	}

	if len(result) == 0 {
		result = strings.Fields(argsStr)
	}

	return result
}

func (e *Executor) getParamValue(args map[string]interface{}, param config.ParameterConfig) interface{} {

	if value, ok := args[param.Name]; ok && value != nil {
		return value
	}

	if param.Required {
		return nil
	}

	return param.Default
}

func (e *Executor) formatParamValue(param config.ParameterConfig, value interface{}) string {
	switch param.Type {
	case "bool":

		if boolVal, ok := value.(bool); ok {
			return fmt.Sprintf("%v", boolVal)
		}
		return "false"
	case "array":

		if arr, ok := value.([]interface{}); ok {
			strs := make([]string, 0, len(arr))
			for _, item := range arr {
				strs = append(strs, fmt.Sprintf("%v", item))
			}
			return strings.Join(strs, ",")
		}
		return fmt.Sprintf("%v", value)
	case "object":

		if jsonBytes, err := json.Marshal(value); err == nil {
			return string(jsonBytes)
		}

		return fmt.Sprintf("%v", value)
	default:
		formattedValue := fmt.Sprintf("%v", value)

		if param.Name == "ports" {

			formattedValue = strings.ReplaceAll(formattedValue, " ", "")
		}
		return formattedValue
	}
}

func (e *Executor) isBackgroundCommand(command string) bool {

	command = strings.TrimSpace(command)
	if command == "" {
		return false
	}

	inSingleQuote := false
	inDoubleQuote := false
	escaped := false
	lastAmpersandPos := -1

	for i, r := range command {
		if escaped {
			escaped = false
			continue
		}
		if r == '\\' {
			escaped = true
			continue
		}
		if r == '\'' && !inDoubleQuote {
			inSingleQuote = !inSingleQuote
			continue
		}
		if r == '"' && !inSingleQuote {
			inDoubleQuote = !inDoubleQuote
			continue
		}
		if r == '&' && !inSingleQuote && !inDoubleQuote {

			isStandalone := false

			if i == 0 {
				isStandalone = true
			} else {
				prev := command[i-1]
				if prev == ' ' || prev == '\t' || prev == '\n' || prev == '\r' {
					isStandalone = true
				}
			}

			if isStandalone {
				if i == len(command)-1 {

					lastAmpersandPos = i
				} else {
					next := command[i+1]
					if next == ' ' || next == '\t' || next == '\n' || next == '\r' {

						lastAmpersandPos = i
					}
				}
			}
		}
	}

	if lastAmpersandPos == -1 {
		return false
	}

	afterAmpersand := strings.TrimSpace(command[lastAmpersandPos+1:])
	if afterAmpersand == "" {

		beforeAmpersand := strings.TrimSpace(command[:lastAmpersandPos])
		return beforeAmpersand != ""
	}

	return false
}

func (e *Executor) executeSystemCommand(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {

	command, ok := args["command"].(string)
	if !ok {
		return &toolapi.ToolResult{
			Content: []toolapi.Content{
				{
					Type: "text",
					Text: "Error: missing command parameter",
				},
			},
			IsError: true,
		}, nil
	}

	if command == "" {
		return &toolapi.ToolResult{
			Content: []toolapi.Content{
				{
					Type: "text",
					Text: "Error: command parameter cannot be empty",
				},
			},
			IsError: true,
		}, nil
	}

	if blocked := e.gateCommand(ctx, "exec", command); blocked != nil {
		return blocked, nil
	}

	e.logger.Warn("Executing system command",
		zap.String("command", e.maskText(command)),
	)

	shell := "sh"
	if s, ok := args["shell"].(string); ok && s != "" {
		shell = s
	}

	workDir := ""
	if wd, ok := args["workdir"].(string); ok && wd != "" {
		workDir = wd
	}

	isBackground := e.isBackgroundCommand(command)

	if blocked := e.localTransportRefusal(ctx, "exec"); blocked != nil {
		return blocked, nil
	}
	placeholder, secretValue, hasSecret := sensitiveValueFromContext(ctx)
	if hasSecret && isBackground {
		return &toolapi.ToolResult{
			Content: []toolapi.Content{{Type: "text", Text: "Captured-secret use cannot run in the background; run one foreground command."}},
			IsError: true,
		}, nil
	}
	runCommand := command
	sbx := e.sandboxConfigFor(ctx)
	if hasSecret {
		runCommand = strings.ReplaceAll(command, placeholder, "${HARNESS_CAPTURED_SECRET}")
		sbx.Env = append(sbx.Env, "HARNESS_CAPTURED_SECRET="+secretValue)
	}
	cmd := sandbox.ShellCommand(ctx, sbx, shell, runCommand, workDir)

	e.logger.Info("Executing system command",
		zap.String("command", e.maskText(command)),
		zap.String("shell", shell),
		zap.String("workdir", workDir),
		zap.Bool("isBackground", isBackground),
	)

	if isBackground {

		commandWithoutAmpersand := strings.TrimSuffix(strings.TrimSpace(command), "&")
		commandWithoutAmpersand = strings.TrimSpace(commandWithoutAmpersand)

		pidCommand := fmt.Sprintf("%s & pid=$!; echo $pid", commandWithoutAmpersand)

		pidCmd := sandbox.ShellCommand(ctx, e.sandboxConfigFor(ctx), shell, pidCommand, workDir)

		stdout, err := pidCmd.StdoutPipe()
		if err != nil {
			e.logger.Error("Failed to create stdout pipe",
				zap.String("command", e.maskText(command)),
				zap.Error(err),
			)

			if err := pidCmd.Start(); err != nil {
				return &toolapi.ToolResult{
					Content: []toolapi.Content{
						{
							Type: "text",
							Text: fmt.Sprintf("Failed to start background command: %v", err),
						},
					},
					IsError: true,
				}, nil
			}
			pid := pidCmd.Process.Pid
			go func() {
				if err := pidCmd.Wait(); err != nil {
					e.logger.Warn("Background command exited with an error",
						zap.String("command", e.maskText(command)),
						zap.Error(err),
					)
				}
			}()
			return &toolapi.ToolResult{
				Content: []toolapi.Content{
					{
						Type: "text",
						Text: fmt.Sprintf("Background command started\nCommand: %s\nProcess ID: %d (may be inaccurate, failed to get PID)\n\nNote: The background process will continue running and will not be waited on.", command, pid),
					},
				},
				IsError: false,
			}, nil
		}

		if err := pidCmd.Start(); err != nil {
			stdout.Close()
			e.logger.Error("Failed to start background command",
				zap.String("command", e.maskText(command)),
				zap.Error(err),
			)
			return &toolapi.ToolResult{
				Content: []toolapi.Content{
					{
						Type: "text",
						Text: fmt.Sprintf("Failed to start background command: %v", err),
					},
				},
				IsError: true,
			}, nil
		}

		reader := bufio.NewReader(stdout)
		pidLine, err := reader.ReadString('\n')
		stdout.Close()

		var actualPid int
		if err != nil && err != io.EOF {
			e.logger.Warn("Failed to read background process PID",
				zap.String("command", e.maskText(command)),
				zap.Error(err),
			)

			actualPid = pidCmd.Process.Pid
		} else {

			pidStr := strings.TrimSpace(pidLine)
			if parsedPid, err := strconv.Atoi(pidStr); err == nil {
				actualPid = parsedPid
			} else {
				e.logger.Warn("Failed to parse background process PID",
					zap.String("command", e.maskText(command)),
					zap.String("pidLine", e.maskText(pidStr)),
					zap.Error(err),
				)

				actualPid = pidCmd.Process.Pid
			}
		}

		go func() {
			if err := pidCmd.Wait(); err != nil {
				e.logger.Debug("Background command shell process completed",
					zap.String("command", e.maskText(command)),
					zap.Error(err),
				)
			}
		}()

		e.logger.Info("Background command started",
			zap.String("command", e.maskText(command)),
			zap.Int("actualPid", actualPid),
		)

		return &toolapi.ToolResult{
			Content: []toolapi.Content{
				{
					Type: "text",
					Text: fmt.Sprintf("Background command started\nCommand: %s\nProcess ID: %d\n\nNote: The background process will continue running and will not be waited on.", command, actualPid),
				},
			},
			IsError: false,
		}, nil
	}

	output, err := cmd.CombinedOutput()
	sanitize := func(s string) string {
		if hasSecret {
			return strings.ReplaceAll(s, secretValue, "[REDACTED]")
		}
		return s
	}
	if err != nil {
		failure := sanitize(e.failureOutput("exec", output))
		e.logger.Error("System command execution failed",
			zap.String("command", e.maskText(command)),
			zap.Error(err),
			zap.String("output", sanitize(e.maskText(string(output)))),
		)
		return &toolapi.ToolResult{
			Content: []toolapi.Content{
				{
					Type: "text",
					Text: fmt.Sprintf("Command execution failed: %v\nOutput: %s", err, failure),
				},
			},
			IsError: true,
		}, nil
	}

	e.logger.Info("System command executed successfully",
		zap.String("command", e.maskText(command)),
		zap.String("output_length", fmt.Sprintf("%d", len(output))),
	)

	return &toolapi.ToolResult{
		Content: []toolapi.Content{
			{
				Type: "text",
				Text: sanitize(string(output)),
			},
		},
		IsError: false,
	}, nil
}

func (e *Executor) executeInternalTool(ctx context.Context, toolName string, command string, args map[string]interface{}) (*toolapi.ToolResult, error) {

	internalToolType := strings.TrimPrefix(command, "internal:")

	e.logger.Info("Executing internal tool",
		zap.String("toolName", toolName),
		zap.String("internalToolType", internalToolType),
		zap.Any("args", args),
	)

	switch internalToolType {
	case "query_execution_result":
		return e.executeQueryExecutionResult(ctx, args)
	default:
		return &toolapi.ToolResult{
			Content: []toolapi.Content{
				{
					Type: "text",
					Text: fmt.Sprintf("Error: unknown internal tool type: %s", internalToolType),
				},
			},
			IsError: true,
		}, nil
	}
}

func (e *Executor) executeQueryExecutionResult(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {

	executionID, ok := args["execution_id"].(string)
	if !ok || executionID == "" {
		return &toolapi.ToolResult{
			Content: []toolapi.Content{
				{
					Type: "text",
					Text: "Error: execution_id parameter is required and cannot be empty",
				},
			},
			IsError: true,
		}, nil
	}

	page := 1
	if p, ok := args["page"].(float64); ok {
		page = int(p)
	}
	if page < 1 {
		page = 1
	}

	limit := 100
	if l, ok := args["limit"].(float64); ok {
		limit = int(l)
	}
	if limit < 1 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}

	search := ""
	if s, ok := args["search"].(string); ok {
		search = s
	}

	filter := ""
	if f, ok := args["filter"].(string); ok {
		filter = f
	}

	useRegex := false
	if r, ok := args["use_regex"].(bool); ok {
		useRegex = r
	}

	if e.resultStorage == nil {
		return &toolapi.ToolResult{
			Content: []toolapi.Content{
				{
					Type: "text",
					Text: "Error: result storage not initialized",
				},
			},
			IsError: true,
		}, nil
	}

	text, metadata, err := e.resultStorage.GetResult(ctx, executionID)
	if err != nil {
		return queryError("Query failed: %v", err), nil
	}
	lines := splitLines(text)
	metadata.TotalSize, metadata.TotalLines = len(text), len(lines)
	if filter != "" {
		if lines, err = matchLines(lines, filter, useRegex); err != nil {
			return queryError("Filter failed: %v", err), nil
		}
	}
	if search != "" {
		if lines, err = matchLines(lines, search, useRegex); err != nil {
			return queryError("Search failed: %v", err), nil
		}
	}
	resultPage := paginateLines(lines, page, limit)

	var sb strings.Builder
	fmt.Fprintf(&sb, "Query Results (Execution ID: %s)\n", executionID)

	fmt.Fprintf(&sb, "Tool: %s | Size: %d bytes (%.2f KB) | Total lines: %d\n",
		metadata.ToolName, metadata.TotalSize, float64(metadata.TotalSize)/1024, metadata.TotalLines)

	fmt.Fprintf(&sb, "Page %d/%d, %d lines per page, %d lines total\n\n",
		resultPage.Page, resultPage.TotalPages, resultPage.Limit, resultPage.TotalLines)

	if len(resultPage.Lines) == 0 {
		sb.WriteString("No matching results found.\n")
	} else {
		for i, line := range resultPage.Lines {
			lineNum := (resultPage.Page-1)*resultPage.Limit + i + 1
			fmt.Fprintf(&sb, "%d: %s\n", lineNum, line)
		}
	}

	sb.WriteString("\n")
	if resultPage.Page < resultPage.TotalPages {
		fmt.Fprintf(&sb, "Hint: use page=%d to view the next page", resultPage.Page+1)
		if search != "" {
			fmt.Fprintf(&sb, ", or use search=\"%s\" to continue searching", search)
			if useRegex {
				sb.WriteString(" (regex mode)")
			}
		}
		if filter != "" {
			fmt.Fprintf(&sb, ", or use filter=\"%s\" to continue filtering", filter)
			if useRegex {
				sb.WriteString(" (regex mode)")
			}
		}
		sb.WriteString("\n")
	}

	return &toolapi.ToolResult{
		Content: []toolapi.Content{
			{
				Type: "text",
				Text: sb.String(),
			},
		},
		IsError: false,
	}, nil
}

func queryError(format string, args ...any) *toolapi.ToolResult {
	return &toolapi.ToolResult{
		Content: []toolapi.Content{{Type: "text", Text: fmt.Sprintf(format, args...)}},
		IsError: true,
	}
}

// splitLines splits stored output into lines, ignoring trailing newlines.
func splitLines(text string) []string {
	text = strings.TrimRight(text, "\n")
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

// matchLines keeps the lines that contain pattern, or match it as a regular
// expression when useRegex is set.
func matchLines(lines []string, pattern string, useRegex bool) ([]string, error) {
	match := func(l string) bool { return strings.Contains(l, pattern) }
	if useRegex {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("invalid regular expression: %w", err)
		}
		match = re.MatchString
	}
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		if match(l) {
			out = append(out, l)
		}
	}
	return out, nil
}

func paginateLines(lines []string, page int, limit int) *ResultPage {
	totalLines := len(lines)
	totalPages := (totalLines + limit - 1) / limit
	if page < 1 {
		page = 1
	}
	if page > totalPages && totalPages > 0 {
		page = totalPages
	}

	start := (page - 1) * limit
	end := start + limit
	if end > totalLines {
		end = totalLines
	}

	var pageLines []string
	if start < totalLines {
		pageLines = lines[start:end]
	} else {
		pageLines = []string{}
	}

	return &ResultPage{
		Lines:      pageLines,
		Page:       page,
		Limit:      limit,
		TotalLines: totalLines,
		TotalPages: totalPages,
	}
}

func (e *Executor) buildInputSchema(toolConfig *config.ToolConfig) map[string]interface{} {
	schema := map[string]interface{}{
		"type":       "object",
		"properties": map[string]interface{}{},
		"required":   []string{},
	}

	if len(toolConfig.Parameters) > 0 {
		properties := make(map[string]interface{})
		required := []string{}

		for _, param := range toolConfig.Parameters {

			if strings.TrimSpace(param.Name) == "" {
				e.logger.Debug("Skipping parameter with empty name",
					zap.String("tool", toolConfig.Name),
					zap.String("type", param.Type),
				)
				continue
			}

			openAIType := e.convertToOpenAIType(param.Type)

			prop := map[string]interface{}{
				"type":        openAIType,
				"description": param.Description,
			}

			if openAIType == "array" {
				itemType := e.convertToOpenAIType(param.Items)
				prop["items"] = map[string]interface{}{"type": itemType}
			}

			if param.Default != nil {
				prop["default"] = param.Default
			}

			if len(param.Options) > 0 {
				prop["enum"] = param.Options
			}
			if param.Min != nil {
				prop["minimum"] = *param.Min
			}
			if param.Max != nil {
				prop["maximum"] = *param.Max
			}

			properties[param.Name] = prop

			if param.Required {
				required = append(required, param.Name)
			}
		}

		schema["properties"] = properties
		schema["required"] = required
		return schema
	}

	e.logger.Warn("Tool has no parameter configuration defined, returning empty schema",
		zap.String("tool", toolConfig.Name),
	)
	return schema
}

func (e *Executor) convertToOpenAIType(configType string) string {

	if strings.TrimSpace(configType) == "" {
		return "string"
	}
	switch configType {
	case "bool":
		return "boolean"
	case "int", "integer":
		return "number"
	case "float", "double":
		return "number"
	case "string", "array", "object":
		return configType
	case paramWorkspacePath:
		return "string"
	default:

		e.logger.Warn("Unknown parameter type, using original type",
			zap.String("type", configType),
		)
		return configType
	}
}

func getExitCode(err error) *int {
	if err == nil {
		return nil
	}
	if exitError, ok := err.(*exec.ExitError); ok {
		if exitError.ProcessState != nil {
			exitCode := exitError.ExitCode()
			return &exitCode
		}
	}
	return nil
}

func getExitCodeValue(err error) int {
	if code := getExitCode(err); code != nil {
		return *code
	}
	return -1
}

// evaluatePolicy is the gate for every call: the engagement's scope, time
// window and rate limits first, which nothing overrides; then the operator's
// intercept rules; then, for what the rules did not decide, the engagement's
// approval clauses.
func (e *Executor) evaluatePolicy(ctx context.Context, toolName string, argv []string, call intercept.Call) sandbox.Decision {
	scope, engagementID := sandbox.ScopeFromContext(ctx)
	policy := !scope.IsEmpty() || scope.HasPolicy()
	rules := e.interceptRules != nil && engagementID > 0
	if !policy && !rules {
		return sandbox.Decision{Allowed: true}
	}

	req := sandbox.Request{Tool: toolName, Argv: argv, At: time.Now()}
	if policy {
		if d := scope.Evaluate(req); !d.Allowed {
			return d
		}
		if d := e.rateLimiter.Allow(engagementID, toolName, scope.RateLimits, req.At); !d.Allowed {
			return d
		}
	}
	if rules {
		if d, final := e.interceptDecision(ctx, engagementID, call); final {
			return e.applyDeviationPolicy(ctx, d)
		}
	}
	return scope.NeedsApproval(req)
}

func roeRemedy(rule string) string {
	switch rule {
	case sandbox.RuleForbiddenTool:
		return "This tool is prohibited for this engagement. Use a different technique; do not attempt to reach the same capability another way."
	case sandbox.RuleDenyTarget:
		return "This target is explicitly excluded by the rules of engagement, even though it may sit inside an allowed range. Do not test it."
	case sandbox.RuleTimeWindow:
		return "Testing is only permitted inside the agreed window. Wait for the window to open; do not proceed outside it."
	case sandbox.RuleRateLimit:
		return "The engagement's agreed request rate has been reached. Slow down and retry shortly."
	case RuleInterceptDeny:
		return "An operator rule forbids this command. Do not retry it or reach the same effect another way; use a different technique or ask the operator to change the rule."
	case RuleInterceptUnavailable:
		return "The operator's command rules could not be checked, so nothing runs until they can. Report this to the operator."
	case RuleDeviationDenied:
		return "The signed Rules of Engagement refuse this kind of off-script action. Do not retry it; propose an amended RoE with propose_roe if it is needed."
	case RuleDeviationBudgetExhausted:
		return "The signed Rules of Engagement allow no more off-script actions. Stop and propose an amended RoE with propose_roe."
	case RuleDeviationUnavailable:
		return "The deviation policy could not be checked, so nothing off-script runs until it can. Report this to the operator."
	case sandbox.RuleOutOfAuthorization:
		return "The client's signed authorization does not cover this target, whatever the engagement's scope says. Do not test it; only the client can extend the authorization."
	case sandbox.RuleAuthorizationExpired:
		return "The client's signed authorization has expired, so no further testing runs under it. Stop and tell the operator."
	case RuleAntiForensics:
		return "The harness never erases or tampers with a target's records. Do not try another route to the same effect."
	case RuleCrossVantageReuse:
		return "This action replays captured material from another vantage. It needs an operator's approval for this use; do not retry it or route around the hold."
	default:
		return "The target is outside the active engagement's scope. Either widen the engagement's scope (start_engagement with a more permissive `scope`) or pick a target inside scope."
	}
}
