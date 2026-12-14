package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

// version is set at build time: -ldflags "-X main.version=v1.2.3".
var version = "dev"

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	a := newApp()
	defer a.close()
	args = a.takeGlobals(args)

	if len(args) == 0 {
		if !a.ui.interact {
			usage(os.Stdout)
			return 0
		}
		return a.menu()
	}

	cmd, rest := args[0], args[1:]
	switch cmd {
	case "help", "-h", "--help":
		usage(os.Stdout)
		return 0
	case "version", "--version":
		fmt.Println("harness-cli", version)
		return 0
	case "menu":
		return a.menu()
	case "doctor":
		return a.cmdDoctor(rest)
	case "up":
		return a.cmdUp(rest)
	case "down":
		return a.cmdDown(rest)
	case "logs":
		return a.cmdLogs(rest)
	case "status":
		return a.cmdStatus(rest)
	case "tools":
		return a.cmdTools(rest)
	case "run":
		return a.cmdRun(rest)
	case "engage", "engagement":
		return a.cmdEngage(rest)
	case "approvals", "inbox":
		return a.cmdApprovals(rest)
	case "authz", "authorization":
		return a.cmdAuthz(rest)
	case "profile":
		return a.cmdProfile(rest)
	case "signoff":
		return a.cmdSignoff(rest)
	case "loop":
		return a.cmdLoop(rest)
	case "setup":
		return a.cmdSetup(rest)
	case "smoke":
		return a.cmdSmoke(rest)
	case "probe", "probes":
		return a.cmdProbe(rest)
	case "bin", "tool-bin":
		return a.cmdBin(rest)
	case "dashboard", "app":
		return a.cmdDashboard(rest)
	default:
		a.ui.fail("unknown command %q", cmd)
		usage(os.Stderr)
		return 2
	}
}

// takeGlobals accepts the shared flags before the command, so both
// `harness-cli --json tools` and `harness-cli tools --json` work.
func (a *app) takeGlobals(args []string) []string {
	for len(args) > 0 {
		arg := args[0]
		switch {
		case arg == "--json":
			a.jsonOut = true
		case arg == "--yes":
			a.yes = true
		case arg == "--url" && len(args) > 1:
			a.baseURL = args[1]
			args = args[1:]
		case strings.HasPrefix(arg, "--url="):
			a.baseURL = strings.TrimPrefix(arg, "--url=")
		case arg == "--token" && len(args) > 1:
			a.token = args[1]
			args = args[1:]
		case strings.HasPrefix(arg, "--token="):
			a.token = strings.TrimPrefix(arg, "--token=")
		case arg == "--client-key" && len(args) > 1:
			a.client = args[1]
			args = args[1:]
		case strings.HasPrefix(arg, "--client-key="):
			a.client = strings.TrimPrefix(arg, "--client-key=")
		case arg == "--key" && len(args) > 1:
			a.keyPath = args[1]
			args = args[1:]
		case strings.HasPrefix(arg, "--key="):
			a.keyPath = strings.TrimPrefix(arg, "--key=")
		case arg == "--operator" && len(args) > 1:
			a.operator = args[1]
			args = args[1:]
		case strings.HasPrefix(arg, "--operator="):
			a.operator = strings.TrimPrefix(arg, "--operator=")
		default:
			return args
		}
		args = args[1:]
	}
	return args
}

func (a *app) flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(a.ui.out)
	fs.StringVar(&a.baseURL, "url", a.baseURL, "harness base URL")
	fs.StringVar(&a.tokenFlag, "token", "", "admin bearer token (default: HARNESS_HTTP_TOKEN or .env)")
	fs.StringVar(&a.clientFlag, "client-key", "", "client API key for /mcp and /tools/v1 (default: HARNESS_CLIENT_KEY or .env; auto-minted from the admin token)")
	fs.StringVar(&a.operator, "operator", a.operator, "operator name for decisions and sign-offs")
	fs.BoolVar(&a.jsonOut, "json", a.jsonOut, "machine-readable JSON output")
	fs.BoolVar(&a.yes, "yes", a.yes, "do not prompt; approve actions that are held")
	return fs
}

func usage(w *os.File) {
	fmt.Fprint(w, `tester-harness CLI

Usage:
  harness-cli                       interactive menu
  harness-cli <command> [flags]

Commands:
  doctor                            environment preflight (no server needed)
  up | down | logs                  drive docker compose
  status                            server health and engagements
  tools                             list tools
  run <tool> [--arg k=v]            call a tool (prompts for required args)
  engage start|list|finish|get      manage engagements
  approvals list|approve|deny       the held-action inbox
  authz list|create                 client authorizations
  profile fulltilt|inbox            pre-approve everything, or route to the inbox
  signoff keygen|enrol|roe|status   operator keys and signed RoEs
  loop status|lessons|derive|show|reject|rollback|adopt-prepare|adopt|targets|cards|card|compare
                                    the research loop: lessons, benchmark cards, signed adoption
  setup                             register MCP clients (OpenCode, Claude, Cursor)
  probe list|start|stop|logs|run|build|bundle   manage probe/client binaries
  bin <name> [args]                 run a local cmd/ binary with .env loaded
  smoke                             quick end-to-end check
  dashboard                         open the web console
  version | help

Global flags: --url --token --client-key --key --operator --json --yes
`)
}

func (a *app) timeout() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 10*time.Minute)
}

// --- interactive menu ------------------------------------------------------

func (a *app) menu() int {
	a.ui.banner(version)
	for {
		choice := a.ui.pick("What would you like to do?", []string{
			"Doctor / preflight",
			"Start the stack",
			"Stop the stack",
			"Status",
			"Engagements",
			"Tools",
			"Approvals inbox",
			"Authorization & profile",
			"Operator sign-off",
			"Connect a client (setup)",
			"Probes & clients",
			"Quick smoke test",
		})
		switch choice {
		case -1:
			a.ui.line(a.ui.dim("bye"))
			return 0
		case 0:
			a.menuDoctor()
		case 1:
			a.menuStack(true)
		case 2:
			a.menuStack(false)
		case 3:
			a.menuStatus()
		case 4:
			a.menuEngage()
		case 5:
			a.menuTools()
		case 6:
			a.menuApprovals()
		case 7:
			a.menuAuthz()
		case 8:
			a.menuSignoff()
		case 9:
			a.menuSetup()
		case 10:
			a.menuProbes()
		case 11:
			a.menuSmoke()
		}
	}
}

func (a *app) menuDoctor() {
	ctx, cancel := a.timeout()
	defer cancel()
	a.runDoctor(ctx, "config.yaml")
}

func (a *app) menuStack(start bool) {
	ctx, cancel := a.timeout()
	defer cancel()
	if start {
		if a.ui.askYes("build and start the stack now?", true) {
			a.runCompose(ctx, "up", "-d", "--build")
		}
		return
	}
	if a.ui.askYes("stop the stack (volumes are kept)?", false) {
		a.runCompose(ctx, "down")
	}
}

func (a *app) menuStatus() {
	ctx, cancel := a.timeout()
	defer cancel()
	a.printStatus(ctx)
}

func (a *app) menuEngage() {
	for {
		choice := a.ui.pick("Engagements", []string{"Start a new engagement", "List engagements", "Finish an engagement"})
		switch choice {
		case -1:
			return
		case 0:
			a.startEngagementInteractive()
		case 1:
			ctx, cancel := a.timeout()
			a.listEngagements(ctx)
			cancel()
		case 2:
			ctx, cancel := a.timeout()
			id := a.ui.ask("engagement id", "")
			if id != "" {
				if n, err := parseID(id); err != nil {
					a.ui.fail("%v", err)
				} else if err := a.finishEngagement(ctx, n, "aborted", "finished from harness-cli"); err != nil {
					a.ui.fail("%v", err)
				}
			}
			cancel()
		}
	}
}

func (a *app) menuTools() {
	ctx, cancel := a.timeout()
	defer cancel()
	a.runToolInteractive(ctx)
}

func (a *app) menuApprovals() {
	ctx, cancel := a.timeout()
	defer cancel()
	items := a.pendingApprovals(ctx, 0)
	if len(items) == 0 {
		a.ui.note("nothing is waiting for approval")
		return
	}
	rows := make([][]string, 0, len(items))
	for _, it := range items {
		rows = append(rows, []string{fmt.Sprint(it.ID), it.Tool, fmt.Sprint(it.EngagementID), truncate(it.Reason, 60)})
	}
	a.ui.table([]string{"id", "tool", "engagement", "reason"}, rows)
	idStr := a.ui.ask("decide which id (blank to leave)", "")
	if idStr == "" {
		return
	}
	id, err := parseID(idStr)
	if err != nil {
		a.ui.fail("%v", err)
		return
	}
	approve := a.ui.askYes("approve it?", true)
	if err := a.decideApproval(ctx, id, approve, "decided from harness-cli", a.keyPath); err != nil {
		a.ui.fail("%v", err)
		return
	}
	a.ui.ok("recorded decision for #%d", id)
}

func (a *app) menuAuthz() {
	for {
		choice := a.ui.pick("Authorization & profile", []string{"List authorizations", "Create an authorization", "Full-tilt profile (no prompts)", "Inbox profile (hold high-risk)"})
		switch choice {
		case -1:
			return
		case 0:
			ctx, cancel := a.timeout()
			a.listAuthz(ctx)
			cancel()
		case 1:
			a.createAuthzInteractive()
		case 2:
			a.profileFulltiltInteractive()
		case 3:
			ctx, cancel := a.timeout()
			if err := a.setProfileInbox(ctx); err != nil {
				a.ui.fail("%v", err)
			}
			cancel()
		}
	}
}

func (a *app) menuSignoff() {
	ctx, cancel := a.timeout()
	defer cancel()
	choice := a.ui.pick("Operator sign-off", []string{"Show operators", "Generate an operator key", "Sign the engagement's RoE"})
	switch choice {
	case 0:
		a.signoffStatus(ctx)
	case 1:
		path := a.ui.ask("key file", "operator.key")
		if err := a.signoffKeygen(path); err != nil {
			a.ui.fail("%v", err)
		}
	case 2:
		id := a.ui.ask("engagement id", "")
		n, err := parseID(id)
		if err != nil {
			a.ui.fail("%v", err)
			break
		}
		if err := a.signoffRoE(ctx, n, "operator.key", "authorise the engagement's Rules of Engagement"); err != nil {
			a.ui.fail("%v", err)
		}
	}
}

func (a *app) menuSetup() {
	url := a.ui.ask("harness URL", a.baseURL)
	a.baseURL = url
	scope := "project"
	if a.ui.askYes("write user-level (global) config instead of the project?", false) {
		scope = "global"
	}
	if err := a.runSetup(scope, nil); err != nil {
		a.ui.fail("%v", err)
	}
}

func (a *app) menuSmoke() {
	ctx, cancel := a.timeout()
	defer cancel()
	a.runSmoke(ctx, 0, "", "", "")
}
