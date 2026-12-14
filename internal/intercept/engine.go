package intercept

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// Call is one tool call as the gate sees it.
type Call struct {
	Tool string
	// Args are a registered tool's arguments; the tool name is the program.
	Args []string
	// Line is the command line of a shell tool (exec, tmux-send). When set,
	// every simple command in it is judged on its own.
	Line string
}

// Options controls commands no rule decides.
type Options struct {
	// Strict asks about every such command.
	Strict bool
	// HighRisk reports a program or tool that needs approval unless a rule
	// allows it.
	HighRisk func(name string) bool
}

// Verdict is the outcome for a whole call: the strictest outcome of its
// commands.
type Verdict struct {
	Action Action
	// Rule is the deciding rule; nil when the fallback decided.
	Rule   *Rule
	Reason string
	// Decided is true when rules decided every command, so no fallback applies
	// and the caller's own approval policy is superseded.
	Decided bool
}

// Evaluate judges call against rules, which must be in evaluation order. Each
// simple command takes the first rule that matches it, or the fallback; the
// call gets the strictest result. A rule that does not compile is an error,
// so the caller can fail closed.
func Evaluate(rules []Rule, call Call, opt Options) (Verdict, error) {
	compiled, err := compileRules(rules)
	if err != nil {
		return Verdict{Action: Deny}, err
	}
	cmds := callCommands(call)

	out := Verdict{Action: Allow, Decided: true}
	judged := false
	for _, c := range cmds {
		v, ok := decide(compiled, c)
		if !ok {
			if c.wrapper {
				continue
			}
			v = fallback(c, opt)
		}
		if !judged || rank(v.Action) > rank(out.Action) {
			v.Decided = out.Decided && v.Decided
			out = v
		} else {
			out.Decided = out.Decided && v.Decided
		}
		judged = true
	}
	if !judged || (out.Action == Allow && !out.Decided) {
		return Verdict{Action: Allow, Decided: judged && out.Decided}, nil
	}
	return out, nil
}

func rank(a Action) int {
	switch a {
	case Deny:
		return 2
	case Ask:
		return 1
	}
	return 0
}

// callCommands returns the commands of call. A shell tool is itself a
// wrapper around the commands of its line.
func callCommands(call Call) []command {
	if call.Line == "" {
		ws := make([]word, 0, len(call.Args)+1)
		ws = append(ws, word{text: call.Tool})
		for _, a := range call.Args {
			ws = append(ws, word{text: a})
		}
		return []command{{words: ws}}
	}
	cmds := []command{{words: []word{{text: call.Tool}}, wrapper: true}}
	return append(cmds, parseLine(call.Line, 0)...)
}

type compiledRule struct {
	Rule
	argv []string
	re   *regexp.Regexp
}

var regexCache sync.Map // pattern -> *regexp.Regexp

func compileRules(rules []Rule) ([]compiledRule, error) {
	out := make([]compiledRule, 0, len(rules))
	for _, r := range rules {
		c := compiledRule{Rule: r}
		var err error
		switch r.MatchType {
		case MatchTool:
			err = validateToolGlob(r.Pattern)
		case MatchArgv:
			c.argv, err = ParseArgvPattern(r.Pattern)
		case MatchRegex:
			if re, ok := regexCache.Load(r.Pattern); ok {
				c.re = re.(*regexp.Regexp)
			} else if c.re, err = CompileRegex(r.Pattern); err == nil {
				regexCache.Store(r.Pattern, c.re)
			}
		default:
			err = invalid("match_type %q is not tool, argv or regex", r.MatchType)
		}
		if err != nil {
			return nil, fmt.Errorf("intercept rule %d (%s): %w", r.ID, r.Name, err)
		}
		out = append(out, c)
	}
	return out, nil
}

func decide(rules []compiledRule, c command) (Verdict, bool) {
	for i := range rules {
		r := &rules[i]
		if !r.matches(c) {
			continue
		}
		reason := fmt.Sprintf("rule %q matched `%s`", r.Name, clip(c.text()))
		if r.Reason != "" {
			reason += ": " + r.Reason
		}
		rule := r.Rule
		return Verdict{Action: r.Action, Rule: &rule, Reason: reason, Decided: true}, true
	}
	return Verdict{}, false
}

// matches reports whether r applies to c. Only literal words can match a tool
// or argv rule, and an allow regex needs a fully literal command: nothing
// computed at run time is ever allowed by a rule. An allow also needs a
// trusted program path. Deny and ask regexes also search the command's
// pipeline, which shows what it is piped into.
func (r *compiledRule) matches(c command) bool {
	if r.Action == Allow && !c.trusted() {
		return false
	}
	switch r.MatchType {
	case MatchTool:
		prog, ok := c.program()
		if !ok {
			return false
		}
		m, _ := path.Match(strings.ToLower(r.Pattern), strings.ToLower(prog))
		return m
	case MatchArgv:
		if len(c.words) < len(r.argv) {
			return false
		}
		for i, tok := range r.argv {
			w := c.words[i]
			if w.dynamic || (i == 0 && basename(w.text) != tok) || (i > 0 && w.text != tok) {
				return false
			}
		}
		return true
	case MatchRegex:
		if r.Action == Allow {
			return !slices.ContainsFunc(c.words, func(w word) bool { return w.dynamic }) &&
				r.re.MatchString(c.text())
		}
		return r.re.MatchString(c.text()) || (c.pipeline != "" && r.re.MatchString(c.pipeline))
	}
	return false
}

func fallback(c command, opt Options) Verdict {
	prog, literal := c.program()
	switch {
	case !literal:
		return Verdict{Action: Ask, Reason: fmt.Sprintf(
			"`%s` computes the program it runs when it runs, so no rule can vouch for it", clip(c.text()))}
	case opt.Strict:
		return Verdict{Action: Ask, Reason: fmt.Sprintf(
			"no rule allows `%s`, and commands no rule allows need operator approval", clip(c.text()))}
	case opt.HighRisk != nil && opt.HighRisk(prog):
		return Verdict{Action: Ask, Reason: fmt.Sprintf(
			"%s is high risk and no rule allows `%s`", prog, clip(c.text()))}
	}
	return Verdict{Action: Allow}
}

func clip(s string) string {
	const limit = 200
	if len(s) <= limit {
		return s
	}
	return s[:limit] + "…"
}
