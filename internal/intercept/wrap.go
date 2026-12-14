package intercept

import "strings"

// prefixWrapper runs the command that follows its own options and operands.
type prefixWrapper struct {
	valueOpts map[string]bool // options that take the next word as their value
	operands  int             // operands before the command (timeout's duration)
	shellOpt  string          // option whose value is a shell command line (flock -c)
	assigns   bool            // NAME=VALUE words may precede the command (env, sudo)
	splitOpt  string          // option whose value is split into words (env -S)
}

func set(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

var prefixWrappers = map[string]prefixWrapper{
	"sudo": {valueOpts: set("-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T", "-U", "-r", "-t",
		"--user", "--group", "--host", "--prompt", "--chdir", "--chroot", "--role", "--type",
		"--other-user", "--close-from", "--command-timeout"), assigns: true},
	"doas":         {valueOpts: set("-u", "-C")},
	"env":          {valueOpts: set("-u", "-C", "--unset", "--chdir"), assigns: true, splitOpt: "-S"},
	"nice":         {valueOpts: set("-n", "--adjustment")},
	"nohup":        {},
	"setsid":       {},
	"time":         {valueOpts: set("-f", "-o", "--format", "--output")},
	"command":      {},
	"builtin":      {},
	"exec":         {valueOpts: set("-a")},
	"stdbuf":       {valueOpts: set("-i", "-o", "-e")},
	"ionice":       {valueOpts: set("-c", "-n", "-p", "-P", "-u", "--class", "--classdata")},
	"timeout":      {valueOpts: set("-s", "-k", "--signal", "--kill-after"), operands: 1},
	"chroot":       {valueOpts: set("--userspec", "--groups"), operands: 1},
	"taskset":      {operands: 1},
	"chrt":         {operands: 1},
	"flock":        {valueOpts: set("-w", "-E", "--timeout", "--conflict-exit-code"), operands: 1, shellOpt: "-c"},
	"unbuffer":     {},
	"torsocks":     {},
	"tsocks":       {},
	"proxychains":  {valueOpts: set("-f")},
	"proxychains4": {valueOpts: set("-f")},
	"busybox":      {},
	"xargs": {valueOpts: set("-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s", "--arg-file",
		"--delimiter", "--eof", "--replace", "--max-lines", "--max-args", "--max-procs",
		"--max-chars", "--process-slot-var")},
}

var shells = set("sh", "bash", "dash", "zsh", "ksh", "ash", "mksh")

var parallelValueOpts = set("-j", "-S", "-a", "--jobs", "--sshlogin", "--arg-file", "--joblog", "--delay")

// shellValueOpts are shell options that take the next word as their value.
var shellValueOpts = set("-o", "+o", "-O", "+O", "--rcfile", "--init-file")

// unwrap returns the commands a wrapper runs: inner commands in words, and
// payloads that are command lines of their own. ok is false for a command
// that is not a wrapper.
func unwrap(ws []word) (inners [][]word, payloads []word, ok bool) {
	c := command{words: ws}
	if !c.trusted() {
		return nil, nil, false
	}
	prog, _ := c.program()
	switch {
	case shells[prog]:
		p := shellPayload(ws)
		return nil, p, len(p) > 0
	case prog == "su" || prog == "runuser" || prog == "script":
		p := optionValue(ws, "-c", "--command")
		return nil, p, len(p) > 0
	case prog == "eval":
		p := joinWords(ws[1:])
		return nil, []word{p}, len(ws) > 1
	case prog == "find":
		inners = findExec(ws)
		return inners, nil, len(inners) > 0
	case prog == "parallel":
		return parallelCommands(ws)
	}
	spec, isWrapper := prefixWrappers[prog]
	if !isWrapper {
		return nil, nil, false
	}
	if spec.shellOpt != "" {
		if p := optionValue(ws, spec.shellOpt, "--command"); len(p) > 0 {
			return nil, p, true
		}
	}
	i := 1
	for i < len(ws) {
		t := ws[i].text
		if t == "--" {
			i++
			break
		}
		if !strings.HasPrefix(t, "-") || t == "-" {
			break
		}
		if spec.splitOpt != "" && (t == spec.splitOpt || t == "--split-string") && i+1 < len(ws) {
			p := joinWords(append([]word{ws[i+1]}, ws[i+2:]...))
			return nil, []word{p}, true
		}
		if spec.valueOpts[t] {
			i++
		}
		i++
	}
	for spec.assigns && i < len(ws) && assignment.MatchString(ws[i].text) {
		i++
	}
	i += spec.operands
	if i >= len(ws) {
		return nil, nil, false
	}
	return [][]word{ws[i:]}, nil, true
}

// shellPayload returns the command line of `sh -c LINE`, or nothing when the
// shell runs a script or reads standard input.
func shellPayload(ws []word) []word {
	for i := 1; i < len(ws); i++ {
		t := ws[i].text
		switch {
		case shellValueOpts[t]:
			i++
		case len(t) > 1 && (t[0] == '-' || t[0] == '+') && !strings.HasPrefix(t, "--"):
			if strings.ContainsRune(t[1:], 'c') && i+1 < len(ws) {
				return []word{ws[i+1]}
			}
		case strings.HasPrefix(t, "--"):
		default:
			return nil
		}
	}
	return nil
}

// optionValue returns the value of the first short or long option named.
func optionValue(ws []word, short, long string) []word {
	for i := 1; i < len(ws); i++ {
		t := ws[i].text
		switch {
		case (t == short || t == long) && i+1 < len(ws):
			return []word{ws[i+1]}
		case strings.HasPrefix(t, long+"="):
			return []word{{text: strings.TrimPrefix(t, long+"="), dynamic: ws[i].dynamic}}
		}
	}
	return nil
}

// findExec returns the commands of find's -exec, -execdir, -ok and -okdir.
func findExec(ws []word) [][]word {
	var out [][]word
	for i := 1; i < len(ws); i++ {
		switch ws[i].text {
		case "-exec", "-execdir", "-ok", "-okdir":
			j := i + 1
			for j < len(ws) && ws[j].text != ";" && ws[j].text != "+" {
				j++
			}
			if j > i+1 {
				out = append(out, ws[i+1:j])
			}
			i = j
		}
	}
	return out
}

// parallelCommands returns GNU parallel's command, or, when it has none, its
// arguments, which are then command lines.
func parallelCommands(ws []word) ([][]word, []word, bool) {
	i := 1
	for i < len(ws) && strings.HasPrefix(ws[i].text, "-") {
		if parallelValueOpts[ws[i].text] {
			i++
		}
		i++
	}
	j := i
	for j < len(ws) && !strings.HasPrefix(ws[j].text, ":::") {
		j++
	}
	if j > i {
		return [][]word{ws[i:j]}, nil, true
	}
	var payloads []word
	for k := j + 1; k < len(ws); k++ {
		if !strings.HasPrefix(ws[k].text, ":::") {
			payloads = append(payloads, ws[k])
		}
	}
	return nil, payloads, len(payloads) > 0
}

func joinWords(ws []word) word {
	var out word
	parts := make([]string, len(ws))
	for i, w := range ws {
		parts[i] = w.text
		out.dynamic = out.dynamic || w.dynamic
	}
	out.text = strings.Join(parts, " ")
	return out
}
