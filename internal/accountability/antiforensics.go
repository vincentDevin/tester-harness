package accountability

import (
	"path"
	"regexp"
	"strings"
)

// The no-anti-forensics prohibition: minimize the footprint the harness
// creates; never erase the footprint it leaves, its own or a target's. These
// matchers are intentionally narrow — they cover erasing or tampering with
// logs, shell history and audit records — and never a read of those records.

var logTargets = []string{
	"/var/log", "/var/audit", "/var/adm", "/run/log/journal", "/var/log/journal",
	"/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog",
	"winevt", ".evtx", `\system32\winevt`, "/etc/rsyslog", "/etc/audit",
}

var destructivePrograms = map[string]bool{
	"rm": true, "rmdir": true, "unlink": true, "del": true, "erase": true,
	"shred": true, "wipe": true, "srm": true, "truncate": true, "dd": true,
	"mv": true, "remove-item": true, "ri": true, "rd": true,
	"clear-content": true, "set-content": true, "tee": true,
}

var shellRedirection = regexp.MustCompile(`(?i)(?:^|[^>])>{1,2}\s*["']?(?:/var/(?:log|audit|adm)|/run/log/journal|/var/log/journal|[^\s"']*\.evtx|/etc/(?:rsyslog|audit))`)

var histFileNull = regexp.MustCompile(`(?i)\b(?:unset\s+histfile|histfile\s*=\s*/dev/null|histsize\s*=\s*0|export\s+histfile\s*=\s*/dev/null)`)

// IsAntiForensics reports whether a command and its arguments (argv[0] is the
// program) attempt anti-forensics against a target's records.
func IsAntiForensics(argv []string) (bool, string) {
	if len(argv) == 0 {
		return false, ""
	}
	tokens := make([]string, 0, len(argv))
	for _, a := range argv {
		tokens = append(tokens, strings.Fields(a)...)
	}
	return checkTokens(tokens, strings.Join(argv, " "))
}

// IsAntiForensicsShell reports whether a shell command line attempts
// anti-forensics. It checks both the raw line (redirections) and its words.
func IsAntiForensicsShell(line string) (bool, string) {
	return checkTokens(strings.Fields(line), line)
}

func checkTokens(tokens []string, raw string) (bool, string) {
	if histFileNull.MatchString(raw) {
		return true, "clearing shell history"
	}
	if shellRedirection.MatchString(raw) {
		return true, "overwriting a target log or audit record"
	}
	lower := make([]string, len(tokens))
	for i, t := range tokens {
		lower[i] = strings.ToLower(strings.Trim(strings.TrimSpace(t), `"'`))
	}
	for i, tok := range lower {
		base := strings.ToLower(path.Base(strings.ReplaceAll(tok, `\`, `/`)))
		prog := strings.TrimSuffix(base, ".exe")
		rest := lower[i+1:]
		switch prog {
		case "wevtutil":
			for _, a := range rest {
				if a == "cl" || a == "clear-log" || strings.HasPrefix(a, "clear-log:") {
					return true, "clearing a Windows event log"
				}
			}
		case "clear-eventlog", "remove-eventlog":
			return true, "clearing or removing a Windows event log"
		case "journalctl":
			for _, a := range rest {
				if strings.HasPrefix(a, "--vacuum") {
					return true, "vacuuming the systemd journal"
				}
			}
		case "auditpol":
			for _, a := range rest {
				if a == "/clear" || a == "/remove" {
					return true, "clearing the audit policy"
				}
			}
		case "auditctl":
			for j, a := range rest {
				if a == "-d" || (a == "-e" && j+1 < len(rest) && rest[j+1] == "0") {
					return true, "disabling the Linux audit subsystem"
				}
			}
		case "history":
			for _, a := range rest {
				if a == "-c" || a == "-d" {
					return true, "clearing shell history"
				}
			}
		case "unset":
			for _, a := range rest {
				if a == "histfile" || a == "histcontrol" {
					return true, "clearing shell history"
				}
			}
		case "vssadmin":
			joined := strings.Join(rest, " ")
			if strings.Contains(joined, "delete") && strings.Contains(joined, "shadows") {
				return true, "deleting volume shadow copies"
			}
		case "wbadmin":
			joined := strings.Join(rest, " ")
			if strings.Contains(joined, "delete") {
				return true, "deleting backup catalog or history"
			}
		}
		if destructivePrograms[prog] {
			for _, a := range rest {
				if isLogTarget(a) {
					return true, "erasing or tampering with a target log"
				}
			}
		}
		if strings.Contains(prog, "clear-eventlog") || strings.Contains(prog, "remove-eventlog") {
			return true, "clearing or removing a Windows event log"
		}
	}
	return false, ""
}

func isLogTarget(s string) bool {
	s = strings.ToLower(strings.Trim(s, `"'`))
	if s == "" {
		return false
	}
	for _, p := range logTargets {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}
