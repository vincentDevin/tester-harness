package intercept

import (
	"regexp"
	"strings"
	"unicode"
)

// maxDepth bounds how deep wrappers and substitutions are followed; anything
// deeper is opaque.
const maxDepth = 4

// word is one shell word with its quoting removed. dynamic marks a word whose
// final text is only known when the shell runs it: it holds a parameter
// expansion or a command, process or arithmetic substitution.
type word struct {
	text    string
	dynamic bool
}

// command is one simple command. A wrapper runs another command, found by
// unwrap; it decides only through a rule that names it.
type command struct {
	words   []word
	wrapper bool
	// pipeline is the text of the whole pipeline the command is part of,
	// where deny and ask regexes see what it is piped into.
	pipeline string
}

func (c command) text() string {
	parts := make([]string, len(c.words))
	for i, w := range c.words {
		parts[i] = w.text
	}
	return strings.Join(parts, " ")
}

// program is the basename of the program the command runs; ok is false when
// it is computed at run time.
func (c command) program() (string, bool) {
	if len(c.words) == 0 || c.words[0].dynamic {
		return "", false
	}
	return basename(c.words[0].text), true
}

// trusted reports whether the command runs a program found on the search path
// or in a system directory, so its name says what it is. ./nmap or
// /tmp/sudo could be anything: rules never allow them by name and they are
// never unwrapped.
func (c command) trusted() bool {
	if len(c.words) == 0 || c.words[0].dynamic {
		return false
	}
	p := c.words[0].text
	i := strings.LastIndex(p, "/")
	return i < 0 || systemDirs[p[:i]]
}

var systemDirs = map[string]bool{
	"/bin": true, "/sbin": true, "/usr/bin": true, "/usr/sbin": true,
	"/usr/local/bin": true, "/usr/local/sbin": true,
}

func basename(p string) string {
	return p[strings.LastIndex(p, "/")+1:]
}

// opaque stands for a command that cannot be read statically.
func opaque(text string) command {
	return command{words: []word{{text: text, dynamic: true}}}
}

// parseLine returns every simple command a shell would run for line: each
// one of its lists and pipelines, those inside substitutions, and those run
// by wrappers such as sudo, env, xargs, find -exec and sh -c.
func parseLine(line string, depth int) []command {
	if depth > maxDepth {
		return []command{opaque(line)}
	}
	toks, nested := lex(line)
	var out, pipeline []command
	var cur []word
	var segs []string
	flushCommand := func() {
		ws := trimPrefix(cur)
		cur = nil
		if len(ws) == 0 || loopHeader[ws[0].text] {
			return
		}
		segs = append(segs, command{words: ws}.text())
		pipeline = append(pipeline, expand(ws, depth)...)
	}
	flushPipeline := func() {
		flushCommand()
		text := strings.Join(segs, " | ")
		for _, c := range pipeline {
			if c.pipeline == "" {
				c.pipeline = text
			}
			out = append(out, c)
		}
		pipeline, segs = nil, nil
	}
	for _, t := range toks {
		switch {
		case t.pipe:
			flushCommand()
		case t.sep:
			flushPipeline()
		default:
			cur = append(cur, t.w)
		}
	}
	flushPipeline()
	for _, body := range nested {
		out = append(out, parseLine(body, depth+1)...)
	}
	return out
}

var (
	reserved   = map[string]bool{"!": true, "{": true, "}": true, "if": true, "then": true, "else": true, "elif": true, "fi": true, "do": true, "done": true, "while": true, "until": true, "esac": true, "function": true}
	loopHeader = map[string]bool{"for": true, "select": true, "case": true}
	assignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\+?=`)
)

// trimPrefix drops leading reserved words and variable assignments.
func trimPrefix(ws []word) []word {
	for len(ws) > 0 && (reserved[ws[0].text] || assignment.MatchString(ws[0].text)) {
		ws = ws[1:]
	}
	return ws
}

func expand(ws []word, depth int) []command {
	inners, payloads, ok := unwrap(ws)
	if !ok {
		return []command{{words: ws}}
	}
	out := []command{{words: ws, wrapper: true}}
	if depth >= maxDepth {
		return append(out, opaque(command{words: ws}.text()))
	}
	for _, in := range inners {
		if in = trimPrefix(in); len(in) > 0 {
			out = append(out, expand(in, depth+1)...)
		}
	}
	for _, p := range payloads {
		if p.dynamic {
			out = append(out, opaque(p.text))
			continue
		}
		out = append(out, parseLine(p.text, depth+1)...)
	}
	return out
}

type token struct {
	w    word
	sep  bool // ends a command
	pipe bool // ends a command whose output feeds the next
}

type lexer struct {
	in     []rune
	i      int
	nested []string
}

func (l *lexer) peek(n int) rune {
	if l.i+n < len(l.in) {
		return l.in[l.i+n]
	}
	return 0
}

// lex splits line into words and command separators. Redirections and their
// targets are dropped; substitution bodies are returned to be parsed as
// command lines of their own.
func lex(line string) ([]token, []string) {
	l := &lexer{in: []rune(line)}
	var toks []token
	var cur strings.Builder
	var inWord, dyn, dropNext bool
	emit := func() {
		if !inWord {
			return
		}
		w := word{text: cur.String(), dynamic: dyn}
		cur.Reset()
		inWord, dyn = false, false
		if dropNext {
			dropNext = false
			return
		}
		toks = append(toks, token{w: w})
	}
	sep := func(pipe bool) {
		emit()
		dropNext = false
		toks = append(toks, token{sep: true, pipe: pipe})
	}
	for l.i < len(l.in) {
		r := l.in[l.i]
		switch {
		case r == '\'':
			inWord = true
			l.i++
			for l.i < len(l.in) && l.in[l.i] != '\'' {
				cur.WriteRune(l.in[l.i])
				l.i++
			}
			l.i++
		case r == '"':
			inWord = true
			l.i++
			for l.i < len(l.in) && l.in[l.i] != '"' {
				switch c := l.in[l.i]; {
				case c == '\\' && strings.ContainsRune("\"\\$`\n", l.peek(1)):
					cur.WriteRune(l.peek(1))
					l.i += 2
				case c == '$' || c == '`':
					dyn = true
					cur.WriteString(l.expansion())
				default:
					cur.WriteRune(c)
					l.i++
				}
			}
			l.i++
		case r == '\\':
			if next := l.peek(1); next != 0 && next != '\n' {
				inWord = true
				cur.WriteRune(next)
			}
			l.i += 2
		case r == '$' || r == '`':
			inWord, dyn = true, true
			cur.WriteString(l.expansion())
		case (r == '<' || r == '>') && l.peek(1) == '(' && !inWord:
			inWord, dyn = true, true
			l.i++
			body := l.group(true)
			cur.WriteRune(r)
			cur.WriteRune('(')
			cur.WriteString(body)
			cur.WriteRune(')')
		case r == ' ' || r == '\t' || r == '\r':
			emit()
			l.i++
		case r == '\n' || r == ';' || r == '(' || r == ')':
			sep(false)
			l.i++
		case r == '|':
			l.i++
			switch l.peek(0) {
			case '|':
				l.i++
				sep(false)
			case '&':
				l.i++
				sep(true)
			default:
				sep(true)
			}
		case r == '&' && l.peek(1) != '>':
			sep(false)
			l.i++
			if l.peek(0) == '&' {
				l.i++
			}
		case r == '<' || r == '>' || r == '&':
			// A bare fd number before the operator belongs to it (2>err).
			if inWord && !dyn && isDigits(cur.String()) {
				cur.Reset()
				inWord = false
			}
			emit()
			start := l.i
			for l.i < len(l.in) && strings.ContainsRune("<>&|", l.in[l.i]) {
				l.i++
			}
			op := string(l.in[start:l.i])
			if strings.HasSuffix(op, "&") {
				// fd duplication (2>&1, <&-): the target is part of the operator
				for l.i < len(l.in) && (unicode.IsDigit(l.in[l.i]) || l.in[l.i] == '-') {
					l.i++
				}
				if c := l.peek(0); c == 0 || unicode.IsSpace(c) || strings.ContainsRune(";|&()", c) {
					continue
				}
			}
			if op == "<<" && l.peek(0) == '-' {
				l.i++
			}
			dropNext = true
		default:
			inWord = true
			cur.WriteRune(r)
			l.i++
		}
	}
	emit()
	return toks, l.nested
}

// expansion consumes a $ or backtick expansion and returns its raw text.
func (l *lexer) expansion() string {
	if l.in[l.i] == '`' {
		l.i++
		start := l.i
		for l.i < len(l.in) && l.in[l.i] != '`' {
			if l.in[l.i] == '\\' {
				l.i++
			}
			l.i++
		}
		body := string(l.in[start:min(l.i, len(l.in))])
		l.i++
		l.nested = append(l.nested, body)
		return "`" + body + "`"
	}
	switch l.peek(1) {
	case '(':
		l.i++
		if l.peek(1) == '(' {
			return "$(" + l.group(false) + ")"
		}
		return "$(" + l.group(true) + ")"
	case '{':
		l.i++
		start := l.i
		for l.i < len(l.in) && l.in[l.i] != '}' {
			l.i++
		}
		l.i++
		return "$" + string(l.in[start:min(l.i, len(l.in))])
	default:
		l.i++
		return "$"
	}
}

// group consumes a parenthesised group starting at '(' and returns its body;
// record keeps the body to be parsed as a command line.
func (l *lexer) group(record bool) string {
	l.i++
	start, depth := l.i, 1
	for ; l.i < len(l.in); l.i++ {
		switch l.in[l.i] {
		case '\\':
			l.i++
		case '\'':
			l.i++
			for l.i < len(l.in) && l.in[l.i] != '\'' {
				l.i++
			}
		case '"':
			for l.i++; l.i < len(l.in) && l.in[l.i] != '"'; l.i++ {
				if l.in[l.i] == '\\' {
					l.i++
				}
			}
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				body := string(l.in[start:l.i])
				l.i++
				if record {
					l.nested = append(l.nested, body)
				}
				return body
			}
		}
	}
	body := string(l.in[min(start, len(l.in)):])
	if record {
		l.nested = append(l.nested, body)
	}
	return body
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
