package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// Terminal output. Colour is opt-out via NO_COLOR and off when stdout is not a
// terminal, so piping the CLI into a file stays clean.
type ui struct {
	out       io.Writer
	in        *bufio.Reader
	colour    bool
	interact  bool
	colorCode map[string]string
}

func newUI(out io.Writer, in io.Reader) *ui {
	colour := os.Getenv("NO_COLOR") == "" && isTerminal(out)
	u := &ui{out: out, in: bufio.NewReader(in), colour: colour, interact: isTerminal(out)}
	if colour {
		u.colorCode = map[string]string{
			"reset": "\x1b[0m", "bold": "\x1b[1m", "dim": "\x1b[2m",
			"green": "\x1b[32m", "yellow": "\x1b[33m", "red": "\x1b[31m",
			"cyan": "\x1b[36m", "magenta": "\x1b[35m",
		}
	}
	return u
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func (u *ui) paint(code, s string) string {
	if !u.colour {
		return s
	}
	return u.colorCode[code] + s + u.colorCode["reset"]
}

func (u *ui) bold(s string) string   { return u.paint("bold", s) }
func (u *ui) dim(s string) string    { return u.paint("dim", s) }
func (u *ui) green(s string) string  { return u.paint("green", s) }
func (u *ui) yellow(s string) string { return u.paint("yellow", s) }
func (u *ui) red(s string) string    { return u.paint("red", s) }
func (u *ui) cyan(s string) string   { return u.paint("cyan", s) }

func (u *ui) printf(format string, args ...any) { fmt.Fprintf(u.out, format, args...) }
func (u *ui) line(args ...any)                  { fmt.Fprintln(u.out, args...) }

func (u *ui) ok(format string, args ...any) {
	u.printf("%s %s\n", u.green("✓"), fmt.Sprintf(format, args...))
}
func (u *ui) warn(format string, args ...any) {
	u.printf("%s %s\n", u.yellow("!"), fmt.Sprintf(format, args...))
}
func (u *ui) fail(format string, args ...any) {
	u.printf("%s %s\n", u.red("✗"), fmt.Sprintf(format, args...))
}
func (u *ui) note(format string, args ...any) {
	u.printf("%s %s\n", u.dim("·"), fmt.Sprintf(format, args...))
}

func (u *ui) banner(version string) {
	u.printf("\n  %s %s\n", u.bold("tester-harness"), u.dim("· "+version))
	u.printf("  %s\n\n", u.dim("MCP security toolserver — tools, engagements, evidence"))
}

// ask reads one line, returning def when the answer is empty.
func (u *ui) ask(label, def string) string {
	if def != "" {
		u.printf("%s %s: ", label, u.dim("["+def+"]"))
	} else {
		u.printf("%s: ", label)
	}
	line, err := u.in.ReadString('\n')
	line = strings.TrimRight(line, "\r\n")
	if err != nil && line == "" {
		return def
	}
	if strings.TrimSpace(line) == "" {
		return def
	}
	return strings.TrimSpace(line)
}

func (u *ui) askYes(label string, def bool) bool {
	d := "y/N"
	if def {
		d = "Y/n"
	}
	for {
		switch strings.ToLower(u.ask(label+" ("+d+")", "")) {
		case "y", "yes":
			return true
		case "n", "no":
			return false
		case "":
			return def
		}
	}
}

// pick shows a numbered menu and returns the chosen index, or -1 on quit.
func (u *ui) pick(title string, items []string) int {
	u.printf("\n%s\n", u.bold(title))
	for i, it := range items {
		u.printf("  %s %s\n", u.cyan(fmt.Sprintf("%2d", i+1)), it)
	}
	u.printf("  %s %s\n", u.cyan(" 0"), "back")
	for {
		raw := u.ask("choose", "")
		n, err := strconv.Atoi(raw)
		if err == nil && n == 0 {
			return -1
		}
		if err == nil && n >= 1 && n <= len(items) {
			return n - 1
		}
		u.warn("pick a number from 1 to %d, or 0 to go back", len(items))
	}
}

func (u *ui) table(headers []string, rows [][]string) {
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = len(h)
	}
	for _, r := range rows {
		for i, c := range r {
			if i < len(widths) && len(c) > widths[i] {
				widths[i] = len(c)
			}
		}
	}
	line := func(cells []string) {
		var b strings.Builder
		for i, c := range cells {
			if i >= len(widths) {
				break
			}
			b.WriteString(c)
			if i < len(cells)-1 {
				b.WriteString(strings.Repeat(" ", widths[i]-len(c)+2))
			}
		}
		u.line(strings.TrimRight(b.String(), " "))
	}
	head := make([]string, len(headers))
	for i, h := range headers {
		head[i] = u.bold(h)
	}
	line(head)
	for _, r := range rows {
		line(r)
	}
}

func truncate(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

func mask(s string) string {
	if len(s) <= 8 {
		return "…"
	}
	return s[:4] + "…" + s[len(s)-4:]
}
