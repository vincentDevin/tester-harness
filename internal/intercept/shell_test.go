package intercept

import (
	"slices"
	"strings"
	"testing"
)

// summary renders commands as "text", "W:text" for a wrapper and "D:text"
// for a command whose program is computed at run time.
func summary(cmds []command) []string {
	out := make([]string, len(cmds))
	for i, c := range cmds {
		s := c.text()
		switch _, literal := c.program(); {
		case c.wrapper:
			s = "W:" + s
		case !literal:
			s = "D:" + s
		}
		out[i] = s
	}
	return out
}

func TestParseLine(t *testing.T) {
	cases := []struct {
		line string
		want []string
	}{
		// lists, pipelines, subshells, redirections
		{"nmap -sV 192.0.2.5", []string{"nmap -sV 192.0.2.5"}},
		{"nmap 192.0.2.5 | grep open; rm -rf / && echo ok || true & sleep 1",
			[]string{"nmap 192.0.2.5", "grep open", "rm -rf /", "echo ok", "true", "sleep 1"}},
		{"(cd /tmp && ls)", []string{"cd /tmp", "ls"}},
		{"a |& b\nc", []string{"a", "b", "c"}},
		{"curl -s http://192.0.2.5/ > out.html 2>/dev/null", []string{"curl -s http://192.0.2.5/"}},
		{"cmd 2>&1 | tee log", []string{"cmd", "tee log"}},
		{"cmd >&2 extra", []string{"cmd extra"}},
		{"cmd &>all.log next", []string{"cmd next"}},
		{"cmd <&- arg", []string{"cmd arg"}},
		{"cat <<-EOF", []string{"cat"}},
		{"grep x <<< 'a b'", []string{"grep x"}},
		{"foo2>x y", []string{"foo2 y"}},

		// quoting and escapes
		{`echo "a b" 'c d' e\ f`, []string{"echo a b c d e f"}},
		{`\rm -rf /`, []string{"rm -rf /"}},
		{`echo "say \"hi\" \$HOME"`, []string{`echo say "hi" $HOME`}},
		{"echo a\\\nb", []string{"echo ab"}},
		{`echo 'unterminated`, []string{"echo unterminated"}},

		// assignments, reserved words, loop headers
		{"FOO=1 BAR+=x nmap -p 80 192.0.2.5", []string{"nmap -p 80 192.0.2.5"}},
		{"if true; then rm -rf /; fi", []string{"true", "rm -rf /"}},
		{"for h in a b; do nmap $h; done", []string{"nmap $h"}},
		{"{ ls; }", []string{"ls"}},
		{"! grep -q x f", []string{"grep -q x f"}},
		{"FOO=1", nil},
		{"", nil},

		// expansions and substitutions
		{"$X -rf /", []string{"D:$X -rf /"}},
		{"nmap $(cat hosts.txt)", []string{"nmap $(cat hosts.txt)", "cat hosts.txt"}},
		{"echo `rm -rf /`", []string{"echo `rm -rf /`", "rm -rf /"}},
		{`echo "$(id) and ${HOME}"`, []string{"echo $(id) and ${HOME}", "id"}},
		{"echo $((1+2))", []string{"echo $((1+2))"}},
		{"diff <(sort a) <(sort b)", []string{"diff <(sort a) <(sort b)", "sort a", "sort b"}},
		{`echo $(printf "%s)" x)`, []string{`echo $(printf "%s)" x)`, `printf %s) x`}},
		{"echo $(unterminated", []string{"echo $(unterminated)", "unterminated"}},
		{"echo ${unterminated", []string{"echo ${unterminated"}},
		{"echo `unterminated", []string{"echo `unterminated`", "unterminated"}},
		{"echo $", []string{"echo $"}},
	}
	for _, tc := range cases {
		got := summary(parseLine(tc.line, 0))
		if !slices.Equal(got, tc.want) {
			t.Errorf("parseLine(%q)\n got %q\nwant %q", tc.line, got, tc.want)
		}
	}
}

func TestParseLineWrappers(t *testing.T) {
	cases := []struct {
		line string
		want []string
	}{
		{"sudo -u root -E nmap -sS 192.0.2.5", []string{"W:sudo -u root -E nmap -sS 192.0.2.5", "nmap -sS 192.0.2.5"}},
		{"sudo -i", []string{"sudo -i"}},
		{"env -i PATH=/bin FOO=1 rm -rf /", []string{"W:env -i PATH=/bin FOO=1 rm -rf /", "rm -rf /"}},
		{`env -S "rm -rf" /`, []string{"W:env -S rm -rf /", "rm -rf /"}},
		{"nice -n 10 timeout -s KILL 30 nohup hydra -l a x", []string{
			"W:nice -n 10 timeout -s KILL 30 nohup hydra -l a x",
			"W:timeout -s KILL 30 nohup hydra -l a x",
			"W:nohup hydra -l a x",
			"hydra -l a x"}},
		{"timeout -- 5 ls", []string{"W:timeout -- 5 ls", "ls"}},
		{"bash -c 'rm -rf /; id'", []string{"W:bash -c rm -rf /; id", "rm -rf /", "id"}},
		{"sh -ec 'nmap x'", []string{"W:sh -ec nmap x", "nmap x"}},
		{"bash -o pipefail --norc -c 'ls'", []string{"W:bash -o pipefail --norc -c ls", "ls"}},
		{`bash -c "$CMD"`, []string{"W:bash -c $CMD", "D:$CMD"}},
		{"bash script.sh", []string{"bash script.sh"}},
		{"bash -x", []string{"bash -x"}},
		{"bash -c", []string{"bash -c"}},
		{"su -c 'rm -rf /' root", []string{"W:su -c rm -rf / root", "rm -rf /"}},
		{"su --command=id", []string{"W:su --command=id", "id"}},
		{"su root", []string{"su root"}},
		{"eval rm -rf /", []string{"W:eval rm -rf /", "rm -rf /"}},
		{"eval", []string{"eval"}},
		{"eval $X", []string{"W:eval $X", "D:$X"}},
		{"find / -name x -exec rm -rf {} \\; -execdir shred {} +", []string{
			"W:find / -name x -exec rm -rf {} ; -execdir shred {} +", "rm -rf {}", "shred {}"}},
		{"find . -name x", []string{"find . -name x"}},
		{"ls | xargs -n 1 -P 4 rm -f", []string{"ls", "W:xargs -n 1 -P 4 rm -f", "rm -f"}},
		{"ls | xargs", []string{"ls", "xargs"}},
		{"parallel -j 4 nmap ::: a b", []string{"W:parallel -j 4 nmap ::: a b", "nmap"}},
		{"parallel ::: 'rm -rf /' 'id'", []string{"W:parallel ::: rm -rf / id", "rm -rf /", "id"}},
		{"parallel", []string{"parallel"}},
		{"flock /tmp/l -c 'rm -rf /'", []string{"W:flock /tmp/l -c rm -rf /", "rm -rf /"}},
		{"flock /tmp/l nmap x", []string{"W:flock /tmp/l nmap x", "nmap x"}},
		{"busybox rm -rf /", []string{"W:busybox rm -rf /", "rm -rf /"}},
		{"/usr/bin/sudo /usr/bin/nmap x", []string{"W:/usr/bin/sudo /usr/bin/nmap x", "/usr/bin/nmap x"}},
		{"$S nmap x", []string{"D:$S nmap x"}},
		{"/tmp/sudo nmap x", []string{"/tmp/sudo nmap x"}},
		{"./bash -c 'id'", []string{"./bash -c id"}},
	}
	for _, tc := range cases {
		got := summary(parseLine(tc.line, 0))
		if !slices.Equal(got, tc.want) {
			t.Errorf("parseLine(%q)\n got %q\nwant %q", tc.line, got, tc.want)
		}
	}
}

func TestParseLineDepthIsBounded(t *testing.T) {
	line := "rm -rf /"
	for range maxDepth + 3 {
		line = "sudo " + line
	}
	got := summary(parseLine(line, 0))
	if last := got[len(got)-1]; !strings.HasPrefix(last, "D:") {
		t.Errorf("past the depth limit the command must be opaque, got %q", got)
	}

	nested := "rm -rf /"
	for range maxDepth + 3 {
		nested = "echo $(" + nested + ")"
	}
	got = summary(parseLine(nested, 0))
	if last := got[len(got)-1]; !strings.HasPrefix(last, "D:") {
		t.Errorf("past the depth limit a substitution must be opaque, got %q", got)
	}
}

func TestParseLinePipelines(t *testing.T) {
	pipelines := func(line string) []string {
		var out []string
		for _, c := range parseLine(line, 0) {
			out = append(out, c.text()+" => "+c.pipeline)
		}
		return out
	}
	cases := []struct {
		line string
		want []string
	}{
		{"a | b; c", []string{"a => a | b", "b => a | b", "c => c"}},
		{"a || b && c |& d", []string{"a => a", "b => b", "c => c | d", "d => c | d"}},
		{"sudo curl x | sh", []string{"sudo curl x => sudo curl x | sh", "curl x => sudo curl x | sh", "sh => sudo curl x | sh"}},
		{"echo $(curl x | sh)", []string{"echo $(curl x | sh) => echo $(curl x | sh)", "curl x => curl x | sh", "sh => curl x | sh"}},
	}
	for _, tc := range cases {
		if got := pipelines(tc.line); !slices.Equal(got, tc.want) {
			t.Errorf("pipelines(%q)\n got %q\nwant %q", tc.line, got, tc.want)
		}
	}
}
