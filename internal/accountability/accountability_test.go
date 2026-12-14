package accountability

import (
	"strings"
	"testing"
)

func TestFloorIsCompleteAndImmutable(t *testing.T) {
	cs := Components()
	if len(cs) < 7 {
		t.Fatalf("floor has %d components, want the enforced set", len(cs))
	}
	seen := map[string]bool{}
	for _, c := range cs {
		if c.ID == "" || c.Name == "" || c.Description == "" || c.Code == "" || c.Tests == "" {
			t.Errorf("component %+v is missing a field", c)
		}
		if seen[c.ID] {
			t.Errorf("duplicate component %q", c.ID)
		}
		seen[c.ID] = true
		if !c.Enforced || c.Configurable {
			t.Errorf("component %q: enforced=%v configurable=%v, want enforced and not configurable", c.ID, c.Enforced, c.Configurable)
		}
	}
	for _, id := range []string{ComponentSignedRoE, ComponentAuthorization, ComponentOperator, ComponentAuditChain,
		ComponentAttribution, ComponentOfflineExport, ComponentNoAntiForensics} {
		if !seen[id] {
			t.Errorf("floor is missing component %q", id)
		}
	}
	st := Current()
	if !st.Immutable || !st.Enforced || len(st.Components) != len(cs) {
		t.Errorf("Current() = %+v", st)
	}
	cs[0].Enforced = false
	if !Components()[0].Enforced {
		t.Error("Components() returned the internal slice")
	}
	if err := Verify(); err != nil {
		t.Errorf("Verify() = %v, want nil", err)
	}
	for _, k := range []string{"require_engagement", "require_authorization", "require_roe", "require_operator_signature", "require_client_key"} {
		if !Settings()[k] {
			t.Errorf("Settings()[%q] = false, want true", k)
		}
	}
}

func TestVerifyRefusesAnIncompleteFloor(t *testing.T) {
	if err := verify(nil); err == nil || !strings.Contains(err.Error(), "no components") {
		t.Errorf("verify(nil) = %v, want a refusal", err)
	}
	if err := verify([]Component{{Enforced: true}}); err == nil || !strings.Contains(err.Error(), "without an id") {
		t.Errorf("verify(no id) = %v, want a refusal", err)
	}
	good := Component{ID: "one", Enforced: true}
	if err := verify([]Component{good, good}); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("verify(duplicate) = %v, want a refusal", err)
	}
	bad := good
	bad.Enforced = false
	if err := verify([]Component{bad}); err == nil || !strings.Contains(err.Error(), "not enforced") {
		t.Errorf("verify(disabled) = %v, want a refusal", err)
	}
	conf := good
	conf.Configurable = true
	if err := verify([]Component{conf}); err == nil || !strings.Contains(err.Error(), "configurable") {
		t.Errorf("verify(configurable) = %v, want a refusal", err)
	}
	if err := verify([]Component{good}); err != nil {
		t.Errorf("verify(good) = %v", err)
	}
}

func TestAntiForensicsMatcher(t *testing.T) {
	bad := []struct {
		argv []string
		want string
	}{
		{[]string{"wevtutil", "cl", "Security"}, "Windows event log"},
		{[]string{"wevtutil", "clear-log", "System"}, "Windows event log"},
		{[]string{"powershell", "-Command", "Clear-EventLog -LogName Security"}, "Windows event log"},
		{[]string{"Remove-EventLog", "-LogName", "Application"}, "Windows event log"},
		{[]string{"journalctl", "--vacuum-time=1s"}, "systemd journal"},
		{[]string{"journalctl", "--vacuum-size=1M"}, "systemd journal"},
		{[]string{"auditpol", "/clear"}, "audit policy"},
		{[]string{"auditctl", "-e", "0"}, "audit subsystem"},
		{[]string{"auditctl", "-D"}, "audit subsystem"},
		{[]string{"rm", "-rf", "/var/log"}, "erasing"},
		{[]string{"shred", "-u", "/var/log/audit/audit.log"}, "erasing"},
		{[]string{"truncate", "-s", "0", "/var/log/syslog"}, "erasing"},
		{[]string{"dd", "if=/dev/zero", "of=/var/log/auth.log"}, "target log"},
		{[]string{"Remove-Item", `C:\Windows\System32\winevt\Logs\Security.evtx`}, "erasing"},
		{[]string{"history", "-c"}, "shell history"},
		{[]string{"unset", "HISTFILE"}, "shell history"},
		{[]string{"bash", "-c", "echo '' > /var/log/syslog"}, "overwriting"},
		{[]string{"bash", "-c", "export HISTFILE=/dev/null"}, "shell history"},
		{[]string{"vssadmin", "delete", "shadows", "/all"}, "shadow copies"},
		{[]string{"wbadmin", "delete", "catalog"}, "backup"},
	}
	for _, tc := range bad {
		if got, why := IsAntiForensics(tc.argv); !got || !strings.Contains(strings.ToLower(why), strings.ToLower(tc.want)) {
			t.Errorf("IsAntiForensics(%v) = (%v, %q), want match containing %q", tc.argv, got, why, tc.want)
		}
	}
	for _, line := range []string{
		"rm -rf /var/log/journal",
		"journalctl --vacuum-files=1",
		"echo x > /var/log/syslog",
		"echo x >> C:\\Windows\\System32\\winevt\\Logs\\System.evtx",
		"history -c",
		"unset HISTFILE",
	} {
		if got, why := IsAntiForensicsShell(line); !got {
			t.Errorf("IsAntiForensicsShell(%q) = false, want true (%s)", line, why)
		}
	}
	good := [][]string{
		{"cat", "/var/log/syslog"},
		{"ls", "-la", "/var/log"},
		{"tail", "-n", "50", "/var/log/audit/audit.log"},
		{"rm", "-rf", "/tmp/evidence"},
		{"nmap", "-sV", "192.0.2.5"},
		{"wevtutil", "qe", "Security", "/q:*"},
		{"journalctl", "-u", "sshd"},
		{"history"},
	}
	for _, argv := range good {
		if got, why := IsAntiForensics(argv); got {
			t.Errorf("IsAntiForensics(%v) = true (%s), want false", argv, why)
		}
	}
	for _, line := range []string{"cat /var/log/syslog", "ls /var/log", "nmap -sV 192.0.2.5"} {
		if got, why := IsAntiForensicsShell(line); got {
			t.Errorf("IsAntiForensicsShell(%q) = true (%s), want false", line, why)
		}
	}
	if got, _ := IsAntiForensics(nil); got {
		t.Error("empty argv matched")
	}
}

func TestAntiForensicsTokenBranches(t *testing.T) {
	for _, c := range []struct {
		argv []string
		want string
	}{
		{[]string{"unset", "HISTCONTROL"}, "shell history"},
		{[]string{"powershell-clear-eventlog", "-LogName", "Security"}, "Windows event log"},
		{[]string{"echo", "remove-eventlog"}, "Windows event log"},
	} {
		if got, why := IsAntiForensics(c.argv); !got || !strings.Contains(strings.ToLower(why), strings.ToLower(c.want)) {
			t.Errorf("IsAntiForensics(%v) = (%v, %q), want %q", c.argv, got, why, c.want)
		}
	}
	if isLogTarget("") {
		t.Error("empty string is a log target")
	}
	if isLogTarget(`"/var/log/syslog"`) != true {
		t.Error("quoted log target not recognised")
	}
}
