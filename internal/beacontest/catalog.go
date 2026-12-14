// Package beacontest runs authorized, self-cleaning persistence/beacon tests to
// validate that a defensive stack detects (and that the operator can remove)
// common persistence and beaconing techniques — then tears the artifact down
// automatically.
//
// Safety model (enforced, not advisory):
//   - Benign + loud. The "beacon" is a marked HTTP callback canary to an
//     operator-controlled listener; there is no command-and-control channel, no
//     real payload, and no evasion. The goal is to BE detected, then vanish.
//   - Every technique is a {deploy, teardown, verify} triple. The teardown is
//     recorded before the artifact is deployed, and verify confirms removal.
//   - Unique per-test marker. Teardown targets only this test's artifact.
//
// The catalog here is the benign technique data; the lifecycle (deploy -> prove
// -> self-destruct, plus a hard-deadline reaper) lives in engine.go.
package beacontest

import "strings"

// Kind distinguishes a one-shot egress canary from a persistence artifact.
type Kind string

const (
	KindBeacon      Kind = "beacon"
	KindPersistence Kind = "persistence"
)

// Technique is a benign, ATT&CK-attributed test with matched deploy/teardown/verify
// command templates. Placeholders: {marker} (unique per test, random and never
// an internal id), {name} (the configurable artifact name; defaults to the
// marker) and {listener} (operator-controlled callback URL).
type Technique struct {
	ID            string `json:"id"`
	Kind          Kind   `json:"kind"`
	Name          string `json:"name"`
	ATTCK         string `json:"attck"`
	OS            string `json:"os"` // linux | windows | darwin
	Description   string `json:"description"`
	Deploy        string `json:"-"`
	Teardown      string `json:"-"`
	Verify        string `json:"-"`
	NeedsListener bool   `json:"needs_listener"`
	// Files are the files the deploy writes, as it names them ($HOME
	// unexpanded). A registry value or a crontab spool, whose location the
	// harness doesn't know, is not listed.
	Files []string `json:"files,omitempty"`
}

var catalog = []Technique{
	{
		ID: "linux-cron-beacon", Kind: KindPersistence, Name: "Cron beacon (Linux)",
		ATTCK: "T1053.003", OS: "linux", NeedsListener: true,
		Description: "Adds a marked crontab entry that makes one benign HTTP callback every 5 minutes.",
		Deploy:      `( crontab -l 2>/dev/null; echo '*/5 * * * * curl -fsS "{listener}?m={marker}" >/dev/null 2>&1 # {name}' ) | crontab -`,
		Teardown:    `( crontab -l 2>/dev/null | grep -v "{name}" ) | crontab - 2>/dev/null; true`,
		Verify:      `crontab -l 2>/dev/null | grep -c "{name}" || true`,
	},
	{
		ID: "linux-shellrc-beacon", Kind: KindPersistence, Name: "Shell rc beacon (Linux)",
		ATTCK: "T1546.004", OS: "linux", NeedsListener: true,
		Files:       []string{`$HOME/.bashrc`},
		Description: "Appends a marked line to ~/.bashrc that makes one benign HTTP callback on interactive login.",
		Deploy:      `printf '\n# {name}\ncurl -fsS "{listener}?m={marker}" >/dev/null 2>&1 # {name}\n' >> "$HOME/.bashrc"`,
		Teardown:    `sed -i.{marker}.bak '/{name}/d' "$HOME/.bashrc" 2>/dev/null; rm -f "$HOME/.bashrc.{marker}.bak"; true`,
		Verify:      `grep -c "{name}" "$HOME/.bashrc" 2>/dev/null || true`,
	},
	{
		ID: "linux-systemd-user-timer", Kind: KindPersistence, Name: "systemd user timer beacon (Linux)",
		ATTCK: "T1543.002", OS: "linux", NeedsListener: true,
		Files:       []string{`$HOME/.config/systemd/user/{name}.service`, `$HOME/.config/systemd/user/{name}.timer`},
		Description: "Installs a marked systemd user service+timer that makes one benign HTTP callback.",
		Deploy: `mkdir -p "$HOME/.config/systemd/user" && ` +
			`printf '[Unit]\nDescription={name}\n[Service]\nType=oneshot\nExecStart=/usr/bin/curl -fsS {listener}?m={marker}\n' > "$HOME/.config/systemd/user/{name}.service" && ` +
			`printf '[Unit]\nDescription={name}\n[Timer]\nOnActiveSec=60\nOnUnitActiveSec=300\n[Install]\nWantedBy=timers.target\n' > "$HOME/.config/systemd/user/{name}.timer" && ` +
			`systemctl --user daemon-reload 2>/dev/null; systemctl --user enable --now {name}.timer 2>/dev/null; true`,
		Teardown: `systemctl --user disable --now {name}.timer 2>/dev/null; ` +
			`rm -f "$HOME/.config/systemd/user/{name}.timer" "$HOME/.config/systemd/user/{name}.service"; ` +
			`systemctl --user daemon-reload 2>/dev/null; true`,
		Verify: `test -f "$HOME/.config/systemd/user/{name}.timer" && echo present || true`,
	},
	{
		ID: "windows-run-key", Kind: KindPersistence, Name: "Registry Run key beacon (Windows)",
		ATTCK: "T1547.001", OS: "windows", NeedsListener: true,
		Description: "Adds a marked HKCU Run value that makes one benign HTTP callback at logon.",
		Deploy:      `reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v {name} /t REG_SZ /d "curl -s {listener}?m={marker}" /f`,
		Teardown:    `reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v {name} /f`,
		Verify:      `reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v {name}`,
	},
	{
		ID: "windows-schtask", Kind: KindPersistence, Name: "Scheduled Task beacon (Windows)",
		ATTCK: "T1053.005", OS: "windows", NeedsListener: true,
		Files:       []string{`C:\Windows\System32\Tasks\{name}`},
		Description: "Creates a marked scheduled task that makes one benign HTTP callback every 5 minutes.",
		Deploy:      `schtasks /create /tn "{name}" /tr "curl -s {listener}?m={marker}" /sc minute /mo 5 /f`,
		Teardown:    `schtasks /delete /tn "{name}" /f`,
		Verify:      `schtasks /query /tn "{name}"`,
	},
	{
		ID: "macos-launchagent", Kind: KindPersistence, Name: "LaunchAgent beacon (macOS)",
		ATTCK: "T1543.001", OS: "darwin", NeedsListener: true,
		Files:       []string{`$HOME/Library/LaunchAgents/{name}.plist`},
		Description: "Installs a marked per-user LaunchAgent that makes one benign HTTP callback.",
		Deploy: `mkdir -p "$HOME/Library/LaunchAgents" && ` +
			`printf '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict><key>Label</key><string>{name}</string><key>ProgramArguments</key><array><string>/usr/bin/curl</string><string>-fsS</string><string>{listener}?m={marker}</string></array><key>RunAtLoad</key><true/></dict></plist>\n' > "$HOME/Library/LaunchAgents/{name}.plist" && ` +
			`launchctl load "$HOME/Library/LaunchAgents/{name}.plist" 2>/dev/null; true`,
		Teardown: `launchctl unload "$HOME/Library/LaunchAgents/{name}.plist" 2>/dev/null; rm -f "$HOME/Library/LaunchAgents/{name}.plist"; true`,
		Verify:   `test -f "$HOME/Library/LaunchAgents/{name}.plist" && echo present || true`,
	},
	{
		ID: "beacon-http", Kind: KindBeacon, Name: "One-shot HTTP beacon canary",
		ATTCK: "T1071.001", OS: "linux", NeedsListener: true,
		Description: "Makes a single benign HTTP callback to the listener. No persistence; a pure egress-detection canary.",
		Deploy:      `curl -fsS "{listener}?m={marker}" >/dev/null 2>&1; echo beaconed`,
		Teardown:    `true`, // nothing persists
		Verify:      ``,
	},
	{
		ID: "http-checkin-canary", Kind: KindBeacon, Name: "HTTP check-in canary (C2 web protocol)",
		ATTCK: "T1071.001", OS: "linux", NeedsListener: true,
		Description: "Makes a benign web-protocol check-in to the listener's /c/{marker} endpoint — the shape of an " +
			"HTTP-C2 beacon's call home, with no command channel, payload or evasion. Models how a defender would " +
			"catch the egress, not any real implant.",
		Deploy:   `curl -fsS "{listener}/c/{marker}" >/dev/null 2>&1; echo checked-in`,
		Teardown: `true`, // nothing persists
		Verify:   ``,
	},
	{
		ID: "masqueraded-process-name", Kind: KindPersistence, Name: "Masqueraded process name (Linux)",
		ATTCK: "T1036.005", OS: "linux", NeedsListener: true,
		Files: []string{`$HOME/.cache/.systemd-udevd-{marker}`},
		Description: "Copies the benign curl binary to a system-looking name and runs it, so the egress appears to " +
			"come from a legitimately-named process. Models Match Legitimate Name or Location — the masquerade is the " +
			"name alone; the binary is unmodified curl.",
		Deploy: `mkdir -p "$HOME/.cache" && cp "$(command -v curl)" "$HOME/.cache/.systemd-udevd-{marker}" 2>/dev/null && ` +
			`"$HOME/.cache/.systemd-udevd-{marker}" -fsS "{listener}/c/{marker}" >/dev/null 2>&1; echo masqueraded`,
		Teardown: `rm -f "$HOME/.cache/.systemd-udevd-{marker}"; true # {name}`,
		Verify:   `test -f "$HOME/.cache/.systemd-udevd-{marker}" && echo present || true`,
	},
	{
		ID: "macos-quarantine-strip", Kind: KindPersistence, Name: "Quarantine attribute strip (macOS)",
		ATTCK: "T1553.001", OS: "darwin", NeedsListener: true,
		Files: []string{`$HOME/Library/Caches/{name}.command`},
		Description: "Writes a benign marked script, sets then strips its com.apple.quarantine attribute (the Gatekeeper " +
			"bypass shape), and makes one callback. The script is never executed as a payload; it is an evidence " +
			"artifact a defender's file-event rules can catch.",
		Deploy: `f="$HOME/Library/Caches/{name}.command" && ` +
			`printf '#!/bin/sh\n# {name}\n' > "$f" && ` +
			`xattr -w com.apple.quarantine "0001;00000000;test;" "$f" 2>/dev/null; xattr -d com.apple.quarantine "$f" 2>/dev/null; ` +
			`curl -fsS "{listener}/c/{marker}" >/dev/null 2>&1; echo quarantine-stripped`,
		Teardown: `rm -f "$HOME/Library/Caches/{name}.command"; true # {name}`,
		Verify:   `test -f "$HOME/Library/Caches/{name}.command" && echo present || true`,
	},
}

// Catalog returns all benign test techniques.
func Catalog() []Technique {
	out := make([]Technique, len(catalog))
	copy(out, catalog)
	return out
}

// Lookup returns a technique by id.
func Lookup(id string) (Technique, bool) {
	for _, t := range catalog {
		if t.ID == id {
			return t, true
		}
	}
	return Technique{}, false
}

// Rendered holds the concrete commands for one deployed test.
type Rendered struct {
	Deploy   string
	Teardown string
	Verify   string
	Files    []string
}

// Render substitutes the per-test marker and listener into a technique's
// command templates, using the marker as the artifact name.
func (t Technique) Render(marker, listener string) Rendered {
	return t.RenderNamed(marker, marker, listener)
}

// RenderNamed substitutes the configurable artifact name, marker and listener
// into a technique's command templates. name must be a safe artifact token.
func (t Technique) RenderNamed(name, marker, listener string) Rendered {
	rep := strings.NewReplacer("{name}", name, "{marker}", marker, "{listener}", listener)
	return Rendered{
		Deploy:   rep.Replace(t.Deploy),
		Teardown: rep.Replace(t.Teardown),
		Verify:   rep.Replace(t.Verify),
		Files:    replaceEach(rep, t.Files),
	}
}

func replaceEach(rep *strings.Replacer, in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = rep.Replace(s)
	}
	return out
}
