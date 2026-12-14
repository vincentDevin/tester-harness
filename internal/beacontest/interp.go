package beacontest

import "strings"

// Interpreter returns the command interpreter a technique for the given target
// OS must run under.
//
// Windows techniques are cmd.exe command lines (reg, schtasks), so they run
// under cmd. Linux and macOS techniques are POSIX shell — including the macOS
// LaunchAgent one, whose deploy is mkdir/printf/launchctl — so they run under
// sh. An empty or unrecognised OS falls back to sh, matching the OS gate's
// default of linux for an undeclared box.
//
// The runner selects by the box's declared OS; the OS gate guarantees a
// technique is only planted on a box of its own OS, so this is equivalent to
// selecting by the technique's OS.
// InterpreterImage is the conventional path of an interpreter Interpreter
// names, the Image a process-creation log shows for it. It is the usual
// location, not one read from the box.
func InterpreterImage(name string) string {
	if name == "cmd" {
		return `C:\Windows\System32\cmd.exe`
	}
	return "/bin/" + name
}

func Interpreter(os string) string {
	switch strings.ToLower(strings.TrimSpace(os)) {
	case "windows":
		return "cmd"
	default:
		return "sh"
	}
}
