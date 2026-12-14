package preflight

import (
	"fmt"
	"os"
)

// geteuid and getegid are swapped by tests to simulate root and no-euid hosts.
var (
	geteuid = os.Geteuid
	getegid = os.Getegid
)

// Privileges returns the effective uid/gid and whether the process runs as
// root (euid 0). On platforms without euid (e.g. Windows, where os.Geteuid()
// returns -1) isRoot is false and uid/gid are -1.
func Privileges() (uid, gid int, isRoot bool) {
	uid = geteuid()
	gid = getegid()
	if uid < 0 {
		return -1, -1, false
	}
	return uid, gid, uid == 0
}

// checkPrivileges reports the process privilege level. It is OK when not
// root, a warning when root and requireUnprivileged is false, and a failure
// when root and requireUnprivileged is true.
func checkPrivileges(requireUnprivileged bool) Check {
	uid, gid, isRoot := Privileges()
	c := Check{Name: "privileges"}
	if !isRoot {
		c.Status = StatusOK
		if uid < 0 {
			c.Detail = "no euid on this platform; treated as unprivileged"
		} else {
			c.Detail = fmt.Sprintf("running unprivileged (euid=%d egid=%d)", uid, gid)
		}
		return c
	}
	c.Detail = fmt.Sprintf("running as root (euid=%d egid=%d); container isolation, not process uid, is the security boundary", uid, gid)
	if requireUnprivileged {
		c.Status = StatusFail
		c.Remedy = "run the harness as a non-root user, or disable the require-unprivileged guard"
		return c
	}
	c.Status = StatusWarn
	c.Remedy = "run as a non-root user, or enable the require-unprivileged guard to refuse to start as root"
	return c
}

// RequireUnprivilegedEnv reports whether HARNESS_REQUIRE_UNPRIVILEGED is set to a
// truthy value — the opt-in that turns the root warning into a hard boot refusal.
func RequireUnprivilegedEnv() bool {
	switch os.Getenv("HARNESS_REQUIRE_UNPRIVILEGED") {
	case "1", "true", "TRUE", "True", "yes", "on":
		return true
	default:
		return false
	}
}

// GuardStartup returns a non-nil error only when requireUnprivileged is true
// and the process is running as root; otherwise nil.
func GuardStartup(requireUnprivileged bool) error {
	if !requireUnprivileged {
		return nil
	}
	uid, gid, isRoot := Privileges()
	if isRoot {
		return fmt.Errorf("preflight: refusing to run as root (euid=%d egid=%d) with require-unprivileged enabled; run as a non-root user or disable the guard", uid, gid)
	}
	return nil
}
