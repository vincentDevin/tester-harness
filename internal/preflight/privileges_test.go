package preflight

import (
	"strings"
	"testing"
)

func TestGuardStartupDisabled(t *testing.T) {
	if err := GuardStartup(false); err != nil {
		t.Fatalf("GuardStartup(false) = %v, want nil", err)
	}
}

func TestGuardStartupEnabled(t *testing.T) {
	_, _, isRoot := Privileges()
	err := GuardStartup(true)
	if isRoot && err == nil {
		t.Fatal("GuardStartup(true) as root must error")
	}
	if !isRoot && err != nil {
		t.Fatalf("GuardStartup(true) unprivileged = %v, want nil", err)
	}
}

func TestCheckPrivilegesNeverFailsWhenNotRequired(t *testing.T) {
	if c := checkPrivileges(false); c.Status == StatusFail {
		t.Fatalf("checkPrivileges(false) status = %v, want not fail", c.Status)
	}
}

func TestCheckPrivilegesMatchesGuard(t *testing.T) {
	_, _, isRoot := Privileges()
	c := checkPrivileges(true)
	if isRoot && c.Status != StatusFail {
		t.Fatalf("root + required: status = %v, want fail", c.Status)
	}
	if !isRoot && c.Status != StatusOK {
		t.Fatalf("unprivileged: status = %v, want ok", c.Status)
	}
}

func TestPrivilegesConsistent(t *testing.T) {
	u1, g1, r1 := Privileges()
	u2, g2, r2 := Privileges()
	if u1 != u2 || g1 != g2 || r1 != r2 {
		t.Fatalf("Privileges() inconsistent: (%d,%d,%v) vs (%d,%d,%v)", u1, g1, r1, u2, g2, r2)
	}
}

// fakeIDs swaps the euid/egid seam. Callers must not be t.Parallel.
func fakeIDs(t *testing.T, uid, gid int) {
	t.Helper()
	origU, origG := geteuid, getegid
	geteuid = func() int { return uid }
	getegid = func() int { return gid }
	t.Cleanup(func() { geteuid, getegid = origU, origG })
}

func TestPrivilegeChecksByIdentity(t *testing.T) {
	tests := []struct {
		name       string
		uid, gid   int
		require    bool
		wantUID    int
		wantRoot   bool
		wantStatus Status
		wantDetail string
		wantRemedy bool
		wantGuard  bool
	}{
		{"unprivileged required", 1000, 1000, true, 1000, false, StatusOK, "euid=1000 egid=1000", false, false},
		{"no euid platform", -1, -1, true, -1, false, StatusOK, "no euid", false, false},
		{"root not required", 0, 0, false, 0, true, StatusWarn, "running as root", true, false},
		{"root required", 0, 0, true, 0, true, StatusFail, "running as root", true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeIDs(t, tt.uid, tt.gid)

			uid, gid, isRoot := Privileges()
			if uid != tt.wantUID || isRoot != tt.wantRoot {
				t.Errorf("Privileges() = (%d,%d,%v), want uid %d root %v", uid, gid, isRoot, tt.wantUID, tt.wantRoot)
			}

			c := checkPrivileges(tt.require)
			if c.Name != "privileges" || c.Status != tt.wantStatus {
				t.Errorf("checkPrivileges(%v) = %s %s, want %s", tt.require, c.Name, c.Status, tt.wantStatus)
			}
			if !strings.Contains(c.Detail, tt.wantDetail) {
				t.Errorf("Detail = %q, want it to contain %q", c.Detail, tt.wantDetail)
			}
			if (c.Remedy != "") != tt.wantRemedy {
				t.Errorf("Remedy = %q, want present=%v", c.Remedy, tt.wantRemedy)
			}

			err := GuardStartup(tt.require)
			if (err != nil) != tt.wantGuard {
				t.Fatalf("GuardStartup(%v) = %v, want error=%v", tt.require, err, tt.wantGuard)
			}
			if err != nil && !strings.Contains(err.Error(), "refusing to run as root") {
				t.Errorf("GuardStartup error = %q", err)
			}
		})
	}
}

func TestRequireUnprivilegedEnv(t *testing.T) {
	tests := map[string]bool{
		"1": true, "true": true, "TRUE": true, "True": true, "yes": true, "on": true,
		"": false, "0": false, "false": false, "no": false, "YES": false, "off": false,
	}
	for val, want := range tests {
		t.Run("value="+val, func(t *testing.T) {
			t.Setenv("HARNESS_REQUIRE_UNPRIVILEGED", val)
			if got := RequireUnprivilegedEnv(); got != want {
				t.Errorf("RequireUnprivilegedEnv() with %q = %v, want %v", val, got, want)
			}
		})
	}
}
