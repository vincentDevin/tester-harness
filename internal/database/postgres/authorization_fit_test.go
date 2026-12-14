package postgres

import (
	"errors"
	"strings"
	"testing"

	"tester-harness/internal/sandbox"
)

func TestAuthorizationAdmits(t *testing.T) {
	scoped := Authorization{ID: 7, Scope: &sandbox.TargetScope{Hostnames: []string{".example.com"}}}
	inside := sandbox.Scope{Hostnames: []string{"app.example.com"}}
	outside := sandbox.Scope{Hostnames: []string{"app.other.test"}}
	for name, tc := range map[string]struct {
		auth    Authorization
		scope   sandbox.Scope
		planned bool
		want    string // "" = admitted
	}{
		"inside":                        {scoped, inside, false, ""},
		"outside":                       {scoped, outside, false, "client authorization 7: app.other.test is outside"},
		"planned and naming nothing":    {scoped, sandbox.Scope{}, true, ""},
		"running and naming nothing":    {scoped, sandbox.Scope{}, false, "names no targets"},
		"planned is still checked":      {scoped, outside, true, "app.other.test"},
		"no machine-checked scope":      {Authorization{ID: 8}, outside, false, ""},
		"nothing checks an empty scope": {Authorization{ID: 8}, sandbox.Scope{}, false, ""},
	} {
		err := tc.auth.Admits(tc.scope, tc.planned)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.want != "" && (!errors.Is(err, ErrOutsideAuthorization) || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: err = %v, want ErrOutsideAuthorization mentioning %q", name, err, tc.want)
		}
	}
}
