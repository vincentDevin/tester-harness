package retest

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"

	"tester-harness/internal/roe"
	"tester-harness/internal/sandbox"
)

// ErrNothingToRetest is a retest none of whose findings has a recipe that
// reaches a host the baseline's scope allowed.
var ErrNothingToRetest = errors.New("retest: no finding has a recipe that reaches a host in the baseline's scope")

// Draft is the Rules of Engagement draft of a retest: the baseline's signed
// document, narrowed to what the recipes re-run. Its scope allows only the
// hosts the recipes reach that the baseline allowed, its exploits only the
// recipes' techniques, one attempt per step that runs one, and it plans no
// campaign. Every other clause is the baseline's, unchanged. A recipe host
// the baseline did not allow is left out, so the gate refuses its check.
func Draft(baseline roe.Document, recipes []Recipe) (roe.Document, error) {
	var base sandbox.Scope
	if len(baseline.Scope) > 0 {
		if err := json.Unmarshal(baseline.Scope, &base); err != nil {
			return roe.Document{}, fmt.Errorf("retest: the baseline's scope: %w", err)
		}
	}
	var hosts []string
	attempts := map[string]int{}
	var techniques []string
	for _, r := range recipes {
		for _, h := range sandbox.Hosts(r.Targets()) {
			if base.Allow([]string{h}) == nil && !slices.Contains(hosts, h) {
				hosts = append(hosts, h)
			}
		}
		for _, s := range r.Steps {
			technique, _ := s.Args["technique"].(string)
			if s.Tool != exploitTool || technique == "" {
				continue
			}
			if attempts[technique] == 0 {
				techniques = append(techniques, technique)
			}
			attempts[technique]++
		}
	}
	if len(hosts) == 0 {
		return roe.Document{}, ErrNothingToRetest
	}

	scope := base
	scope.CIDRs, scope.Hostnames, scope.URLGlobs, scope.BoundedHop = nil, nil, nil, nil
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip == nil {
			scope.Hostnames = append(scope.Hostnames, h)
		} else if ip.To4() != nil {
			scope.CIDRs = append(scope.CIDRs, h+"/32")
		} else {
			scope.CIDRs = append(scope.CIDRs, h+"/128")
		}
	}
	raw, err := json.Marshal(scope)
	if err != nil {
		return roe.Document{}, err
	}

	out := baseline
	// The exploit plan is a version 2 clause; a version 1 baseline's absent
	// clauses mean the same at version 2.
	out.SchemaVersion = roe.SchemaVersion
	out.Scope = raw
	out.Campaign = nil
	out.Exploits = nil
	for _, t := range techniques {
		n := attempts[t]
		out.Exploits = append(out.Exploits, roe.ExploitPlan{Technique: t, MaxAttempts: &n, Rationale: "re-run of the proof of a finding under retest"})
	}
	return out, nil
}

// Secrets lists, once each and sorted, the secrets the recipes need.
func Secrets(recipes []Recipe) []string {
	var out []string
	for _, r := range recipes {
		for _, s := range r.NeedsSecrets {
			if !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	slices.Sort(out)
	return out
}
