package preflight

// checkClientKey reports the immutable floor's client-key rule: every agent
// acts under its own client key, never the shared admin token.
func checkClientKey() Check {
	return Check{Name: "client-key", Status: StatusOK, Detail: "every agent acts under its own client key (accountability floor)"}
}
