package preflight

// checkEngagementRequirement reports the immutable floor's engagement rule:
// target-touching tools always need a bound engagement.
func checkEngagementRequirement() Check {
	return Check{Name: "engagement", Status: StatusOK, Detail: "target-touching tools require a bound engagement (accountability floor)"}
}
