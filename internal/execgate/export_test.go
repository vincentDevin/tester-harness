package execgate

// Test seams for the dry-run path.

func (e *Executor) SetPlanObserver(o PlanObserver) { e.planObserver = o }

func (e *Executor) SetSafeMode(on bool) { e.safeMode = on }
