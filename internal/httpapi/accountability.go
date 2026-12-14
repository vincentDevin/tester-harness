package httpapi

import (
	"net/http"

	"tester-harness/internal/accountability"
)

// accountabilityFloor reports the immutable accountability floor: every
// component is enforced in code and has no configuration path that turns it
// off. The endpoint is read-only by design.
func (a *API) accountabilityFloor(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, accountability.Current())
}
