package httpapi

import (
	"encoding/base64"
	"net/http"

	"tester-harness/internal/attest"
)

// instance publishes the instance key's public half, against which the
// instance's own signed statements verify, and where its series of chain
// checkpoints starts.
func (a *API) instance(w http.ResponseWriter, r *http.Request) {
	pub := a.d.InstanceKey
	if len(pub) == 0 {
		writeErr(w, http.StatusServiceUnavailable, "instance key unavailable")
		return
	}
	keyID := attest.KeyID(pub)
	resp := map[string]any{
		"key_id":       keyID,
		"algorithm":    "ed25519",
		"public_key":   base64.StdEncoding.EncodeToString(pub),
		"payload_type": attest.InstancePayloadType,
		"series_start": nil,
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	first, ok, err := a.d.Activity.CheckpointSeriesStart(ctx, keyID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if ok {
		resp["series_start"] = map[string]any{"checkpoint_id": first.ID, "row_id": first.RowID, "created_at": first.CreatedAt}
	}
	writeJSON(w, http.StatusOK, resp)
}
