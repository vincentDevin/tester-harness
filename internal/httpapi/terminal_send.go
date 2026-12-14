package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"tester-harness/internal/attest"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/terminal"
	"tester-harness/internal/toolapi"
)

// maxTerminalLine bounds a command line an operator sends.
const maxTerminalLine = 4096

type terminalSendRequest struct {
	Command  string           `json:"command"`
	Enter    *bool            `json:"enter"`
	By       string           `json:"by"`
	Envelope *attest.Envelope `json:"envelope"`
}

// terminalSend sends a command line to one of the engagement's tmux sessions.
// It runs tmux-send through the gate an agent's call goes through, under the
// operator source, so the same rules refuse it and it is recorded the same
// way. The send itself is recorded first, signed or attested by name. When
// the gate holds it for approval, the answer is 202 with the request's id,
// and it runs once approved.
func (a *API) terminalSend(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	session := r.PathValue("session")
	var req terminalSendRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	req.By = strings.TrimSpace(req.By)
	switch {
	case !terminal.Own(id, session):
		writeErr(w, http.StatusBadRequest, "not one of the engagement's sessions")
		return
	case lineInvalid(req.Command) != "":
		writeErr(w, http.StatusBadRequest, lineInvalid(req.Command))
		return
	case req.Envelope != nil && req.By != "":
		writeErr(w, http.StatusBadRequest, "send either a signed envelope or by, not both")
		return
	case req.Envelope == nil && a.d.RequireOperatorSignature:
		writeErr(w, http.StatusForbidden, "The accountability floor requires an operator signature: sign the send prepared at send/prepare with an enrolled operator key")
		return
	case req.Envelope == nil && req.By == "":
		writeErr(w, http.StatusBadRequest, "by is required")
		return
	case a.d.Server == nil || a.d.TerminalSends == nil || a.d.Engagements == nil:
		writeErr(w, http.StatusServiceUnavailable, "sending to a terminal needs the tool server and Postgres")
		return
	}
	enter := req.Enter == nil || *req.Enter
	masked := a.d.Redactor.MaskText(req.Command)

	ctx, cancel := reqCtx(r)
	defer cancel()
	eng, err := a.d.Engagements.Get(ctx, id)
	if err != nil {
		writeLookupErr(w, err, "engagement not found")
		return
	}
	sent, err := a.d.TerminalSends.Record(ctx, pgdb.TerminalSendInput{EngagementID: id, Session: session, Line: req.Command,
		Masked: masked, Enter: enter, By: req.By, Envelope: req.Envelope, At: time.Now()})
	if err != nil {
		writeSendErr(w, err)
		return
	}
	if a.d.Bus != nil {
		for _, ev := range sent.Audited {
			a.d.Bus.Publish(ev)
		}
	}

	// The send outlives the request: once held for approval, it waits for the
	// operator's decision after the 202 is answered.
	bound, err := sandbox.BindEngagement(context.WithoutCancel(r.Context()), eng.ID, eng.TargetIDString(), eng.Target, eng.Scope, eng.BindState())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	held := make(chan pgdb.ApprovalRequest, 1)
	bound = execgate.WithApprovalHeld(bound, func(req pgdb.ApprovalRequest) {
		select {
		case held <- req:
		default:
		}
	})
	bound = execgate.WithRequester(bound, sent.OperatorID)
	bound, refusal := execgate.WithRefusal(bound)
	type outcome struct {
		res *toolapi.ToolResult
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		res, _, err := a.d.Server.CallToolAsOperator(bound, mcp.ToolTmuxSend, map[string]any{
			"command": req.Command, "session": session, "enter": enter,
		})
		done <- outcome{res, err}
	}()

	reply := map[string]any{"engagement_id": id, "session": session, "command": masked, "enter": enter, "by": sent.By}
	if sent.SignoffID != 0 {
		reply["signoff_id"] = sent.SignoffID
	}
	select {
	case req := <-held:
		reply["approval_id"], reply["status"] = req.ID, "pending"
		writeJSON(w, http.StatusAccepted, reply)
	case out := <-done:
		switch {
		case out.err != nil:
			writeJSON(w, http.StatusForbidden, map[string]any{"error": out.err.Error()})
		case out.res.IsError && refusal.Rule() != "":
			writeJSON(w, http.StatusForbidden, map[string]any{"error": resultText(out.res), "rule": refusal.Rule()})
		case out.res.IsError:
			writeErr(w, http.StatusBadGateway, resultText(out.res))
		default:
			reply["output"] = a.d.Redactor.MaskText(paneOutput(resultText(out.res)))
			writeJSON(w, http.StatusOK, reply)
		}
	}
}

// lineInvalid says why a command line cannot be sent, or "" when it can: it
// is one line, not blank, and within the limit.
func lineInvalid(line string) string {
	switch {
	case strings.TrimSpace(line) == "":
		return "command is required"
	case strings.ContainsAny(line, "\r\n"):
		return "command is one line: send each line on its own"
	case len(line) > maxTerminalLine:
		return "command is longer than 4096 bytes"
	}
	return ""
}

func resultText(res *toolapi.ToolResult) string {
	if res == nil || len(res.Content) == 0 {
		return ""
	}
	return res.Content[0].Text
}

// paneOutput is the pane tmux-send captured after the line, without its
// trailing blank lines, or the result as it stands when it is not
// tmux-send's (a dry run's plan).
func paneOutput(text string) string {
	var out struct {
		Output *string `json:"output"`
	}
	if json.Unmarshal([]byte(text), &out) == nil && out.Output != nil {
		return strings.TrimRight(*out.Output, "\n ")
	}
	return text
}

func writeSendErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, pgdb.ErrEngagementFinished), errors.Is(err, pgdb.ErrSignoffStale):
		writeErr(w, http.StatusConflict, err.Error())
	default:
		writeDecisionErr(w, err)
	}
}

type prepareSendRequest struct {
	Operator    string `json:"operator"`
	KeyID       string `json:"key_id"`
	Command     string `json:"command"`
	Attestation string `json:"attestation"`
}

// terminalSendPrepare returns the statement an operator signs, with their
// own key, to send a command line to a session.
func (a *API) terminalSendPrepare(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	session := r.PathValue("session")
	var req prepareSendRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	switch {
	case !terminal.Own(id, session):
		writeErr(w, http.StatusBadRequest, "not one of the engagement's sessions")
		return
	case lineInvalid(req.Command) != "":
		writeErr(w, http.StatusBadRequest, lineInvalid(req.Command))
		return
	case a.d.TerminalSends == nil:
		writeErr(w, http.StatusServiceUnavailable, "sending to a terminal needs Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	p, err := a.d.TerminalSends.Prepare(ctx, pgdb.PrepareTerminalSendInput{EngagementID: id, Session: session, Line: req.Command,
		Operator: req.Operator, KeyID: req.KeyID, Attestation: req.Attestation})
	if err != nil {
		writeSignoffErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"statement":        base64.StdEncoding.EncodeToString(p.Canonical),
		"statement_sha256": p.SHA256,
		"payload_type":     attest.PayloadType,
		"summary":          p.Summary,
	})
}
