package postgres

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"tester-harness/internal/bounty"
	"tester-harness/internal/sandbox"
)

// ErrProgramScope is an imported program saved with a scope other than the
// one its document maps to.
var ErrProgramScope = errors.New("the scope is not the program's mapped scope")

// importProgram reads an authorization's document as a bug-bounty program in
// format and checks that the scope given with it is the one the program maps
// to. The program is derived from the attested document and the scope's
// digest is in the attestation, so neither needs a signature of its own.
func importProgram(format string, document []byte, scope *sandbox.TargetScope) (*bounty.Imported, error) {
	imp, mapped, err := bounty.Import(format, bytes.NewReader(document))
	if err != nil {
		return nil, err
	}
	if scope == nil {
		return nil, fmt.Errorf("%w: save an imported program with the scope it maps to", ErrProgramScope)
	}
	want, _, err := ScopeDigest(mapped)
	if err != nil {
		return nil, err
	}
	got, _, err := ScopeDigest(*scope)
	if err != nil {
		return nil, err
	}
	if got != want {
		return nil, fmt.Errorf("%w: the submitted scope's digest is %s, the program's is %s", ErrProgramScope, got, want)
	}
	return &imp, nil
}

// storedProgram is the program column: the program and what of it the gate
// cannot enforce. Its format and parser version have columns of their own.
type storedProgram struct {
	bounty.Program
	Unsupported []bounty.Unsupported `json:"unsupported,omitempty"`
}

// programRow is the program columns of an authorization being stored.
type programRow struct {
	raw     []byte
	format  string
	version int
}

// programColumns are an imported program as stored, or all empty.
func programColumns(p *bounty.Imported) (programRow, error) {
	if p == nil {
		return programRow{}, nil
	}
	raw, err := json.Marshal(storedProgram{Program: p.Program, Unsupported: p.Unsupported})
	return programRow{raw: raw, format: p.Format, version: p.ParserVersion}, err
}

// loadProgram is an imported program read back from its columns.
func loadProgram(raw []byte, format string, version int) (*bounty.Imported, error) {
	var p bounty.Imported
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	p.Format, p.ParserVersion = format, version
	return &p, nil
}
