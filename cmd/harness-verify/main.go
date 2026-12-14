// Command harness-verify checks an engagement's audit bundle offline. It
// trusts only the keys and witness checkpoints given on its command line, and
// needs no database, network or harness.
//
//	harness-verify [--trust-instance key_id] [--trust-operator key_id]...
//	               [--checkpoint file]... [--json] bundle.tar
//
// It exits 0 when every check passed, 1 when one failed, and 2 when the bundle
// or a witness could not be read.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"tester-harness/internal/attest"
	"tester-harness/internal/auditbundle"
	"tester-harness/internal/auditverify"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// repeated is a flag given any number of times.
type repeated []string

func (r *repeated) String() string     { return strings.Join(*r, ",") }
func (r *repeated) Set(v string) error { *r = append(*r, v); return nil }

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("harness-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	instance := fs.String("trust-instance", "", "pin the instance key `id`, obtained apart from the bundle")
	var operators, witnesses repeated
	fs.Var(&operators, "trust-operator", "pin an operator key `id`; repeatable")
	fs.Var(&witnesses, "checkpoint", "a witness copy of a signed chain checkpoint, as a `file`; repeatable")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: harness-verify [flags] bundle.tar")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	opts := auditverify.Options{InstanceKeyID: *instance, OperatorKeyIDs: operators}
	for _, path := range witnesses {
		env, err := readWitness(path)
		if err != nil {
			fmt.Fprintf(stderr, "harness-verify: witness %s: %v\n", path, err)
			return 2
		}
		opts.Witnesses = append(opts.Witnesses, env)
	}

	f, err := os.Open(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "harness-verify: %v\n", err)
		return 2
	}
	defer f.Close()
	var r auditverify.Report
	switch b, err := auditbundle.Read(f, auditbundle.DefaultLimits); {
	case errors.Is(err, auditbundle.ErrMismatch):
		r.Checks = []auditverify.Check{{Name: "archive", Outcome: auditverify.Fail, Detail: err.Error()}}
	case err != nil:
		fmt.Fprintf(stderr, "harness-verify: %s is not a readable audit bundle: %v\n", fs.Arg(0), err)
		return 2
	default:
		r = auditverify.Verify(b, opts)
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(r); err != nil {
			fmt.Fprintf(stderr, "harness-verify: write report: %v\n", err)
			return 1
		}
	} else if err := summarise(stdout, r); err != nil {
		fmt.Fprintf(stderr, "harness-verify: write report: %v\n", err)
		return 1
	}
	if !r.OK() {
		return 1
	}
	return 0
}

// summarise writes the report for a person: what was pinned, then each check.
// A write error fails the run: a truncated report must not look clean.
func summarise(w io.Writer, r auditverify.Report) error {
	what := "Audit bundle"
	if r.Depth == auditbundle.DepthFull {
		what = "Full bundle"
	}
	if _, err := fmt.Fprintf(w, "%s of engagement %d %q\n", what, r.Engagement.ID, r.Engagement.Name); err != nil {
		return err
	}
	switch {
	case r.InstancePinned:
		_, err := fmt.Fprintln(w, "Instance key: pinned")
		if err != nil {
			return err
		}
	default:
		if _, err := fmt.Fprintln(w, "Instance key: NOT pinned: the bundle vouches for its own key (--trust-instance)"); err != nil {
			return err
		}
	}
	if r.OperatorsPinned {
		if _, err := fmt.Fprintln(w, "Operator keys: pinned"); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintln(w, "Operator keys: not pinned: any key in operators.json is accepted (--trust-operator)"); err != nil {
			return err
		}
	}
	failed, width := 0, 0
	for _, c := range r.Checks {
		width = max(width, len(c.Name))
	}
	for _, c := range r.Checks {
		if c.Outcome == auditverify.Fail {
			failed++
		}
		if _, err := fmt.Fprintf(w, "  %-4s  %-*s %s\n", strings.ToUpper(c.Outcome), width, c.Name, c.Detail); err != nil {
			return err
		}
		for _, n := range c.Notes {
			if _, err := fmt.Fprintf(w, "        - %s\n", n); err != nil {
				return err
			}
		}
	}
	if failed > 0 {
		_, err := fmt.Fprintf(w, "Result: %d checks failed\n", failed)
		return err
	}
	_, err := fmt.Fprintln(w, "Result: every check passed")
	return err
}

// readWitness reads a witness checkpoint: a bare DSSE envelope, the body a
// witness alert target received, or a chain_checkpoints.ndjson record.
func readWitness(path string) (attest.Envelope, error) {
	f, err := os.Open(path)
	if err != nil {
		return attest.Envelope{}, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return attest.Envelope{}, err
	}
	var forms struct {
		attest.Envelope
		Event struct {
			Payload struct {
				Envelope attest.Envelope `json:"envelope"`
			} `json:"payload"`
		} `json:"event"`
		Record attest.Envelope `json:"envelope"`
	}
	if err := json.Unmarshal(raw, &forms); err != nil {
		return attest.Envelope{}, err
	}
	for _, env := range []attest.Envelope{forms.Envelope, forms.Event.Payload.Envelope, forms.Record} {
		if env.PayloadType != "" {
			return env, nil
		}
	}
	return attest.Envelope{}, errors.New("not a checkpoint envelope, witness alert or checkpoint record")
}
