// Command harness-signoff is an operator's offline signing tool. It generates
// an Ed25519 key, proves possession of it for enrolment, signs prepared
// sign-off statements and verifies signed envelopes. It never touches the
// network: statements come in and envelopes go out as files or stdin/stdout,
// so it works across an air gap and composes with curl.
//
// The private key belongs on the operator's machine, never on the harness
// host. It is a PKCS#8 PEM file protected only by its file permissions.
//
// Exit codes: 0 ok, 1 verification failed, 2 usage or input error.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

const (
	exitOK     = 0
	exitFailed = 1
	exitUsage  = 2
)

// errVerify marks a verification failure (exit 1). Every other error is a
// usage or input error (exit 2).
var errVerify = errors.New("verification failed")

type command struct {
	run     func(args []string, stdin io.Reader, stdout, stderr io.Writer) error
	summary string
}

var commands = map[string]command{
	"keygen":      {cmdKeygen, "generate a key pair; write the private key (0600) and print the public key"},
	"pubkey":      {cmdPubkey, "print a private key's public key and key_id, for enrolment"},
	"enrol-proof": {cmdEnrolProof, "print the key-enrolment request body, with its proof of possession"},
	"sign":        {cmdSign, "show a prepared statement and print the DSSE envelope signing it"},
	"verify":      {cmdVerify, "verify an envelope against a public key and print its statement"},
}

var commandOrder = []string{"keygen", "pubkey", "enrol-proof", "sign", "verify"}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return exitUsage
	}
	cmd, ok := commands[args[0]]
	if !ok {
		if args[0] == "-h" || args[0] == "-help" || args[0] == "--help" || args[0] == "help" {
			usage(stderr)
			return exitOK
		}
		fmt.Fprintf(stderr, "harness-signoff: unknown command %q\n\n", args[0])
		usage(stderr)
		return exitUsage
	}
	err := cmd.run(args[1:], stdin, stdout, stderr)
	switch {
	case err == nil:
		return exitOK
	case errors.Is(err, flag.ErrHelp):
		return exitOK
	case errors.Is(err, errVerify):
		fmt.Fprintf(stderr, "harness-signoff %s: %v\n", args[0], err)
		return exitFailed
	default:
		fmt.Fprintf(stderr, "harness-signoff %s: %v\n", args[0], err)
		return exitUsage
	}
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage: harness-signoff <command> [flags]")
	fmt.Fprintln(w)
	for _, name := range commandOrder {
		fmt.Fprintf(w, "  %-12s %s\n", name, commands[name].summary)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Run 'harness-signoff <command> -h' for its flags.")
}

// flags returns a flag set that reports errors instead of exiting.
func flags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("harness-signoff "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

// parse parses args and refuses stray operands.
func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return nil
}

// required reports the first empty flag among names.
func required(fs *flag.FlagSet, names ...string) error {
	for _, n := range names {
		if fs.Lookup(n).Value.String() == "" {
			return fmt.Errorf("-%s is required", n)
		}
	}
	return nil
}
