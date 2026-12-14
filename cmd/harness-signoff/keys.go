package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"tester-harness/internal/attest"
)

func cmdKeygen(args []string, _ io.Reader, stdout, stderr io.Writer) error {
	fs := flags("keygen", stderr)
	out := fs.String("out", "harness-signoff.key", "file to create for the private key (mode 0600, never overwritten)")
	if err := parse(fs, args); err != nil {
		return err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := writeKey(*out, priv); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "private key written to %s; keep it on this machine, never on the harness host\n", *out)
	return writeJSON(stdout, describe(pub))
}

func cmdPubkey(args []string, _ io.Reader, stdout, stderr io.Writer) error {
	fs := flags("pubkey", stderr)
	keyPath := fs.String("key", "", "private key file")
	if err := parse(fs, args); err != nil {
		return err
	}
	if err := required(fs, "key"); err != nil {
		return err
	}
	priv, err := loadKey(*keyPath)
	if err != nil {
		return err
	}
	return writeJSON(stdout, describe(publicOf(priv)))
}

// enrolRequest is the key-enrolment request body: the public key and a
// statement it signed, proving the enroller holds the private half.
type enrolRequest struct {
	Alg       string          `json:"alg"`
	PublicKey string          `json:"public_key"`
	Label     string          `json:"label,omitempty"`
	Proof     attest.Envelope `json:"proof"`
}

func cmdEnrolProof(args []string, _ io.Reader, stdout, stderr io.Writer) error {
	fs := flags("enrol-proof", stderr)
	keyPath := fs.String("key", "", "private key file")
	operator := fs.String("operator", "", "handle of the operator the key is enrolled for")
	label := fs.String("label", "", "optional label for the key, e.g. the machine it lives on")
	if err := parse(fs, args); err != nil {
		return err
	}
	if err := required(fs, "key", "operator"); err != nil {
		return err
	}
	priv, err := loadKey(*keyPath)
	if err != nil {
		return err
	}
	pub := describe(publicOf(priv))
	stmt, err := attest.EnrolStatement(*operator, pub.KeyID, time.Now())
	if err != nil {
		return err
	}
	env, err := attest.Sign(priv, stmt)
	if err != nil {
		return err
	}
	return writeJSON(stdout, enrolRequest{Alg: pub.Alg, PublicKey: pub.PublicKey, Label: *label, Proof: env})
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
