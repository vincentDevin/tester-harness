// Package auditbundle writes and reads an engagement's audit bundle: a tar
// archive of the engagement's record (its segment of the audit chain, the
// signed checkpoints over it, sign-offs, operators' public keys, Rules of
// Engagement, authorization, clients, approvals and checkpoints) with a
// manifest of every member's digest, signed by the instance key. Anyone with
// the bundle and the instance's public key can check it offline, so the
// package depends only on the standard library, internal/attest and
// internal/auditchain.
package auditbundle

import (
	"archive/tar"
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"tester-harness/internal/attest"
)

// FormatVersion is the bundle format this package writes, and the newest it
// reads.
const FormatVersion = 1

// The manifest and its signature.
const (
	ManifestPath  = "manifest.json"
	SignaturePath = "manifest.dsse.json"
)

// Member kinds of format 1. A reader checks the digest of a member of a kind
// it does not know and otherwise leaves it alone, so later kinds need no new
// format version.
const (
	KindChain               = "chain"
	KindChainCheckpoints    = "chain_checkpoints"
	KindSignoffs            = "signoffs"
	KindOperators           = "operators"
	KindRoE                 = "roe"
	KindAuthorization       = "authorization"
	KindClients             = "clients"
	KindApprovals           = "approvals"
	KindOperatorCheckpoints = "operator_checkpoints"
	KindEvidence            = "evidence"
	KindInstance            = "instance"

	// A full bundle's members besides those: the engagement's deliverable.
	KindReport           = "report"
	KindReportJSON       = "report_json"
	KindFindings         = "findings"
	KindAttempts         = "attempts"
	KindDetectionResults = "detection_results"
	KindHTTPExchanges    = "http_exchanges"
	KindRetests          = "retests"
	KindPersistenceTests = "persistence_tests"
	KindHosts            = "hosts"
	KindAssetClasses     = "asset_classes"
	// KindEvidenceBlob is an evidence blob the engagement's evidence index
	// cites, kept at BlobPath of its address; KindEvidenceMissing lists the
	// cited blobs that were no longer stored.
	KindEvidenceBlob    = "evidence_blob"
	KindEvidenceMissing = "evidence_missing"
	// KindAuthorizationDocument is the attached authorization's document.
	KindAuthorizationDocument = "authorization_document"
)

// Depths of a bundle. An audit bundle is what a third party verifies the
// engagement's conduct from; a full one adds the engagement's deliverable
// and working record.
const (
	DepthAudit = "audit"
	DepthFull  = "full"
)

// ErrMismatch marks a bundle that reads as an archive but does not match its
// manifest: a member missing, unlisted, listed twice, or not the size or
// digest the manifest says.
var ErrMismatch = errors.New("auditbundle: the bundle does not match its manifest")

// paths is where each kind is kept: newline-delimited JSON records, one JSON
// document, or the rendered report.
var paths = map[string]string{
	KindChain:                 "chain.ndjson",
	KindChainCheckpoints:      "chain_checkpoints.ndjson",
	KindSignoffs:              "signoffs.ndjson",
	KindOperators:             "operators.json",
	KindRoE:                   "roe.ndjson",
	KindAuthorization:         "authorization.json",
	KindClients:               "clients.json",
	KindApprovals:             "approvals.ndjson",
	KindOperatorCheckpoints:   "operator_checkpoints.ndjson",
	KindEvidence:              "evidence.ndjson",
	KindInstance:              "instance.json",
	KindReport:                "report.md",
	KindReportJSON:            "report.json",
	KindFindings:              "findings.ndjson",
	KindAttempts:              "attempts.ndjson",
	KindDetectionResults:      "detection_results.ndjson",
	KindHTTPExchanges:         "http_exchanges.ndjson",
	KindRetests:               "retests.ndjson",
	KindPersistenceTests:      "persistence_tests.ndjson",
	KindHosts:                 "hosts.ndjson",
	KindAssetClasses:          "asset_classes.ndjson",
	KindEvidenceMissing:       "evidence_missing.ndjson",
	KindAuthorizationDocument: "authorization_document",
}

// blobDir holds a bundle's evidence blobs, each named by its address: the
// one directory a bundle has.
const blobDir = "evidence/"

// BlobPath is where a bundle keeps the evidence blob with address sha.
func BlobPath(sha string) string { return blobDir + sha }

// blobAddress is the address a blob path names, and whether name is one.
func blobAddress(name string) (string, bool) {
	sha, ok := strings.CutPrefix(name, blobDir)
	return sha, ok && sha256Hex.MatchString(sha)
}

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// pathOf is where content c is kept.
func pathOf(c Content) (string, error) {
	if c.Kind != KindEvidenceBlob {
		if path, ok := paths[c.Kind]; ok {
			return path, nil
		}
		return "", fmt.Errorf("auditbundle: unknown member kind %q", c.Kind)
	}
	if sha, ok := blobAddress(c.Path); !ok || digest(c.Data) != sha {
		return "", fmt.Errorf("auditbundle: blob %q is not kept at its address", c.Path)
	}
	return c.Path, nil
}

// Manifest describes a bundle. ExportedAt is the only clock reading in it,
// so exporting the same record twice differs only there.
type Manifest struct {
	Format     int        `json:"format"`
	Harness    string     `json:"harness_version"`
	Depth      string     `json:"depth"`
	Engagement Engagement `json:"engagement"`
	ExportedAt string     `json:"exported_at"`
	Segment    Segment    `json:"segment"`
	Assurance  Assurance  `json:"assurance"`
	Members    []Member   `json:"members"`
}

// Engagement names the engagement a bundle records.
type Engagement struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// Segment is the stretch of the audit chain in the bundle: from its first row,
// which links to FirstPrevHash ("" at the start of the chain), to its last.
// It ends at a signed checkpoint where one covers it.
type Segment struct {
	FirstRowID    int64  `json:"first_row_id"`
	FirstPrevHash string `json:"first_prev_hash"`
	LastRowID     int64  `json:"last_row_id"`
	HeadHash      string `json:"head_hash"`
	CheckpointID  int64  `json:"checkpoint_id,omitempty"`
}

// Assurance is what the harness enforced and what its log may lack: the
// enforcement settings in force at export, the gaps it recorded and the rows
// not yet sealed.
type Assurance struct {
	Settings map[string]bool `json:"settings"`
	Gaps     int64           `json:"audit_gaps"`
	Dropped  int64           `json:"dropped_events"`
	Unsealed int64           `json:"unsealed_rows"`
}

// Member is one file of the bundle as the manifest lists it.
type Member struct {
	Kind    string `json:"kind"`
	Path    string `json:"path"`
	SHA256  string `json:"sha256"`
	Bytes   int64  `json:"bytes"`
	Records int    `json:"records"`
}

// ManifestSubject is what the instance signs over a manifest.
type ManifestSubject struct {
	Format         int    `json:"format"`
	EngagementID   int64  `json:"engagement_id"`
	ManifestSHA256 string `json:"manifest_sha256"`
}

// StubLine is a chain.ndjson line for a row the bundle does not disclose: its
// id and leaf, enough to carry the chain across it. A format 1 row has no
// leaf, so its stub carries its hash. Rows the bundle discloses are full
// auditchain.Line records.
type StubLine struct {
	RowID   int64  `json:"row_id"`
	Version int    `json:"chain_version"`
	Stub    bool   `json:"stub"`
	Leaf    string `json:"leaf_hash,omitempty"`
	Hash    string `json:"hash,omitempty"`
}

// Content is a member to write. Path is an evidence blob's BlobPath; every
// other kind's path is fixed.
type Content struct {
	Kind    string
	Path    string
	Data    []byte
	Records int
}

// Signer signs as the harness instance.
type Signer interface {
	Sign(kind string, subject any, at time.Time) (attest.Envelope, error)
}

// headerTime is every member's modification time: the bundle's bytes may not
// depend on when it was written.
var headerTime = time.Unix(0, 0).UTC()

// Write writes a bundle of members to w: the members in path order, then the
// manifest m listing them, then its signature by signer, and returns the
// manifest's digest. Headers carry fixed times, modes and owners, so the same
// input gives the same bytes.
func Write(w io.Writer, m Manifest, members []Content, signer Signer) (string, error) {
	at, err := time.Parse(time.RFC3339, m.ExportedAt)
	if err != nil {
		return "", fmt.Errorf("auditbundle: exported_at: %w", err)
	}
	sorted := slices.Clone(members)
	for i, c := range sorted {
		if sorted[i].Path, err = pathOf(c); err != nil {
			return "", err
		}
	}
	slices.SortFunc(sorted, func(a, b Content) int { return cmp.Compare(a.Path, b.Path) })
	m.Format, m.Members = FormatVersion, make([]Member, 0, len(sorted))
	for i, c := range sorted {
		if i > 0 && sorted[i-1].Path == c.Path {
			return "", fmt.Errorf("auditbundle: two members at %s", c.Path)
		}
		m.Members = append(m.Members, Member{Kind: c.Kind, Path: c.Path, SHA256: digest(c.Data), Bytes: int64(len(c.Data)), Records: c.Records})
	}
	manifest, err := encode(m)
	if err != nil {
		return "", err
	}
	sum := digest(manifest)
	env, err := signer.Sign(attest.KindBundleManifest, ManifestSubject{Format: m.Format, EngagementID: m.Engagement.ID, ManifestSHA256: sum}, at)
	if err != nil {
		return "", fmt.Errorf("auditbundle: sign the manifest: %w", err)
	}
	signature, err := encode(env)
	if err != nil {
		return "", err
	}

	tw := tar.NewWriter(w)
	for _, c := range sorted {
		if err := writeFile(tw, c.Path, c.Data); err != nil {
			return "", err
		}
	}
	if err := writeFile(tw, ManifestPath, manifest); err != nil {
		return "", err
	}
	if err := writeFile(tw, SignaturePath, signature); err != nil {
		return "", err
	}
	return sum, tw.Close()
}

func writeFile(tw *tar.Writer, name string, data []byte) error {
	hdr := &tar.Header{Typeflag: tar.TypeReg, Name: name, Size: int64(len(data)), Mode: 0o644, ModTime: headerTime, Format: tar.FormatUSTAR}
	if err := tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("auditbundle: %s: %w", name, err)
	}
	if _, err := tw.Write(data); err != nil {
		return fmt.Errorf("auditbundle: %s: %w", name, err)
	}
	return nil
}

// encode is v's indented JSON, without HTML escaping.
func encode(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("auditbundle: encode: %w", err)
	}
	return b.Bytes(), nil
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Limits bound what reading a bundle may take.
type Limits struct {
	MaxMembers     int
	MaxMemberBytes int64
	MaxTotalBytes  int64
}

// DefaultLimits suit any engagement the harness records, with its evidence.
var DefaultLimits = Limits{MaxMembers: 1 << 16, MaxMemberBytes: 512 << 20, MaxTotalBytes: 2 << 30}

// Bundle is a bundle as read.
type Bundle struct {
	Manifest  Manifest
	Signature attest.Envelope
	// Members holds every member's bytes by path; each matched the manifest.
	Members map[string][]byte
	// manifest is the manifest's bytes, which its signature covers.
	manifest []byte
}

// Read reads a bundle from r within lim. It refuses an entry that is not a
// regular file with a plain name, a duplicate, an entry past a limit, a
// manifest of a format it does not read, and any member the manifest does not
// list or whose digest or size differs from it. The signature is checked by
// VerifySignature.
func Read(r io.Reader, lim Limits) (*Bundle, error) {
	files := map[string][]byte{}
	var total int64
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("auditbundle: %w", err)
		}
		_, dup := files[hdr.Name]
		switch {
		case hdr.Typeflag != tar.TypeReg:
			return nil, fmt.Errorf("auditbundle: %s is not a regular file", hdr.Name)
		case !memberName(hdr.Name):
			return nil, fmt.Errorf("auditbundle: %q is not a plain file name or an evidence blob's", hdr.Name)
		case dup:
			return nil, fmt.Errorf("auditbundle: %s appears twice", hdr.Name)
		case len(files) >= lim.MaxMembers:
			return nil, fmt.Errorf("auditbundle: more than %d members", lim.MaxMembers)
		case hdr.Size > lim.MaxMemberBytes || total+hdr.Size > lim.MaxTotalBytes:
			return nil, fmt.Errorf("auditbundle: %s is past the size limit", hdr.Name)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			return nil, fmt.Errorf("auditbundle: %s: %w", hdr.Name, err)
		}
		files[hdr.Name], total = data, total+int64(len(data))
	}

	b := &Bundle{manifest: files[ManifestPath], Members: map[string][]byte{}}
	if b.manifest == nil || files[SignaturePath] == nil {
		return nil, errors.New("auditbundle: no manifest, or no signature over it")
	}
	if err := strictDecode(b.manifest, &b.Manifest); err != nil {
		return nil, fmt.Errorf("auditbundle: manifest: %w", err)
	}
	if err := json.Unmarshal(files[SignaturePath], &b.Signature); err != nil {
		return nil, fmt.Errorf("auditbundle: signature: %w", err)
	}
	if f := b.Manifest.Format; f < 1 || f > FormatVersion {
		return nil, fmt.Errorf("auditbundle: format %d is not one this reader knows", f)
	}
	for _, m := range b.Manifest.Members {
		data, ok := files[m.Path]
		_, dup := b.Members[m.Path]
		switch {
		case !ok || !memberName(m.Path) || m.Path == ManifestPath || m.Path == SignaturePath:
			return nil, fmt.Errorf("%w: member %s is missing", ErrMismatch, m.Path)
		case dup:
			return nil, fmt.Errorf("%w: member %s is listed twice", ErrMismatch, m.Path)
		case int64(len(data)) != m.Bytes || digest(data) != m.SHA256:
			return nil, fmt.Errorf("%w: member %s is not the size or digest it lists", ErrMismatch, m.Path)
		}
		b.Members[m.Path] = data
	}
	if len(files) != len(b.Members)+2 {
		return nil, fmt.Errorf("%w: a file it does not list", ErrMismatch)
	}
	return b, nil
}

// memberName is a name a member may have: a plain file name at the bundle's
// top level, or an evidence blob's path.
func memberName(name string) bool {
	_, blob := blobAddress(name)
	return blob || name != "" && name != "." && name != ".." && !bytes.ContainsAny([]byte(name), `/\`)
}

func strictDecode(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

// VerifySignature checks the manifest's signature against the instance key
// pub, and that what it signed is this manifest.
func (b *Bundle) VerifySignature(pub ed25519.PublicKey) (attest.InstanceStatement, error) {
	stmt, err := attest.VerifyInstance(b.Signature, pub, attest.KindBundleManifest)
	if err != nil {
		return attest.InstanceStatement{}, fmt.Errorf("auditbundle: %w", err)
	}
	var sub ManifestSubject
	if err := json.Unmarshal(stmt.Subject, &sub); err != nil {
		return attest.InstanceStatement{}, fmt.Errorf("auditbundle: signed subject: %w", err)
	}
	if want := (ManifestSubject{Format: b.Manifest.Format, EngagementID: b.Manifest.Engagement.ID, ManifestSHA256: digest(b.manifest)}); sub != want {
		return attest.InstanceStatement{}, errors.New("auditbundle: the signature is over another manifest")
	}
	return stmt, nil
}
