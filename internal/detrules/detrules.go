// Package detrules parses an external detection-rule corpus — Sigma, Suricata,
// YARA, KQL and Zeek content — from an operator-supplied archive into a
// format-agnostic, ATT&CK-indexed Rule the harness can store, chart coverage
// against and adjudicate with. Parsing is pure and offline: it reads the
// archive in memory, never extracts a member to disk, never executes anything,
// and bounds a hostile archive by size, member count and per-member size. A
// rule that fails to parse is skipped and reported, never fatal; technique ids
// the build's ATT&CK dataset does not know are kept separately and reported
// rather than dropped.
package detrules

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"

	"tester-harness/internal/attck"
)

// Rule formats.
const (
	FormatSigma    = "sigma"
	FormatSuricata = "suricata"
	FormatYARA     = "yara"
	FormatKQL      = "kql"
	FormatZeek     = "zeek"
)

// Rule is one detection rule, reduced to what the store, coverage and
// adjudication need. Body is the rule's own text, kept verbatim; it is
// third-party content and is never treated as trusted.
type Rule struct {
	RuleUID           string            `json:"rule_uid"`
	Format            string            `json:"format"`
	Title             string            `json:"title"`
	Level             string            `json:"level,omitempty"`
	Status            string            `json:"status,omitempty"`
	LogSource         map[string]string `json:"logsource,omitempty"`
	Techniques        []string          `json:"techniques"`
	UnknownTechniques []string          `json:"unknown_techniques"`
	Body              string            `json:"-"`
	BodySHA256        string            `json:"body_sha256"`
	Path              string            `json:"path"`
	Evaluable         bool              `json:"evaluable"`
	ParseNote         string            `json:"parse_note,omitempty"`
}

// PackMeta is the operator-supplied identity of a pack.
type PackMeta struct {
	Name    string
	Version string
	License string
	Source  string
}

// Pack is an imported pack's identity and counts.
type Pack struct {
	PackMeta
	ArchiveSHA256 string
	ATTCKVersion  string
	RuleCount     int
	SkippedCount  int
}

// Skipped is a member that could not be parsed into a rule.
type Skipped struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// Limits bound a hostile archive.
type Limits struct {
	MaxBytes       int64 // total uncompressed bytes read across all members
	MaxMembers     int   // number of members read
	MaxMemberBytes int64 // one member's uncompressed bytes
}

// DefaultLimits are conservative bounds for an operator-supplied pack.
func DefaultLimits() Limits {
	return Limits{MaxBytes: 128 << 20, MaxMembers: 50000, MaxMemberBytes: 4 << 20}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.MaxBytes <= 0 {
		l.MaxBytes = d.MaxBytes
	}
	if l.MaxMembers <= 0 {
		l.MaxMembers = d.MaxMembers
	}
	if l.MaxMemberBytes <= 0 {
		l.MaxMemberBytes = d.MaxMemberBytes
	}
	return l
}

// ErrArchiveFormat is returned when the bytes are neither a zip nor a tar.
var ErrArchiveFormat = errors.New("detrules: archive is neither zip nor tar(.gz)")

// ErrTooLarge is returned when the archive or a member exceeds a limit.
var ErrTooLarge = errors.New("detrules: archive exceeds its size limits")

type member struct {
	path string
	data []byte
}

// Import parses every recognised rule member of the archive. The returned Pack
// carries the archive digest, this build's ATT&CK version and the rule and skip
// counts; the rules and the skip list describe what was and was not parsed. A
// parse failure is recorded in Skipped, never returned as an error — only an
// unreadable or over-limit archive fails the whole import.
func Import(archive []byte, meta PackMeta, lim Limits) (Pack, []Rule, []Skipped, error) {
	lim = lim.withDefaults()
	if int64(len(archive)) > lim.MaxBytes {
		return Pack{}, nil, nil, fmt.Errorf("%w: %d bytes over %d", ErrTooLarge, len(archive), lim.MaxBytes)
	}
	sum := sha256.Sum256(archive)
	pack := Pack{PackMeta: meta, ArchiveSHA256: hex.EncodeToString(sum[:]), ATTCKVersion: attck.DatasetVersion}

	members, err := readArchive(archive, lim)
	if err != nil {
		return Pack{}, nil, nil, err
	}

	var rules []Rule
	var skipped []Skipped
	for _, m := range members {
		format, ok := formatForPath(m.path)
		if !ok {
			continue // not a rule file (README, LICENSE, index, …): ignored, not skipped
		}
		// A member may hold several rules (a Suricata .rules file, a multi-rule
		// .yar); each parses or is skipped on its own and one bad rule never
		// discards the rest of the file.
		rs, sk := parseRule(format, m.data, m.path)
		rules = append(rules, rs...)
		skipped = append(skipped, sk...)
	}
	pack.RuleCount = len(rules)
	pack.SkippedCount = len(skipped)
	return pack, rules, skipped, nil
}

// readArchive reads a zip, tar or tar.gz entirely in memory, enforcing the
// member-count, per-member and total-byte limits. No member is written to disk.
func readArchive(archive []byte, lim Limits) ([]member, error) {
	switch {
	case len(archive) >= 4 && bytes.Equal(archive[:4], []byte("PK\x03\x04")):
		return readZip(archive, lim)
	case len(archive) >= 2 && archive[0] == 0x1f && archive[1] == 0x8b:
		gz, err := gzip.NewReader(bytes.NewReader(archive))
		if err != nil {
			return nil, fmt.Errorf("detrules: gzip: %w", err)
		}
		defer gz.Close()
		return readTar(gz, lim)
	case looksLikeTar(archive):
		return readTar(bytes.NewReader(archive), lim)
	default:
		return nil, ErrArchiveFormat
	}
}

// looksLikeTar checks the ustar magic at offset 257.
func looksLikeTar(b []byte) bool {
	return len(b) >= 263 && bytes.HasPrefix(b[257:], []byte("ustar"))
}

func readZip(archive []byte, lim Limits) ([]member, error) {
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, fmt.Errorf("detrules: zip: %w", err)
	}
	var out []member
	var total int64
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if len(out) >= lim.MaxMembers {
			return nil, fmt.Errorf("%w: more than %d members", ErrTooLarge, lim.MaxMembers)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("detrules: open %q: %w", f.Name, err)
		}
		data, err := readMember(rc, lim.MaxMemberBytes)
		rc.Close()
		if err != nil {
			return nil, err
		}
		total += int64(len(data))
		if total > lim.MaxBytes {
			return nil, fmt.Errorf("%w: over %d bytes uncompressed", ErrTooLarge, lim.MaxBytes)
		}
		out = append(out, member{path: cleanMemberPath(f.Name), data: data})
	}
	return out, nil
}

func readTar(r io.Reader, lim Limits) ([]member, error) {
	tr := tar.NewReader(r)
	var out []member
	var total int64
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("detrules: tar: %w", err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		if len(out) >= lim.MaxMembers {
			return nil, fmt.Errorf("%w: more than %d members", ErrTooLarge, lim.MaxMembers)
		}
		data, err := readMember(tr, lim.MaxMemberBytes)
		if err != nil {
			return nil, err
		}
		total += int64(len(data))
		if total > lim.MaxBytes {
			return nil, fmt.Errorf("%w: over %d bytes uncompressed", ErrTooLarge, lim.MaxBytes)
		}
		out = append(out, member{path: cleanMemberPath(h.Name), data: data})
	}
	return out, nil
}

// readMember reads at most max bytes, erroring if the member is larger.
func readMember(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("detrules: read member: %w", err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: a member is over %d bytes", ErrTooLarge, limit)
	}
	return data, nil
}

// cleanMemberPath normalises a member path for the stored `path` field. Nothing
// is written to disk, so traversal cannot escape; this only keeps the stored
// path tidy and relative.
func cleanMemberPath(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	p = path.Clean("/" + p)
	return strings.TrimPrefix(p, "/")
}

func formatForPath(p string) (string, bool) {
	ext := strings.ToLower(path.Ext(p))
	switch ext {
	case ".yml", ".yaml":
		return FormatSigma, true
	case ".rules", ".rule":
		return FormatSuricata, true
	case ".yar", ".yara":
		return FormatYARA, true
	case ".kql":
		return FormatKQL, true
	case ".zeek":
		return FormatZeek, true
	default:
		return "", false
	}
}

func parseRule(format string, body []byte, p string) ([]Rule, []Skipped) {
	switch format {
	case FormatSigma:
		return parseSigma(body, p)
	case FormatSuricata:
		return parseSuricata(body, p)
	case FormatYARA:
		return parseYARA(body, p)
	case FormatKQL:
		return parseHeader(FormatKQL, body, p)
	case FormatZeek:
		return parseHeader(FormatZeek, body, p)
	default:
		return nil, []Skipped{{Path: p, Reason: fmt.Sprintf("unknown format %q", format)}}
	}
}

// splitTechniques normalises, de-duplicates and buckets technique ids into
// those this build's ATT&CK dataset knows and those it does not, keeping both
// so version skew is reported rather than dropped.
func splitTechniques(ids []string) (known, unknown []string) {
	seenK, seenU := map[string]bool{}, map[string]bool{}
	for _, raw := range ids {
		id := attck.Normalize(raw)
		if id == "" {
			continue
		}
		if attck.Valid(id) {
			if !seenK[id] {
				seenK[id] = true
				known = append(known, id)
			}
			continue
		}
		if !seenU[id] {
			seenU[id] = true
			unknown = append(unknown, id)
		}
	}
	sort.Strings(known)
	sort.Strings(unknown)
	return known, unknown
}

func bodyDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}
