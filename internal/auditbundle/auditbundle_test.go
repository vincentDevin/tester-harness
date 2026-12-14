package auditbundle

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"go/build"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/attest"
)

type keySigner struct{ priv ed25519.PrivateKey }

func (k keySigner) Sign(kind string, subject any, at time.Time) (attest.Envelope, error) {
	return attest.SignInstance(k.priv, kind, subject, at)
}

func testKey(seed byte) (keySigner, ed25519.PublicKey) {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	return keySigner{priv}, priv.Public().(ed25519.PublicKey)
}

func sampleManifest() Manifest {
	return Manifest{
		Harness: "v0.6.0", Depth: "audit", Engagement: Engagement{ID: 7, Name: "web"}, ExportedAt: "2026-01-02T03:04:05Z",
		Segment:   Segment{FirstRowID: 10, LastRowID: 40, HeadHash: "ab", CheckpointID: 3},
		Assurance: Assurance{Settings: map[string]bool{"REQUIRE_ROE": true, "REQUIRE_CLIENT_KEY": false}, Unsealed: 0},
	}
}

func sampleMembers() []Content {
	return []Content{
		{Kind: KindSignoffs, Data: []byte("{\"id\":1}\n"), Records: 1},
		{Kind: KindChain, Data: []byte("{\"row_id\":10}\n{\"row_id\":11,\"stub\":true}\n"), Records: 2},
		{Kind: KindOperators, Data: []byte(`{"operators":[]}`), Records: 1},
	}
}

func write(t *testing.T, m Manifest, members []Content, s Signer) []byte {
	t.Helper()
	var b bytes.Buffer
	if _, err := Write(&b, m, members, s); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// The same record gives the same bytes, whatever order its members come in,
// and no header carries a clock reading or an owner.
func TestSameInputSameBytes(t *testing.T) {
	t.Parallel()
	key, _ := testKey(1)
	first := write(t, sampleManifest(), sampleMembers(), key)
	reversed := sampleMembers()
	slices.Reverse(reversed)
	if !bytes.Equal(first, write(t, sampleManifest(), reversed, key)) {
		t.Fatal("the same record gave different bytes")
	}

	var names []string
	tr := tar.NewReader(bytes.NewReader(first))
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, hdr.Name)
		if !hdr.ModTime.Equal(time.Unix(0, 0)) || hdr.Mode != 0o644 || hdr.Uid != 0 || hdr.Gid != 0 || hdr.Uname != "" || hdr.Gname != "" {
			t.Errorf("%s header = %+v", hdr.Name, hdr)
		}
	}
	if want := []string{"chain.ndjson", "operators.json", "signoffs.ndjson", ManifestPath, SignaturePath}; !slices.Equal(names, want) {
		t.Errorf("members = %v, want %v", names, want)
	}
}

func TestRoundTrip(t *testing.T) {
	t.Parallel()
	key, pub := testKey(1)
	b, err := Read(bytes.NewReader(write(t, sampleManifest(), sampleMembers(), key)), DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	m := b.Manifest
	if m.Format != FormatVersion || len(m.Members) != 3 || m.Members[0].Kind != KindChain || m.Members[0].Records != 2 ||
		m.Members[0].Bytes != int64(len(b.Members["chain.ndjson"])) || m.Assurance.Settings["REQUIRE_ROE"] != true {
		t.Fatalf("manifest = %+v", m)
	}
	stmt, err := b.VerifySignature(pub)
	if err != nil || stmt.IssuedAt != m.ExportedAt {
		t.Fatalf("signature = %+v, %v", stmt, err)
	}
	if _, other := testKey(2); func() error { _, err := b.VerifySignature(other); return err }() == nil {
		t.Error("the signature verified against another key")
	}
}

type entry struct {
	name string
	data []byte
	flag byte
}

func tarOf(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, e := range entries {
		flag := e.flag
		if flag == 0 {
			flag = tar.TypeReg
		}
		hdr := &tar.Header{Typeflag: flag, Name: e.name, Size: int64(len(e.data)), Mode: 0o644, Linkname: "x"}
		if flag != tar.TypeReg {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if flag == tar.TypeReg {
			if _, err := tw.Write(e.data); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// forge builds a bundle from a manifest and files as given, signing what it
// is told to sign.
func forge(t *testing.T, key Signer, m Manifest, files ...entry) []entry {
	t.Helper()
	raw, err := encode(m)
	if err != nil {
		t.Fatal(err)
	}
	env, err := key.Sign(attest.KindBundleManifest, ManifestSubject{Format: m.Format, EngagementID: m.Engagement.ID, ManifestSHA256: digest(raw)}, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := encode(env)
	return append(files, entry{name: ManifestPath, data: raw}, entry{name: SignaturePath, data: sig})
}

func TestReadRefuses(t *testing.T) {
	t.Parallel()
	key, _ := testKey(1)
	valid, err := Read(bytes.NewReader(write(t, sampleManifest(), sampleMembers(), key)), DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	files := func() []entry {
		var out []entry
		for _, m := range valid.Manifest.Members {
			out = append(out, entry{name: m.Path, data: valid.Members[m.Path]})
		}
		sig, _ := encode(valid.Signature)
		return append(out, entry{name: ManifestPath, data: valid.manifest}, entry{name: SignaturePath, data: sig})
	}
	with := func(edit func([]entry) []entry) []byte { return tarOf(t, edit(files())...) }
	manifest := func(edit func(*Manifest)) []byte {
		m := valid.Manifest
		m.Members = slices.Clone(m.Members)
		edit(&m)
		var fs []entry
		for _, e := range files() {
			if e.name != ManifestPath && e.name != SignaturePath {
				fs = append(fs, e)
			}
		}
		return tarOf(t, forge(t, key, m, fs...)...)
	}
	tight := Limits{MaxMembers: 9, MaxMemberBytes: 1 << 20, MaxTotalBytes: 100}

	for name, c := range map[string]struct {
		bundle []byte
		lim    Limits
		want   string
	}{
		"a link":                         {with(func(e []entry) []entry { return append(e, entry{name: "l", flag: tar.TypeSymlink}) }), DefaultLimits, "not a regular file"},
		"a directory":                    {with(func(e []entry) []entry { return append(e, entry{name: "d", flag: tar.TypeDir}) }), DefaultLimits, "not a regular file"},
		"a nested name":                  {with(func(e []entry) []entry { return append(e, entry{name: "a/b", data: []byte("x")}) }), DefaultLimits, "plain file name"},
		"a parent name":                  {with(func(e []entry) []entry { return append(e, entry{name: "..", data: []byte("x")}) }), DefaultLimits, "plain file name"},
		"a blob not named by an address": {with(func(e []entry) []entry { return append(e, entry{name: "evidence/x", data: []byte("x")}) }), DefaultLimits, "plain file name"},
		"a blob path nested deeper": {with(func(e []entry) []entry {
			return append(e, entry{name: BlobPath(strings.Repeat("a", 64)) + "/x", data: []byte("x")})
		}), DefaultLimits, "plain file name"},
		"a duplicate":        {with(func(e []entry) []entry { return append(e, e[0]) }), DefaultLimits, "appears twice"},
		"too many members":   {with(func(e []entry) []entry { return e }), Limits{MaxMembers: 2, MaxMemberBytes: 1 << 20, MaxTotalBytes: 1 << 20}, "more than 2 members"},
		"too large a member": {with(func(e []entry) []entry { return e }), Limits{MaxMembers: 9, MaxMemberBytes: 16, MaxTotalBytes: 1 << 20}, "size limit"},
		"too large in all":   {with(func(e []entry) []entry { return e }), tight, "size limit"},
		"no manifest":        {with(func(e []entry) []entry { return e[:len(e)-2] }), DefaultLimits, "no manifest"},
		"no signature":       {with(func(e []entry) []entry { return e[:len(e)-1] }), DefaultLimits, "no manifest"},
		"an unlisted file":   {with(func(e []entry) []entry { return append(e, entry{name: "extra.ndjson", data: []byte("{}")}) }), DefaultLimits, "does not list"},
		"an altered member": {with(func(e []entry) []entry {
			e[0].data = bytes.Replace(e[0].data, []byte("10"), []byte("12"), 1)
			return e
		}), DefaultLimits, "not the size or digest"},
		"a missing member": {with(func(e []entry) []entry { return e[1:] }), DefaultLimits, "is missing"},
		"a member twice":   {manifest(func(m *Manifest) { m.Members = append(m.Members, m.Members[0]) }), DefaultLimits, "listed twice"},
		"the manifest as a member": {manifest(func(m *Manifest) {
			m.Members = append(m.Members, Member{Kind: "x", Path: ManifestPath})
		}), DefaultLimits, "is missing"},
		"another format":      {manifest(func(m *Manifest) { m.Format = 2 }), DefaultLimits, "format 2"},
		"a manifest not JSON": {with(func(e []entry) []entry { e[len(e)-2].data = []byte("{"); return e }), DefaultLimits, "manifest"},
		"an unknown manifest field": {with(func(e []entry) []entry {
			e[len(e)-2].data = []byte(`{"format":1,"extra":true}`)
			return e
		}), DefaultLimits, "unknown field"},
		"trailing manifest data": {with(func(e []entry) []entry { e[len(e)-2].data = append(e[len(e)-2].data, []byte("{}")...); return e }), DefaultLimits, "trailing"},
		"a signature not JSON":   {with(func(e []entry) []entry { e[len(e)-1].data = []byte("["); return e }), DefaultLimits, "signature"},
		"not a tar":              {[]byte(strings.Repeat("x", 1024)), DefaultLimits, "auditbundle"},
	} {
		if _, err := Read(bytes.NewReader(c.bundle), c.lim); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// A member of a kind this reader does not know is checked against its digest
// and kept; one that does not match is refused.
func TestReadKeepsMembersOfLaterKinds(t *testing.T) {
	t.Parallel()
	key, pub := testKey(1)
	future := []byte("{\"later\":true}\n")
	m := sampleManifest()
	m.Format, m.Members = FormatVersion, []Member{{Kind: "later_kind", Path: "later.ndjson", SHA256: digest(future), Bytes: int64(len(future)), Records: 1}}
	b, err := Read(bytes.NewReader(tarOf(t, forge(t, key, m, entry{name: "later.ndjson", data: future})...)), DefaultLimits)
	if err != nil || !bytes.Equal(b.Members["later.ndjson"], future) {
		t.Fatalf("a later kind = %v, %v", b, err)
	}
	if _, err := b.VerifySignature(pub); err != nil {
		t.Error(err)
	}
	if _, err := Read(bytes.NewReader(tarOf(t, forge(t, key, m, entry{name: "later.ndjson", data: []byte("{}\n")})...)), DefaultLimits); err == nil {
		t.Error("a later kind's altered member was kept")
	}
}

// A signature is over one manifest: carried over to another, or over a
// subject that is not a manifest's, it does not verify.
func TestSignatureCoversTheManifest(t *testing.T) {
	t.Parallel()
	key, pub := testKey(1)
	original, err := Read(bytes.NewReader(write(t, sampleManifest(), nil, key)), DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	altered := original.Manifest
	altered.Segment.LastRowID = 99
	raw, _ := encode(altered)
	sig, _ := encode(original.Signature)
	b, err := Read(bytes.NewReader(tarOf(t, entry{name: ManifestPath, data: raw}, entry{name: SignaturePath, data: sig})), DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.VerifySignature(pub); err == nil || !strings.Contains(err.Error(), "another manifest") {
		t.Errorf("a signature carried to another manifest = %v", err)
	}

	env, _ := key.Sign(attest.KindBundleManifest, "not a manifest subject", time.Unix(0, 0))
	b.Signature = env
	if _, err := b.VerifySignature(pub); err == nil || !strings.Contains(err.Error(), "signed subject") {
		t.Errorf("a foreign subject = %v", err)
	}
}

type failingSigner struct{}

func (failingSigner) Sign(string, any, time.Time) (attest.Envelope, error) {
	return attest.Envelope{}, errors.New("no key")
}

func TestWriteRefuses(t *testing.T) {
	t.Parallel()
	key, _ := testKey(1)
	late := sampleManifest()
	late.ExportedAt = "yesterday"
	for name, c := range map[string]struct {
		m       Manifest
		members []Content
		s       Signer
		want    string
	}{
		"an unknown kind":  {sampleManifest(), []Content{{Kind: "later"}}, key, "unknown member kind"},
		"a kind twice":     {sampleManifest(), []Content{{Kind: KindChain}, {Kind: KindChain}}, key, "two members at chain.ndjson"},
		"a blob elsewhere": {sampleManifest(), []Content{{Kind: KindEvidenceBlob, Path: "blob", Data: []byte("x")}}, key, "not kept at its address"},
		"a blob at another address": {sampleManifest(), []Content{{Kind: KindEvidenceBlob, Path: BlobPath(strings.Repeat("a", 64)), Data: []byte("x")}},
			key, "not kept at its address"},
		"a bad time":      {late, nil, key, "exported_at"},
		"a failed signer": {sampleManifest(), nil, failingSigner{}, "no key"},
	} {
		if _, err := Write(io.Discard, c.m, c.members, c.s); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	if _, err := Write(failingWriter{}, sampleManifest(), sampleMembers(), key); err == nil {
		t.Error("a write that failed was not reported")
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

// A stub carries a row's id and leaf and nothing of its content.
func TestStubLineCarriesNoContent(t *testing.T) {
	t.Parallel()
	raw, err := json.Marshal(StubLine{RowID: 11, Version: 2, Stub: true, Leaf: "lf"})
	if err != nil || string(raw) != `{"row_id":11,"chain_version":2,"stub":true,"leaf_hash":"lf"}` {
		t.Errorf("stub = %s, %v", raw, err)
	}
}

// An offline verifier imports this package: it may depend only on the
// standard library, internal/attest and internal/auditchain, which depend on nothing else.
func TestImportsStayStandardLibrary(t *testing.T) {
	t.Parallel()
	pkg, err := build.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range pkg.Imports {
		if path != "tester-harness/internal/attest" && path != "tester-harness/internal/auditchain" && (strings.Contains(path, ".") || strings.HasPrefix(path, "tester-harness/")) {
			t.Errorf("imports %q: the offline verifier must stay free of it", path)
		}
	}
}

func FuzzRead(f *testing.F) {
	key, _ := testKey(1)
	var b bytes.Buffer
	if _, err := Write(&b, sampleManifest(), sampleMembers(), key); err == nil {
		f.Add(b.Bytes())
	}
	f.Add([]byte{})
	f.Fuzz(func(_ *testing.T, raw []byte) {
		// Must never panic or read past its limits; a bad bundle is an error.
		_, _ = Read(bytes.NewReader(raw), Limits{MaxMembers: 16, MaxMemberBytes: 1 << 16, MaxTotalBytes: 1 << 18})
	})
}

// Evidence blobs are kept at their addresses, in the one directory a bundle
// has, and read back with the rest.
func TestBlobMembers(t *testing.T) {
	t.Parallel()
	key, _ := testKey(1)
	blob := []byte("a screenshot's bytes")
	sha := digest(blob)
	members := append(sampleMembers(), Content{Kind: KindEvidenceBlob, Path: BlobPath(sha), Data: blob},
		Content{Kind: KindEvidenceMissing, Data: []byte("{\"sha256\":\"" + strings.Repeat("c", 64) + "\",\"reason\":\"not stored\"}\n"), Records: 1})
	b, err := Read(bytes.NewReader(write(t, sampleManifest(), members, key)), DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b.Members["evidence/"+sha], blob) || b.Members["evidence_missing.ndjson"] == nil {
		t.Errorf("members = %v", slices.Collect(maps.Keys(b.Members)))
	}
	i := slices.IndexFunc(b.Manifest.Members, func(m Member) bool { return m.Kind == KindEvidenceBlob })
	if i < 0 || b.Manifest.Members[i].Path != "evidence/"+sha || b.Manifest.Members[i].SHA256 != sha {
		t.Errorf("manifest = %+v", b.Manifest.Members)
	}
	if _, err := Write(io.Discard, sampleManifest(), append(members, members[len(members)-2]), key); err == nil {
		t.Error("the same blob twice was written")
	}
}
