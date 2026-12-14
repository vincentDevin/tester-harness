package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/redact"
)

// newTestStore builds a store over the REAL redactor, not a stub. The
// redaction guarantee is the point of this package, so the tests must exercise
// the thing that actually runs in production.
func newTestStore(t *testing.T, maxBlob int64) *Store {
	t.Helper()
	s, err := New(t.TempDir(), maxBlob, redact.New(nil), nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

func TestPutGetRoundTripsLargeOutput(t *testing.T) {
	s := newTestStore(t, 0)

	// ~2 MiB of realistic scan output.
	var b strings.Builder
	for i := 0; i < 40000; i++ {
		b.WriteString("Discovered open port 8080/tcp on 10.0.0.42 (http, nginx 1.29.6)\n")
	}
	original := b.String()

	ref, err := s.PutString(original)
	if err != nil {
		t.Fatalf("PutString: %v", err)
	}
	if ref.Truncated {
		t.Fatal("2 MiB was truncated under the default 8 MiB cap")
	}
	if ref.Bytes != int64(len(original)) {
		t.Errorf("ref.Bytes = %d, want %d", ref.Bytes, len(original))
	}

	got, err := s.Get(ref.Address())
	if err != nil {
		t.Fatalf("Get by address: %v", err)
	}
	if string(got) != original {
		t.Fatal("round-tripped bytes differ from the input")
	}
	// The digest must also work bare, since that is what lands in the database.
	if _, err := s.Get(ref.SHA256); err != nil {
		t.Fatalf("Get by digest: %v", err)
	}
}

func TestIdenticalOutputDedupesToOneBlob(t *testing.T) {
	s := newTestStore(t, 0)
	const out = "Nmap scan report for 10.0.0.42\n80/tcp open http\n"

	a, err := s.PutString(out)
	if err != nil {
		t.Fatalf("first Put: %v", err)
	}
	b, err := s.PutString(out)
	if err != nil {
		t.Fatalf("second Put: %v", err)
	}
	if a.SHA256 != b.SHA256 {
		t.Fatalf("same content produced different addresses: %s vs %s", a.SHA256, b.SHA256)
	}

	stats, err := s.Stat()
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if stats.Blobs != 1 {
		t.Fatalf("store holds %d blobs after storing identical output twice, want 1", stats.Blobs)
	}
	if stats.Bytes != int64(len(out)) {
		t.Errorf("store bytes = %d, want %d (one copy)", stats.Bytes, len(out))
	}
}

// The acceptance criterion worth being loud about: a credential that appeared
// in tool output must not exist anywhere under the store root, in any file.
func TestSecretsNeverHitDiskUnredacted(t *testing.T) {
	s := newTestStore(t, 0)

	const secret = "AKIAIOSFODNN7EXAMPLE"
	const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	const bearer = "Authorization: Bearer sk-live-4f9a2c8e1d7b"
	const kv = "password=hunter2-supersecret"
	output := "Recon complete.\n" + secret + "\n" + jwt + "\n" + bearer + "\n" + kv + "\n"

	ref, err := s.PutString(output)
	if err != nil {
		t.Fatalf("PutString: %v", err)
	}
	if !ref.Redacted {
		t.Error("ref.Redacted = false although the input carried credentials")
	}

	// Walk every byte the store wrote, not just the blob we know about — a temp
	// file or a stray copy would be just as much of a leak.
	var leaks []string
	err = filepath.WalkDir(s.base, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		content, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		for _, needle := range []string{secret, "hunter2-supersecret", "sk-live-4f9a2c8e1d7b", jwt} {
			if strings.Contains(string(content), needle) {
				leaks = append(leaks, path+" contains "+needle)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk store: %v", err)
	}
	if len(leaks) > 0 {
		t.Fatalf("credentials reached disk:\n  %s", strings.Join(leaks, "\n  "))
	}

	// And the surviving evidence is still useful, not blanked wholesale.
	got, err := s.Get(ref.SHA256)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !strings.Contains(string(got), "Recon complete.") {
		t.Error("redaction destroyed the non-secret content")
	}
}

// Redact-then-hash: two runs differing only by a secret must dedupe, because
// what is stored is identical. Hashing first would produce two blobs and an
// address derived from a credential.
func TestRedactionHappensBeforeHashing(t *testing.T) {
	s := newTestStore(t, 0)

	a, err := s.PutString("login ok\npassword=first-secret\n")
	if err != nil {
		t.Fatalf("Put a: %v", err)
	}
	b, err := s.PutString("login ok\npassword=second-secret\n")
	if err != nil {
		t.Fatalf("Put b: %v", err)
	}
	if a.SHA256 != b.SHA256 {
		t.Fatalf("outputs differing only by a redacted secret produced different addresses (%s vs %s) — hashing ran before redaction",
			a.SHA256, b.SHA256)
	}
	stats, _ := s.Stat()
	if stats.Blobs != 1 {
		t.Fatalf("store holds %d blobs, want 1", stats.Blobs)
	}
}

func TestOversizeOutputIsTruncatedNotDropped(t *testing.T) {
	const limit = 1024
	s := newTestStore(t, limit)

	ref, err := s.PutString(strings.Repeat("A", limit*4))
	if err != nil {
		t.Fatalf("PutString: %v", err)
	}
	if !ref.Truncated {
		t.Fatal("ref.Truncated = false for input 4x the cap")
	}

	got, err := s.Get(ref.SHA256)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !strings.Contains(string(got), "EVIDENCE TRUNCATED") {
		t.Error("truncated blob carries no marker — a silent truncation misrepresents what the tool produced")
	}
	if int64(len(got)) != limit+int64(len(TruncationMarker)) {
		t.Errorf("stored %d bytes, want limit+marker (%d)", len(got), limit+len(TruncationMarker))
	}
}

func TestBlobPermissionsAreRestrictive(t *testing.T) {
	if runtime.GOOS == "windows" {
		// Windows has no POSIX permission bits: os.Chmod only toggles the
		// read-only attribute, and Stat().Mode().Perm() reports 0666/0444
		// regardless. The Chmod(0o600) in store.go is still correct and
		// harmless here; the owner-only guarantee is simply not expressible
		// through Unix mode bits on this platform.
		t.Skip("POSIX permission bits are not represented on Windows")
	}
	s := newTestStore(t, 0)
	ref, err := s.PutString("some evidence")
	if err != nil {
		t.Fatalf("PutString: %v", err)
	}
	info, err := os.Stat(s.shardPath(ref.SHA256))
	if err != nil {
		t.Fatalf("stat blob: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("blob mode = %o, want 0600 — evidence can contain sensitive target data", perm)
	}
}

func TestNewRefusesNilMasker(t *testing.T) {
	if _, err := New(t.TempDir(), 0, nil, nil); err == nil {
		t.Fatal("New accepted a nil Masker — unredacted storage must not be reachable by omission")
	}
}

func TestPruneByAgeAndSize(t *testing.T) {
	s := newTestStore(t, 0)

	old1, _ := s.PutString("old blob one")
	old2, _ := s.PutString("old blob two")
	fresh, _ := s.PutString("fresh blob")

	// Age the first two.
	past := time.Now().Add(-48 * time.Hour)
	for _, ref := range []Ref{old1, old2} {
		if err := os.Chtimes(s.shardPath(ref.SHA256), past, past); err != nil {
			t.Fatalf("chtimes: %v", err)
		}
	}

	st, err := s.Prune(PruneOptions{MaxAge: 24 * time.Hour})
	if err != nil {
		t.Fatalf("Prune(age): %v", err)
	}
	if st.Deleted != 2 {
		t.Fatalf("age prune deleted %d, want 2", st.Deleted)
	}
	if !s.Has(fresh.SHA256) {
		t.Error("age prune removed a fresh blob")
	}

	// Size rule: fill past a small ceiling and confirm oldest-first eviction.
	a, _ := s.PutString(strings.Repeat("a", 500))
	time.Sleep(10 * time.Millisecond)
	b, _ := s.PutString(strings.Repeat("b", 500))
	st, err = s.Prune(PruneOptions{MaxTotalBytes: 600})
	if err != nil {
		t.Fatalf("Prune(size): %v", err)
	}
	if st.RemainBytes > 600 {
		t.Errorf("store still holds %d bytes, want <= 600", st.RemainBytes)
	}
	if s.Has(a.SHA256) && !s.Has(b.SHA256) {
		t.Error("size prune evicted the newer blob before the older one")
	}
}

// The property that separates an evidence store from a cache: a blob a finding
// still cites is never pruned, however old or however full the store is.
func TestPruneNeverOrphansReferencedEvidence(t *testing.T) {
	s := newTestStore(t, 0)

	cited, _ := s.PutString("evidence a finding depends on")
	stale, _ := s.PutString("nobody references this")

	past := time.Now().Add(-72 * time.Hour)
	for _, ref := range []Ref{cited, stale} {
		if err := os.Chtimes(s.shardPath(ref.SHA256), past, past); err != nil {
			t.Fatalf("chtimes: %v", err)
		}
	}

	st, err := s.Prune(PruneOptions{
		MaxAge:        time.Hour,
		MaxTotalBytes: 1, // as aggressive as the rules can be
		InUse:         func(sha string) bool { return sha == cited.SHA256 },
	})
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if !s.Has(cited.SHA256) {
		t.Fatal("prune deleted evidence that is still cited — the finding now has a dangling reference")
	}
	if s.Has(stale.SHA256) {
		t.Error("prune kept an unreferenced, expired blob")
	}
	if st.KeptInUse != 1 {
		t.Errorf("KeptInUse = %d, want 1", st.KeptInUse)
	}
}

func TestAddressRoundTrip(t *testing.T) {
	s := newTestStore(t, 0)
	ref, _ := s.PutString("x")

	if got, ok := ParseAddress(ref.Address()); !ok || got != ref.SHA256 {
		t.Fatalf("ParseAddress(%q) = (%q, %v), want the digest", ref.Address(), got, ok)
	}
	for _, bad := range []string{"", "sha256:", "sha256:zzzz", "deadbeef", "md5:" + ref.SHA256} {
		if _, ok := ParseAddress(bad); ok {
			t.Errorf("ParseAddress(%q) accepted a non-address", bad)
		}
	}
	if (Ref{}).Address() != "" {
		t.Error("empty Ref produced a non-empty address")
	}
}

func TestGetRejectsUnknownAndMalformed(t *testing.T) {
	s := newTestStore(t, 0)
	if _, err := s.Get("not-a-digest"); err == nil {
		t.Error("Get accepted a malformed digest")
	}
	if _, err := s.Get(strings.Repeat("a", 64)); err == nil {
		t.Error("Get returned success for a blob that was never stored")
	}
}

func TestGetAndHasRejectNonHexDigests(t *testing.T) {
	s := newTestStore(t, 0)
	// A 64-char value with path separators must never be joined into a path.
	evil := "../../outside" + strings.Repeat("/", 64-len("../../outside"))
	if _, err := s.Get(evil); err == nil || !strings.Contains(err.Error(), "not a blob address") {
		t.Errorf("Get(%q) err = %v, want not a blob address", evil, err)
	}
	if s.Has(evil) {
		t.Errorf("Has(%q) = true", evil)
	}
	nonHex := strings.Repeat("z", 64)
	if _, err := s.Get(nonHex); err == nil || !strings.Contains(err.Error(), "not a blob address") {
		t.Errorf("Get(non-hex) err = %v", err)
	}
	if _, ok := ParseAddress("sha256:" + nonHex); ok {
		t.Error("ParseAddress accepted non-hex digest")
	}
}

func TestNewValidation(t *testing.T) {
	if _, err := New("  ", 0, redact.New(nil), nil); err == nil || !strings.Contains(err.Error(), "baseDir is required") {
		t.Errorf("blank dir err = %v", err)
	}
	// A regular file where the base directory should be.
	file := filepath.Join(t.TempDir(), "occupied")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(filepath.Join(file, "sub"), 0, redact.New(nil), nil); err == nil || !strings.Contains(err.Error(), "create base dir") {
		t.Errorf("unusable dir err = %v", err)
	}
}

func TestNewAppliesDefaultBlobCap(t *testing.T) {
	s := newTestStore(t, -1)
	if s.maxBlob != DefaultMaxBlobBytes {
		t.Errorf("maxBlob = %d, want default %d", s.maxBlob, DefaultMaxBlobBytes)
	}
}

func TestNilAndDisabledStoreAreInert(t *testing.T) {
	var s *Store
	if ref, err := s.Put([]byte("x")); err != nil || ref != (Ref{}) {
		t.Errorf("nil Put = (%+v, %v)", ref, err)
	}
	if _, err := s.Get(strings.Repeat("a", 64)); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("nil Get err = %v", err)
	}
	if s.Has(strings.Repeat("a", 64)) {
		t.Error("nil Has = true")
	}
	if st, err := s.Stat(); err != nil || st != (Stats{}) {
		t.Errorf("nil Stat = (%+v, %v)", st, err)
	}
	if st, err := s.Prune(PruneOptions{MaxAge: time.Hour}); err != nil || st != (PruneStats{}) {
		t.Errorf("nil Prune = (%+v, %v)", st, err)
	}

	d := newTestStore(t, 0)
	d.disabled = true
	if ref, err := d.PutString("data"); err != nil || ref != (Ref{}) {
		t.Errorf("disabled Put = (%+v, %v)", ref, err)
	}
	if st, _ := d.Stat(); st.Blobs != 0 {
		t.Errorf("disabled store wrote %d blobs", st.Blobs)
	}
}

func TestGetAcceptsAddressAndBareDigest(t *testing.T) {
	s := newTestStore(t, 0)
	ref, err := s.PutString("payload")
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{ref.Address(), ref.SHA256, "  " + ref.Address() + "\n"} {
		got, err := s.Get(key)
		if err != nil || string(got) != "payload" {
			t.Errorf("Get(%q) = (%q, %v)", key, got, err)
		}
	}
	if s.Has(ref.Address()) {
		t.Error("Has takes a bare digest, not an address")
	}
	if !s.Has(ref.SHA256) {
		t.Error("Has(bare digest) = false")
	}
}

func TestGetNotFoundNamesDigest(t *testing.T) {
	s := newTestStore(t, 0)
	missing := strings.Repeat("ab", 32)
	if _, err := s.Get("sha256:" + missing); err == nil || !strings.Contains(err.Error(), "blob "+missing+" not found") {
		t.Errorf("err = %v", err)
	}
}

func TestGetReadErrorIsNotReportedAsMissing(t *testing.T) {
	s := newTestStore(t, 0)
	sha := strings.Repeat("cd", 32)
	// A directory squatting on the blob path cannot be read as a file.
	if err := os.MkdirAll(s.shardPath(sha), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(sha); err == nil || !strings.Contains(err.Error(), "read blob") {
		t.Errorf("err = %v, want read blob error", err)
	}
}

func TestPutDedupeRefreshesModTime(t *testing.T) {
	s := newTestStore(t, 0)
	ref, _ := s.PutString("same")
	past := time.Now().Add(-72 * time.Hour)
	path := s.shardPath(ref.SHA256)
	if err := os.Chtimes(path, past, past); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutString("same"); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.ModTime().After(past.Add(time.Hour)) {
		t.Errorf("modtime %v not refreshed by a dedupe hit", fi.ModTime())
	}
}

func TestPutReportsRedactionAndTruncationFlags(t *testing.T) {
	s := newTestStore(t, 64)
	ref, err := s.PutString("password=hunter2 " + strings.Repeat("x", 200))
	if err != nil {
		t.Fatal(err)
	}
	if !ref.Redacted || !ref.Truncated {
		t.Errorf("ref = %+v, want redacted and truncated", ref)
	}
	got, _ := s.Get(ref.SHA256)
	if strings.Contains(string(got), "hunter2") || !strings.HasSuffix(string(got), TruncationMarker) {
		t.Errorf("stored blob = %q", got)
	}
	clean, _ := s.PutString("nothing sensitive")
	if clean.Redacted || clean.Truncated {
		t.Errorf("clean ref flagged: %+v", clean)
	}
}

func TestStatCountsOnlyBlobs(t *testing.T) {
	s := newTestStore(t, 0)
	a, _ := s.PutString("aaa")
	b, _ := s.PutString("bbbbb")
	// Stray files that are not 64-char blob names must be ignored.
	for _, name := range []string{"README", ".tmp-12345"} {
		if err := os.WriteFile(filepath.Join(s.base, name), []byte("noise"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	st, err := s.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if st.Blobs != 2 || st.Bytes != a.Bytes+b.Bytes {
		t.Errorf("stat = %+v, want 2 blobs / %d bytes", st, a.Bytes+b.Bytes)
	}
}

func TestStatAndPruneFailWhenStoreDirIsGone(t *testing.T) {
	s := newTestStore(t, 0)
	if err := os.RemoveAll(s.base); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Stat(); err == nil || !strings.Contains(err.Error(), "walk store") {
		t.Errorf("Stat err = %v", err)
	}
	if _, err := s.Prune(PruneOptions{MaxAge: time.Hour}); err == nil || !strings.Contains(err.Error(), "walk store") {
		t.Errorf("Prune err = %v", err)
	}
}

func TestPruneEmptyOptionsKeepsEverything(t *testing.T) {
	s := newTestStore(t, 0)
	if _, err := s.PutString("one"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutString("two"); err != nil {
		t.Fatal(err)
	}
	st, err := s.Prune(PruneOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if st.Deleted != 0 || st.RemainBlobs != 2 {
		t.Errorf("stats = %+v", st)
	}
}

func TestPruneSizeCeilingSparesReferencedBlobs(t *testing.T) {
	s := newTestStore(t, 0)
	pinned, _ := s.PutString(strings.Repeat("p", 400))
	loose, _ := s.PutString(strings.Repeat("l", 400))
	past := time.Now().Add(-time.Hour)
	// Make the pinned blob the oldest so a naive oldest-first sweep would hit it first.
	if err := os.Chtimes(s.shardPath(pinned.SHA256), past, past); err != nil {
		t.Fatal(err)
	}

	st, err := s.Prune(PruneOptions{
		MaxTotalBytes: 100,
		InUse:         func(sha string) bool { return sha == pinned.SHA256 },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !s.Has(pinned.SHA256) || s.Has(loose.SHA256) {
		t.Errorf("pinned kept=%v loose kept=%v, want true/false", s.Has(pinned.SHA256), s.Has(loose.SHA256))
	}
	if st.KeptInUse != 1 || st.Deleted != 1 || st.RemainBlobs != 1 || st.RemainBytes != pinned.Bytes {
		t.Errorf("stats = %+v", st)
	}
}

// lockDir makes a directory read-only so removing entries from it fails.
func lockDir(t *testing.T, dir string) {
	t.Helper()
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("directory permissions are not enforced here")
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
}

func TestPruneKeepsBlobsItCannotDelete(t *testing.T) {
	for name, opts := range map[string]PruneOptions{
		"age":  {MaxAge: time.Hour},
		"size": {MaxTotalBytes: 10},
	} {
		t.Run(name, func(t *testing.T) {
			s := newTestStore(t, 0)
			ref, _ := s.PutString(strings.Repeat("s", 300))
			path := s.shardPath(ref.SHA256)
			past := time.Now().Add(-48 * time.Hour)
			if err := os.Chtimes(path, past, past); err != nil {
				t.Fatal(err)
			}
			// Prune asks InUse right before deleting. Turning the blob into a
			// non-empty directory then makes the removal fail for any user,
			// root included, as a blob that became undeletable mid-prune.
			blocked := false
			opts.InUse = func(string) bool {
				if !blocked {
					blocked = true
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
					if err := os.MkdirAll(filepath.Join(path, "keep"), 0o700); err != nil {
						t.Fatal(err)
					}
				}
				return false
			}
			st, err := s.Prune(opts)
			if err != nil {
				t.Fatal(err)
			}
			if !blocked || st.Deleted != 0 || st.FreedBytes != 0 || st.RemainBlobs != 1 {
				t.Errorf("stats = %+v; an undeletable blob must be reported as remaining", st)
			}
		})
	}
}

func TestPutFailsWhenShardDirCannotBeCreated(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need extra privileges on windows")
	}
	s := newTestStore(t, 0)
	text := "shard is a dangling link"
	sum := sha256.Sum256([]byte(text))
	sha := hex.EncodeToString(sum[:])
	// A dangling link reads as missing, but its name cannot become a directory.
	shard := filepath.Dir(s.shardPath(sha))
	if err := os.MkdirAll(filepath.Dir(shard), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(t.TempDir(), "gone"), shard); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutString(text); err == nil || !strings.Contains(err.Error(), "create shard dir") {
		t.Errorf("err = %v, want create shard dir error", err)
	}
}

func TestPutFailsWhenShardIsNotWritable(t *testing.T) {
	s := newTestStore(t, 0)
	text := "needs a new blob"
	sum := sha256.Sum256([]byte(text))
	sha := hex.EncodeToString(sum[:])
	shard := filepath.Dir(s.shardPath(sha))
	if err := os.MkdirAll(shard, 0o700); err != nil {
		t.Fatal(err)
	}
	lockDir(t, shard)
	if _, err := s.PutString(text); err == nil || !strings.Contains(err.Error(), "create temp") {
		t.Errorf("err = %v, want create temp error", err)
	}
	if s.Has(sha) {
		t.Error("a failed Put left a blob behind")
	}
}

func TestPutFailsWhenShardPathIsAFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("stat error shape differs on windows")
	}
	s := newTestStore(t, 0)
	text := "blocked shard"
	sum := sha256.Sum256([]byte(text))
	sha := hex.EncodeToString(sum[:])
	if err := os.WriteFile(filepath.Join(s.base, sha[0:2]), []byte("not a dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutString(text); err == nil || !strings.Contains(err.Error(), "stat blob") {
		t.Errorf("err = %v, want stat blob error", err)
	}
}
