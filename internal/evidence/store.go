// Package evidence is a content-addressed store for tool output and other
// engagement artifacts. Store.Put masks secrets, caps blob size, and writes the
// result under its SHA-256 address ("sha256:<hex>"), returning a Ref; Get, Has,
// Stat and Prune manage the on-disk blobs. A Masker is mandatory — the store
// never persists unredacted output.
package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
)

const DefaultMaxBlobBytes int64 = 8 << 20

const TruncationMarker = "\n\n[EVIDENCE TRUNCATED: output exceeded the configured per-blob size cap]\n"

type Masker interface {
	MaskText(string) string
}

type Ref struct {
	SHA256 string

	Bytes int64

	Truncated bool

	Redacted bool

	// MediaType is set by PutBlob; Put leaves it empty (text).
	MediaType string
}

func (r Ref) Address() string {
	if r.SHA256 == "" {
		return ""
	}
	return "sha256:" + r.SHA256
}

func ParseAddress(addr string) (string, bool) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(addr), "sha256:")
	if !ok || len(rest) != 64 {
		return "", false
	}
	if !isDigest(rest) {
		return "", false
	}
	return rest, true
}

// isDigest reports whether s is a 64-character hex SHA-256 digest, the only
// form that may be joined into a blob path.
func isDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

type Store struct {
	base     string
	maxBlob  int64
	masker   Masker
	logger   *zap.Logger
	writeMu  sync.Mutex
	disabled bool
}

func New(baseDir string, maxBlobBytes int64, masker Masker, logger *zap.Logger) (*Store, error) {
	if strings.TrimSpace(baseDir) == "" {
		return nil, errors.New("evidence: baseDir is required")
	}
	if masker == nil {
		return nil, errors.New("evidence: a Masker is required — storing unredacted tool output is not an option")
	}
	if maxBlobBytes <= 0 {
		maxBlobBytes = DefaultMaxBlobBytes
	}

	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return nil, fmt.Errorf("evidence: create base dir: %w", err)
	}
	if logger == nil {
		logger = zap.NewNop()
	}
	return &Store{base: baseDir, maxBlob: maxBlobBytes, masker: masker, logger: logger}, nil
}

func (s *Store) shardPath(sha string) string {
	return filepath.Join(s.base, sha[0:2], sha[2:4], sha)
}

func (s *Store) Put(data []byte) (Ref, error) {
	if s == nil || s.disabled {
		return Ref{}, nil
	}

	redacted := s.masker.MaskText(string(data))
	wasRedacted := redacted != string(data)

	out := []byte(redacted)
	truncated := false
	if int64(len(out)) > s.maxBlob {
		out = append(out[:s.maxBlob:s.maxBlob], []byte(TruncationMarker)...)
		truncated = true
	}

	return s.write(out, Ref{Truncated: truncated, Redacted: wasRedacted})
}

// write stores out under its SHA-256 address, filling ref's digest and size.
func (s *Store) write(out []byte, ref Ref) (Ref, error) {
	sum := sha256.Sum256(out)
	sha := hex.EncodeToString(sum[:])
	ref.SHA256, ref.Bytes = sha, int64(len(out))

	target := s.shardPath(sha)

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if _, err := os.Stat(target); err == nil {

		now := time.Now()
		if terr := os.Chtimes(target, now, now); terr != nil {
			s.logger.Debug("evidence: touch on dedupe hit failed", zap.String("sha", sha), zap.Error(terr))
		}
		return ref, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return Ref{}, fmt.Errorf("evidence: stat blob: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return Ref{}, fmt.Errorf("evidence: create shard dir: %w", err)
	}

	tmp, err := os.CreateTemp(filepath.Dir(target), ".tmp-*")
	if err != nil {
		return Ref{}, fmt.Errorf("evidence: create temp: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()

	_, werr := tmp.Write(out)
	if err := errors.Join(werr, tmp.Chmod(0o600), tmp.Sync(), tmp.Close()); err != nil {
		return Ref{}, fmt.Errorf("evidence: write temp: %w", err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		return Ref{}, fmt.Errorf("evidence: rename into place: %w", err)
	}
	return ref, nil
}

func (s *Store) PutString(text string) (Ref, error) { return s.Put([]byte(text)) }

// Binary media types PutBlob stores byte for byte. A binary blob cannot be
// secret-masked; only operator-enabled capture produces one.
const (
	MediaPNG         = "image/png"
	MediaJPEG        = "image/jpeg"
	MediaOctetStream = "application/octet-stream"
)

// ErrMediaType and ErrTooLarge are PutBlob's refusals.
var (
	ErrMediaType = errors.New("evidence: media type not accepted")
	ErrTooLarge  = errors.New("evidence: image over the per-blob size cap")
)

// IsText reports whether a media type takes the text path: text/*, JSON and
// any +json type.
func IsText(mediaType string) bool {
	mt := baseMediaType(mediaType)
	return strings.HasPrefix(mt, "text/") || mt == "application/json" || strings.HasSuffix(mt, "+json")
}

func baseMediaType(mediaType string) string {
	mt, _, _ := strings.Cut(mediaType, ";")
	return strings.ToLower(strings.TrimSpace(mt))
}

// PutBlob stores data as mediaType. Text is masked, capped and hashed as Put
// does, so its address is the same. PNG and JPEG must look like what they
// claim and are refused over the cap rather than truncated. Octet-stream is
// truncated at the cap, without the text marker.
func (s *Store) PutBlob(data []byte, mediaType string) (Ref, error) {
	mt := baseMediaType(mediaType)
	if IsText(mt) {
		ref, err := s.Put(data)
		ref.MediaType = mt
		return ref, err
	}
	if s == nil || s.disabled {
		return Ref{}, nil
	}
	ref := Ref{MediaType: mt}
	switch mt {
	case MediaPNG, MediaJPEG:
		if !hasMagic(mt, data) {
			return Ref{}, fmt.Errorf("%w: the bytes are not %s", ErrMediaType, mt)
		}
		if int64(len(data)) > s.maxBlob {
			return Ref{}, fmt.Errorf("%w (%d bytes, cap %d)", ErrTooLarge, len(data), s.maxBlob)
		}
	case MediaOctetStream:
		if int64(len(data)) > s.maxBlob {
			data, ref.Truncated = data[:s.maxBlob], true
		}
	default:
		return Ref{}, fmt.Errorf("%w: %q", ErrMediaType, mediaType)
	}
	return s.write(data, ref)
}

// hasMagic reports whether data starts with the signature of an image type.
func hasMagic(mediaType string, data []byte) bool {
	switch mediaType {
	case MediaPNG:
		return len(data) >= 8 && string(data[:8]) == "\x89PNG\r\n\x1a\n"
	case MediaJPEG:
		return len(data) >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF
	}
	return false
}

func (s *Store) Get(shaOrAddress string) ([]byte, error) {
	if s == nil {
		return nil, errors.New("evidence: store not configured")
	}
	sha := strings.TrimSpace(shaOrAddress)
	if parsed, ok := ParseAddress(sha); ok {
		sha = parsed
	}
	if !isDigest(sha) {
		return nil, fmt.Errorf("evidence: %q is not a blob address", shaOrAddress)
	}
	b, err := os.ReadFile(s.shardPath(sha))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("evidence: blob %s not found: %w", sha, fs.ErrNotExist)
		}
		return nil, fmt.Errorf("evidence: read blob: %w", err)
	}
	return b, nil
}

func (s *Store) Has(sha string) bool {
	if s == nil || !isDigest(sha) {
		return false
	}
	_, err := os.Stat(s.shardPath(sha))
	return err == nil
}

type blobInfo struct {
	sha     string
	path    string
	size    int64
	modTime time.Time
}

func (s *Store) walk() ([]blobInfo, int64, error) {
	var out []blobInfo
	var total int64
	err := filepath.WalkDir(s.base, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		name := d.Name()

		if len(name) != 64 || strings.HasPrefix(name, ".tmp-") {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		out = append(out, blobInfo{sha: name, path: path, size: info.Size(), modTime: info.ModTime()})
		total += info.Size()
		return nil
	})
	if err != nil {
		return nil, 0, fmt.Errorf("evidence: walk store: %w", err)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].modTime.Before(out[j].modTime) })
	return out, total, nil
}

type Stats struct {
	Blobs int
	Bytes int64
}

func (s *Store) Stat() (Stats, error) {
	if s == nil {
		return Stats{}, nil
	}
	blobs, total, err := s.walk()
	if err != nil {
		return Stats{}, err
	}
	return Stats{Blobs: len(blobs), Bytes: total}, nil
}

type PruneOptions struct {
	MaxAge time.Duration

	// MinAge protects blobs younger than this from either kind of pruning: a
	// blob just written may not be cited yet.
	MinAge time.Duration

	MaxTotalBytes int64

	InUse func(sha string) bool
}

type PruneStats struct {
	Deleted     int
	FreedBytes  int64
	KeptInUse   int
	RemainBlobs int
	RemainBytes int64
}

func (s *Store) Prune(opts PruneOptions) (PruneStats, error) {
	if s == nil {
		return PruneStats{}, nil
	}
	blobs, total, err := s.walk()
	if err != nil {
		return PruneStats{}, err
	}

	var st PruneStats
	cutoff := time.Time{}
	if opts.MaxAge > 0 {
		cutoff = time.Now().Add(-opts.MaxAge)
	}

	young := time.Now().Add(-opts.MinAge)
	referenced := func(sha string) bool {
		if opts.InUse == nil {
			return false
		}
		return opts.InUse(sha)
	}

	remaining := make([]blobInfo, 0, len(blobs))
	for _, b := range blobs {
		if referenced(b.sha) || (opts.MinAge > 0 && b.modTime.After(young)) {
			st.KeptInUse++
			remaining = append(remaining, b)
			continue
		}
		if !cutoff.IsZero() && b.modTime.Before(cutoff) {
			if err := os.Remove(b.path); err != nil && !errors.Is(err, os.ErrNotExist) {
				s.logger.Warn("evidence: prune delete failed", zap.String("sha", b.sha), zap.Error(err))
				remaining = append(remaining, b)
				continue
			}
			st.Deleted++
			st.FreedBytes += b.size
			total -= b.size
			continue
		}
		remaining = append(remaining, b)
	}

	if opts.MaxTotalBytes > 0 && total > opts.MaxTotalBytes {
		kept := make([]blobInfo, 0, len(remaining))
		for _, b := range remaining {
			if total <= opts.MaxTotalBytes || referenced(b.sha) || (opts.MinAge > 0 && b.modTime.After(young)) {
				kept = append(kept, b)
				continue
			}
			if err := os.Remove(b.path); err != nil && !errors.Is(err, os.ErrNotExist) {
				s.logger.Warn("evidence: prune delete failed", zap.String("sha", b.sha), zap.Error(err))
				kept = append(kept, b)
				continue
			}
			st.Deleted++
			st.FreedBytes += b.size
			total -= b.size
		}
		remaining = kept
	}

	st.RemainBlobs = len(remaining)
	st.RemainBytes = total
	return st, nil
}
