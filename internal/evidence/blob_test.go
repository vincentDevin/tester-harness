package evidence

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

var pngBytes = append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{0, 1, 2, 0xff}, 64)...)

func TestPutBlobStoresImagesByteForByte(t *testing.T) {
	t.Parallel()
	s := newTestStore(t, 0)
	// A PNG can contain a byte run the text masker would rewrite; it must not.
	img := append(append([]byte{}, pngBytes...), []byte("password=hunter2")...)
	ref, err := s.PutBlob(img, "image/png")
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ref.Address())
	if err != nil || !bytes.Equal(got, img) {
		t.Fatalf("PNG did not round-trip byte-identical: %v", err)
	}
	if ref.MediaType != MediaPNG || ref.Redacted || ref.Truncated || ref.Bytes != int64(len(img)) {
		t.Errorf("ref = %+v", ref)
	}
	jpeg := []byte{0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3}
	if ref, err := s.PutBlob(jpeg, " Image/JPEG "); err != nil || ref.MediaType != MediaJPEG {
		t.Errorf("JPEG = %+v %v", ref, err)
	}
}

func TestPutBlobTextKeepsPutAddress(t *testing.T) {
	t.Parallel()
	s := newTestStore(t, 0)
	out := []byte("token=ghp_0123456789abcdefghijklmnopqrstuvwxyzAB found\n")
	put, err := s.Put(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, mt := range []string{"text/plain; charset=utf-8", "application/json", "application/vnd.harness.http-exchange+json"} {
		ref, err := s.PutBlob(out, mt)
		if err != nil || ref.SHA256 != put.SHA256 || ref.Redacted != put.Redacted || ref.MediaType == "" {
			t.Errorf("%s: %+v %v, want the Put address %s", mt, ref, err, put.SHA256)
		}
	}
}

func TestPutBlobRefusals(t *testing.T) {
	t.Parallel()
	s := newTestStore(t, 64)
	for name, c := range map[string]struct {
		data []byte
		mt   string
		want error
	}{
		"mislabelled png":  {[]byte("not an image at all"), MediaPNG, ErrMediaType},
		"mislabelled jpeg": {pngBytes[:16], MediaJPEG, ErrMediaType},
		"image over cap":   {pngBytes, MediaPNG, ErrTooLarge},
		"unknown type":     {[]byte("x"), "application/zip", ErrMediaType},
	} {
		if _, err := s.PutBlob(c.data, c.mt); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", name, err, c.want)
		}
	}
	big := bytes.Repeat([]byte{0xAB}, 100)
	ref, err := s.PutBlob(big, MediaOctetStream)
	if err != nil || !ref.Truncated || ref.Bytes != 64 {
		t.Errorf("octet-stream over cap = %+v %v, want truncated to 64 bytes", ref, err)
	}
	if got, _ := s.Get(ref.Address()); bytes.Contains(got, []byte(TruncationMarker)) {
		t.Error("binary truncation must not append the text marker")
	}
}

func TestPutBlobNilAndDisabled(t *testing.T) {
	t.Parallel()
	var s *Store
	if ref, err := s.PutBlob(pngBytes, MediaPNG); err != nil || ref.SHA256 != "" {
		t.Errorf("nil store = %+v %v", ref, err)
	}
	if !IsText("TEXT/HTML") || IsText("image/png") {
		t.Error("IsText misclassifies")
	}
}

func TestPruneSparesYoungBlobs(t *testing.T) {
	t.Parallel()
	s := newTestStore(t, 0)
	ref, err := s.PutString("fresh output nobody cites yet")
	if err != nil {
		t.Fatal(err)
	}
	st, err := s.Prune(PruneOptions{MaxAge: time.Nanosecond, MaxTotalBytes: 1, MinAge: time.Hour})
	if err != nil || st.Deleted != 0 || !s.Has(ref.SHA256) {
		t.Errorf("a blob younger than MinAge must survive both kinds of pruning: %+v %v", st, err)
	}
	time.Sleep(10 * time.Millisecond)
	if st, err := s.Prune(PruneOptions{MaxAge: time.Nanosecond}); err != nil || st.Deleted != 1 {
		t.Errorf("without MinAge the over-age blob goes: %+v %v", st, err)
	}
}
