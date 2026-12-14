package capture

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Spool keeps exchanges as files in Dir until Drain takes them, so a reader
// in another process (the harness, through the gateway) sees each one once.
type Spool struct{ Dir string }

// Put writes ex to the spool. A file appears whole or not at all: it is
// written aside and then renamed into place.
func (s Spool) Put(ex Exchange) error {
	data, err := json.Marshal(ex)
	if err != nil {
		return fmt.Errorf("capture: encode exchange %s: %w", ex.ID, err)
	}
	name := fmt.Sprintf("%020d-%s.json", ex.StartedAt.UnixNano(), ex.ID)
	tmp := filepath.Join(s.Dir, ".tmp-"+name)
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("capture: spool exchange %s: %w", ex.ID, err)
	}
	if err := os.Rename(tmp, filepath.Join(s.Dir, name)); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("capture: spool exchange %s: %w", ex.ID, err)
	}
	return nil
}

// Drain writes up to limit spooled exchanges to w as newline-delimited JSON,
// oldest first, removing each once written, and reports how many it wrote.
func (s Spool) Drain(w io.Writer, limit int) (int, error) {
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		return 0, fmt.Errorf("capture: read the spool: %w", err)
	}
	var names []string
	for _, e := range entries {
		if n := e.Name(); e.Type().IsRegular() && strings.HasSuffix(n, ".json") && !strings.HasPrefix(n, ".") {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	written := 0
	for _, n := range names[:min(limit, len(names))] {
		path := filepath.Join(s.Dir, n)
		data, err := os.ReadFile(path)
		if err != nil {
			return written, fmt.Errorf("capture: read %s: %w", n, err)
		}
		if _, err := w.Write(append(data, '\n')); err != nil {
			return written, fmt.Errorf("capture: drain: %w", err)
		}
		if err := os.Remove(path); err != nil {
			return written, fmt.Errorf("capture: remove %s: %w", n, err)
		}
		written++
	}
	return written, nil
}
