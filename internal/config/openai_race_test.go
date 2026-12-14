package config

import (
	"fmt"
	"sync"
	"testing"
)

// TestOpenAISnapshotConcurrentAccess is the regression guard for the Theme-1
// OpenAIConfig hot-update torn-read cluster: N writers replace
// the settings wholesale via SetOpenAI while M readers snapshot and check
// FIELD CONSISTENCY — every snapshot must carry APIKey/BaseURL/Model from the
// SAME write (a torn struct mixes suffixes). Run under -race.
func TestOpenAISnapshotConcurrentAccess(t *testing.T) {
	cfg := &Config{}
	cfg.SetOpenAI(OpenAIConfig{APIKey: "k-0", BaseURL: "u-0", Model: "m-0"})

	const iterations = 500
	var wg sync.WaitGroup

	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				n := fmt.Sprintf("%d-%d", w, i)
				cfg.SetOpenAI(OpenAIConfig{
					APIKey:  "k-" + n,
					BaseURL: "u-" + n,
					Model:   "m-" + n,
				})
			}
		}(w)
	}

	for r := 0; r < 6; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				s := cfg.OpenAISnapshot()
				key, url, model := s.APIKey, s.BaseURL, s.Model
				if key[2:] != url[2:] || key[2:] != model[2:] {
					t.Errorf("torn snapshot: %q / %q / %q", key, url, model)
					return
				}
			}
		}()
	}

	wg.Wait()
}
