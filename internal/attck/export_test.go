package attck

import (
	"slices"
	"strings"
	"sync"
)

// Accessors used only to check the embedded dataset.

type Entry struct {
	ID         string
	Name       string
	Deprecated bool
	Tactics    []string
	Platforms  []string
}

var byTactic = sync.OnceValue(func() map[string][]string {
	idx := make(map[string][]string, len(tacticAxis))
	for id, t := range techniques {
		for _, short := range t.Tactics {
			idx[short] = append(idx[short], id)
		}
	}
	for _, ids := range idx {
		slices.Sort(ids)
	}
	return idx
})

func Deprecated(id string) bool {
	t, ok := techniques[Normalize(id)]
	return ok && t.Deprecated
}

func IsSubTechnique(id string) bool {
	n := Normalize(id)
	if _, ok := techniques[n]; !ok {
		return false
	}
	return strings.Contains(n, ".")
}

func Count() int { return len(techniques) }

func All() []Entry {
	out := make([]Entry, 0, len(techniques))
	for id, t := range techniques {
		out = append(out, Entry{
			ID:         id,
			Name:       t.Name,
			Deprecated: t.Deprecated,
			Tactics:    append([]string(nil), t.Tactics...),
			Platforms:  append([]string(nil), t.Platforms...),
		})
	}
	slices.SortFunc(out, func(a, b Entry) int { return strings.Compare(a.ID, b.ID) })
	return out
}

func TechniquesFor(shortname string) []string {
	ids := byTactic()[NormalizeTactic(shortname)]
	return append([]string(nil), ids...)
}
