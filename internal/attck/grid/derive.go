// Package grid derives an ATT&CK tactic-by-technique coverage grid for a
// single engagement from its planned campaign, recorded exploit attempts and
// their detection verdicts. Derive produces a deterministic Grid whose cells
// report per-technique state (not attempted, detected, missed, partial or
// unknown) plus roll-up counts. This is engagement-result coverage; for which
// ATT&CK techniques have a detection rule available in the reference pack, see
// package detgaps.
package grid

import (
	"slices"
	"strings"

	"tester-harness/internal/attck"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/detection"
)

type CellState string

const (
	StateNotAttempted CellState = "not_attempted"

	StateDetected CellState = "detected"

	StateMissed CellState = "missed"

	StatePartial CellState = "partial"

	StateUnknown CellState = "unknown"
)

type Tactic struct {
	ID        string `json:"id"`
	Shortname string `json:"shortname"`
	Name      string `json:"name"`
}

type Cell struct {
	Tactic           string    `json:"tactic"`
	ATTCKTechniqueID string    `json:"attck_technique_id"`
	TechniqueName    string    `json:"technique_name"`
	State            CellState `json:"state"`

	// ObservationIDs are the technique observations that exercised this
	// technique; Kinds are the distinct activity kinds among them
	// (exploit_attempt, beacon_test, tool_run).
	ObservationIDs []int64  `json:"observation_ids"`
	Kinds          []string `json:"kinds"`

	Counts VerdictCounts `json:"counts"`

	// Planned is true for a technique the campaign plan declared, false for
	// one only seen in the engagement's findings and attempts.
	Planned bool `json:"planned"`
}

type VerdictCounts struct {
	Detected int `json:"detected"`
	Missed   int `json:"missed"`
	Partial  int `json:"partial"`
	Unknown  int `json:"unknown"`

	Unadjudicated int `json:"unadjudicated"`
}

type Grid struct {
	EngagementID int64 `json:"engagement_id"`

	Tactics []Tactic `json:"tactics"`

	Techniques []Technique `json:"techniques"`

	Cells []Cell `json:"cells"`

	Summary Summary `json:"summary"`

	DatasetVersion string `json:"dataset_version"`
	Notice         string `json:"notice"`
}

type Technique struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Tactics   []string `json:"tactics"`
	Platforms []string `json:"platforms"`
	Planned   bool     `json:"planned"`
}

type Summary struct {
	CampaignSize int `json:"campaign_size"`
	NotAttempted int `json:"not_attempted"`
	Detected     int `json:"detected"`
	Missed       int `json:"missed"`
	Partial      int `json:"partial"`
	Unknown      int `json:"unknown"`

	ObservationsOutsideCampaign int `json:"observations_outside_campaign"`

	ObservationsWithoutTechnique int `json:"observations_without_technique"`

	// Planned counts the declared techniques, and PlannedNotAttempted those
	// of them nothing has exercised yet.
	Planned             int `json:"planned"`
	PlannedNotAttempted int `json:"planned_not_attempted"`
}

const DeterminismNotice = "This coverage grid is derived from the engagement's campaign set, its " +
	"recorded exploit attempts and their detection results. No language model produced or altered " +
	"it, and the same data always yields the same grid. A cell reads \"unknown\" when a detection " +
	"source could not be queried over a window covering the attempt — that is NOT a missed " +
	"detection, and it is never counted as one."

type Facts struct {
	EngagementID int64

	Campaign []string
	// Planned is the declared campaign plan, a subset of Campaign.
	Planned []string
	// Observations are the technique exercises (executed attempts, deployed
	// beacon tests, attributed tool runs) to chart and adjudicate.
	Observations []pgdb.TechniqueObservation

	Detections []pgdb.DetectionResult

	Platforms []string
}

func Derive(f Facts) Grid {
	g := Grid{
		EngagementID:   f.EngagementID,
		DatasetVersion: attck.DatasetVersion,
		Notice:         DeterminismNotice,
		Tactics:        columns(),
		Techniques:     []Technique{},
		Cells:          []Cell{},
	}

	campaign := normalizeCampaign(f.Campaign, f.Platforms)
	g.Summary.CampaignSize = len(campaign)
	inCampaign := make(map[string]bool, len(campaign))
	for _, id := range campaign {
		inCampaign[id] = true
	}

	verdictByObservation := make(map[int64][]pgdb.DetectionResult, len(f.Detections))
	for _, d := range f.Detections {
		verdictByObservation[d.ObservationID] = append(verdictByObservation[d.ObservationID], d)
	}

	observationsByTechnique := make(map[string][]pgdb.TechniqueObservation, len(campaign))
	for _, o := range f.Observations {
		id := attck.Normalize(o.ATTCKTechniqueID)
		if id == "" {
			g.Summary.ObservationsWithoutTechnique++
			continue
		}
		if !inCampaign[id] {
			g.Summary.ObservationsOutsideCampaign++
			continue
		}
		observationsByTechnique[id] = append(observationsByTechnique[id], o)
	}

	planned := make(map[string]bool, len(f.Planned))
	for _, id := range f.Planned {
		planned[attck.Normalize(id)] = true
	}

	order := tacticRank()
	for _, id := range campaign {
		name, _ := attck.Name(id)
		tactics := attck.Tactics(id)
		g.Techniques = append(g.Techniques, Technique{
			ID: id, Name: name, Tactics: tactics, Platforms: attck.Platforms(id), Planned: planned[id],
		})

		observations := observationsByTechnique[id]
		state, counts, ids, kinds := cellState(observations, verdictByObservation)
		countTechnique(&g.Summary, state)
		if planned[id] {
			g.Summary.Planned++
			if state == StateNotAttempted {
				g.Summary.PlannedNotAttempted++
			}
		}

		for _, short := range tactics {
			g.Cells = append(g.Cells, Cell{
				Tactic: short, ATTCKTechniqueID: id, TechniqueName: name,
				State: state, ObservationIDs: ids, Kinds: kinds, Counts: counts, Planned: planned[id],
			})
		}
	}

	slices.SortFunc(g.Cells, func(a, b Cell) int {
		if ra, rb := order[a.Tactic], order[b.Tactic]; ra != rb {
			return ra - rb
		}
		return strings.Compare(a.ATTCKTechniqueID, b.ATTCKTechniqueID)
	})
	return g
}

func cellState(observations []pgdb.TechniqueObservation, verdicts map[int64][]pgdb.DetectionResult) (CellState, VerdictCounts, []int64, []string) {
	var counts VerdictCounts
	ids := make([]int64, 0, len(observations))
	kindSet := make(map[string]bool, 3)

	for _, o := range observations {
		ids = append(ids, o.ID)
		if o.Kind != "" {
			kindSet[o.Kind] = true
		}
		rows := verdicts[o.ID]
		if len(rows) == 0 {
			counts.Unadjudicated++
			continue
		}
		switch worstVerdict(rows) {
		case detection.VerdictMissed:
			counts.Missed++
		case detection.VerdictPartial:
			counts.Partial++
		case detection.VerdictDetected:
			counts.Detected++
		default:
			counts.Unknown++
		}
	}
	slices.Sort(ids)
	kinds := make([]string, 0, len(kindSet))
	for k := range kindSet {
		kinds = append(kinds, k)
	}
	slices.Sort(kinds)

	switch {
	case len(observations) == 0:
		return StateNotAttempted, counts, ids, kinds
	case counts.Missed > 0:
		return StateMissed, counts, ids, kinds
	case counts.Partial > 0:
		return StatePartial, counts, ids, kinds
	case counts.Detected > 0:
		return StateDetected, counts, ids, kinds
	default:

		return StateUnknown, counts, ids, kinds
	}
}

func worstVerdict(rows []pgdb.DetectionResult) string {
	rank := map[string]int{
		detection.VerdictMissed:   4,
		detection.VerdictPartial:  3,
		detection.VerdictDetected: 2,
		detection.VerdictUnknown:  1,
	}
	worst, best := detection.VerdictUnknown, 0
	for _, r := range rows {
		if v := rank[r.Verdict]; v > best {
			worst, best = r.Verdict, v
		}
	}
	return worst
}

func countTechnique(s *Summary, state CellState) {
	switch state {
	case StateNotAttempted:
		s.NotAttempted++
	case StateDetected:
		s.Detected++
	case StateMissed:
		s.Missed++
	case StatePartial:
		s.Partial++
	default:
		s.Unknown++
	}
}

func normalizeCampaign(ids, platforms []string) []string {
	seen := make(map[string]bool, len(ids))
	out := make([]string, 0, len(ids))
	for _, raw := range ids {
		id := attck.Normalize(raw)
		if id == "" || seen[id] || !attck.Valid(id) {
			continue
		}
		if len(attck.Tactics(id)) == 0 {

			continue
		}
		if !matchesPlatform(id, platforms) {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

func matchesPlatform(id string, platforms []string) bool {
	if len(platforms) == 0 {
		return true
	}
	have := attck.Platforms(id)
	for _, want := range platforms {
		w := strings.ToLower(strings.TrimSpace(want))
		if w == "" {
			continue
		}
		for _, h := range have {
			if strings.ToLower(h) == w {
				return true
			}
		}
	}
	return false
}

func columns() []Tactic {
	shortnames := attck.TacticOrder()
	out := make([]Tactic, 0, len(shortnames))
	for _, s := range shortnames {
		name, _ := attck.TacticName(s)
		id, _ := attck.TacticID(s)
		out = append(out, Tactic{ID: id, Shortname: s, Name: name})
	}
	return out
}

func tacticRank() map[string]int {
	order := attck.TacticOrder()
	rank := make(map[string]int, len(order))
	for i, s := range order {
		rank[s] = i
	}
	return rank
}
