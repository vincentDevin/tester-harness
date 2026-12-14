package builtin

import (
	"context"
	"fmt"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/detection"
)

const attemptWindow = 5 * time.Minute

func adjudicateAttempt(
	ctx context.Context,
	store *pgdb.DetectionResults,
	observations *pgdb.TechniqueObservations,
	src detection.Source,
	att pgdb.ExploitAttempt,
	adjudicatedBy string,
) (pgdb.DetectionResult, error) {
	if store == nil {
		return pgdb.DetectionResult{}, fmt.Errorf("detection: no store configured")
	}
	if observations == nil {
		return pgdb.DetectionResult{}, fmt.Errorf("detection: no observations store configured")
	}
	if src == nil {
		return pgdb.DetectionResult{}, fmt.Errorf("detection: no source configured")
	}

	executedAt := att.ExecutedAt()

	// A verdict hangs off a technique observation; mint the attempt's.
	obs, err := observations.Upsert(ctx, pgdb.ObserveInput{
		EngagementID:     att.EngagementID,
		Kind:             pgdb.ObservationKindExploitAttempt,
		RefID:            att.ID,
		ATTCKTechniqueID: att.ATTCKTechniqueID,
		Asset:            att.TargetAsset,
		Marker:           att.CorrelationSalt,
		Vantage:          att.Vantage,
		StartedAt:        executedAt,
		FinishedAt:       &executedAt,
	})
	if err != nil {
		return pgdb.DetectionResult{}, err
	}
	return recordVerdict(ctx, store, src, obs, detection.Query{
		Asset:             att.TargetAsset,
		EngagementID:      att.EngagementID,
		ATTCKTechniqueID:  att.ATTCKTechniqueID,
		From:              executedAt.Add(-attemptWindow),
		To:                executedAt.Add(attemptWindow),
		AttemptExecutedAt: executedAt,

		CorrelationSalt: att.CorrelationSalt,
		SaltPlanted:     att.SaltPlanted,
	}, att.ID, adjudicatedBy)
}

// adjudicateObservation adjudicates a beacon test or tool run observation. A
// beacon test's marker is planted by construction, so a source can match on
// it; a tool run carries none and is matched on asset, technique and time.
// Exploit attempts go through adjudicateAttempt, which knows whether the
// attempt's salt was actually planted.
func adjudicateObservation(
	ctx context.Context,
	store *pgdb.DetectionResults,
	src detection.Source,
	obs pgdb.TechniqueObservation,
	adjudicatedBy string,
) (pgdb.DetectionResult, error) {
	if store == nil {
		return pgdb.DetectionResult{}, fmt.Errorf("detection: no store configured")
	}
	if src == nil {
		return pgdb.DetectionResult{}, fmt.Errorf("detection: no source configured")
	}
	finished := obs.StartedAt
	if obs.FinishedAt != nil {
		finished = *obs.FinishedAt
	}
	return recordVerdict(ctx, store, src, obs, detection.Query{
		Asset:             obs.Asset,
		EngagementID:      obs.EngagementID,
		ATTCKTechniqueID:  obs.ATTCKTechniqueID,
		From:              obs.StartedAt.Add(-attemptWindow),
		To:                finished.Add(attemptWindow),
		AttemptExecutedAt: obs.StartedAt,

		CorrelationSalt: obs.Marker,
		SaltPlanted:     obs.Kind == pgdb.ObservationKindBeaconTest && obs.Marker != "",
	}, 0, adjudicatedBy)
}

// recordVerdict queries src for one observation and stores the verdict
// against it. attemptID is the exploit attempt behind the observation, or 0.
func recordVerdict(
	ctx context.Context,
	store *pgdb.DetectionResults,
	src detection.Source,
	obs pgdb.TechniqueObservation,
	q detection.Query,
	attemptID int64,
	adjudicatedBy string,
) (pgdb.DetectionResult, error) {
	ans, qErr := src.Query(ctx, q)
	res := detection.Adjudicate(q, ans, qErr)

	in := pgdb.RecordDetectionInput{
		EngagementID:      obs.EngagementID,
		ObservationID:     obs.ID,
		ExploitAttemptID:  attemptID,
		AttemptExecutedAt: q.AttemptExecutedAt,
		ATTCKTechniqueID:  q.ATTCKTechniqueID,
		Source:            src.Name(),
		SourceVersion:     res.SourceVersion,
		Verdict:           res.Verdict,
		QueryStatus:       res.QueryStatus,
		QueryError:        res.QueryError,
		AlertRef:          res.AlertRef,
		AlertSeverity:     res.AlertSeverity,
		AlertCount:        res.AlertCount,
		RuleID:            res.RuleID,
		RuleName:          res.RuleName,
		MatchBasis:        res.MatchBasis,
		AdjudicatedBy:     adjudicatedBy,
		Notes:             res.Reason,
	}
	if !res.WindowFrom.IsZero() {
		from := res.WindowFrom
		in.QueryWindowFrom = &from
	}
	if !res.WindowTo.IsZero() {
		to := res.WindowTo
		in.QueryWindowTo = &to
	}
	if !res.ObservedAt.IsZero() {
		observed := res.ObservedAt
		in.ObservedAt = &observed
	}
	return store.Record(ctx, in)
}
