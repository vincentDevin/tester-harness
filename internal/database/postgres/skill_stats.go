package postgres

import (
	"context"
	"time"

	"go.uber.org/zap"
)

type SkillStats struct {
	SkillName    string
	TotalCalls   int
	SuccessCalls int
	FailedCalls  int
	LastCallTime *time.Time
}

type SkillStatsStore struct {
	pool *Pool
}

func NewSkillStatsStore(pool *Pool) *SkillStatsStore {
	if pool == nil {
		return nil
	}
	return &SkillStatsStore{pool: pool}
}

func (s *SkillStatsStore) SaveSkillStats(ctx context.Context, skillName string, stats *SkillStats) error {
	const q = `
		INSERT INTO harness.skill_stats
			(skill_name, total_calls, success_calls, failed_calls, last_call_time, updated_at)
		VALUES ($1, $2, $3, $4, $5, now())
		ON CONFLICT (skill_name) DO UPDATE SET
			total_calls = EXCLUDED.total_calls,
			success_calls = EXCLUDED.success_calls,
			failed_calls = EXCLUDED.failed_calls,
			last_call_time = EXCLUDED.last_call_time,
			updated_at = EXCLUDED.updated_at
	`
	if _, err := s.pool.Exec(ctx, q,
		skillName, stats.TotalCalls, stats.SuccessCalls, stats.FailedCalls, stats.LastCallTime,
	); err != nil {
		s.pool.logger.Error("Failed to save skill statistics", zap.Error(err), zap.String("skillName", skillName))
		return err
	}
	return nil
}

func (s *SkillStatsStore) LoadSkillStats(ctx context.Context) (map[string]*SkillStats, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT skill_name, total_calls, success_calls, failed_calls, last_call_time
		FROM harness.skill_stats
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	stats := make(map[string]*SkillStats)
	for rows.Next() {
		var stat SkillStats
		if err := rows.Scan(&stat.SkillName, &stat.TotalCalls, &stat.SuccessCalls, &stat.FailedCalls, &stat.LastCallTime); err != nil {
			s.pool.logger.Warn("Failed to load skill statistics", zap.Error(err))
			continue
		}
		stats[stat.SkillName] = &stat
	}
	return stats, rows.Err()
}

func (s *SkillStatsStore) UpdateSkillStats(ctx context.Context, skillName string, totalCalls, successCalls, failedCalls int, lastCallTime *time.Time) error {
	const q = `
		INSERT INTO harness.skill_stats
			(skill_name, total_calls, success_calls, failed_calls, last_call_time, updated_at)
		VALUES ($1, $2, $3, $4, $5, now())
		ON CONFLICT (skill_name) DO UPDATE SET
			total_calls = harness.skill_stats.total_calls + EXCLUDED.total_calls,
			success_calls = harness.skill_stats.success_calls + EXCLUDED.success_calls,
			failed_calls = harness.skill_stats.failed_calls + EXCLUDED.failed_calls,
			last_call_time = COALESCE(EXCLUDED.last_call_time, harness.skill_stats.last_call_time),
			updated_at = now()
	`
	if _, err := s.pool.Exec(ctx, q, skillName, totalCalls, successCalls, failedCalls, lastCallTime); err != nil {
		s.pool.logger.Error("Failed to update skill statistics", zap.Error(err), zap.String("skillName", skillName))
		return err
	}
	return nil
}

func (s *SkillStatsStore) ClearSkillStats(ctx context.Context) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM harness.skill_stats`); err != nil {
		s.pool.logger.Error("Failed to clear skill statistics", zap.Error(err))
		return err
	}
	s.pool.logger.Info("Cleared all skill statistics")
	return nil
}

func (s *SkillStatsStore) ClearSkillStatsByName(ctx context.Context, skillName string) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM harness.skill_stats WHERE skill_name = $1`, skillName); err != nil {
		s.pool.logger.Error("Failed to clear statistics for specified skill", zap.Error(err), zap.String("skillName", skillName))
		return err
	}
	s.pool.logger.Info("Cleared statistics for specified skill", zap.String("skillName", skillName))
	return nil
}
