package auditstore

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/domainry/domainry-audit/internal/monitoringmodel"
	"github.com/domainry/domainry-orm/query"
)

// AuditMonitoringSnapshot aggregates installation-level logical event storage
// from the Audit-owned append-only table. Lifecycle remains the authority for
// archive, retention cleanup, purge, and legal-hold progress.
func (s *Store) AuditMonitoringSnapshot(ctx context.Context, now time.Time) (monitoringmodel.PersistenceSnapshot, error) {
	if s == nil || s.db == nil {
		return monitoringmodel.PersistenceSnapshot{}, fmt.Errorf("Audit monitoring store is unavailable")
	}
	now = now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	windowStart := now.Add(-monitoringmodel.ObservationWindow).UnixMilli()
	recent := query.GreaterThanOrEqual("created_at", windowStart)
	statement, args, err := query.NewSelectBuilder(s.renderer, "_audit_events").Projections(
		query.Project(query.CountAll()),
		query.Project(query.Coalesce(query.Sum(query.Column("content_bytes")), query.Value(int64(0)))),
		query.Project(query.Min(query.Column("created_at"))),
		query.Project(query.Coalesce(query.Sum(query.CaseWhen(recent, int64(1)).Else(int64(0))), query.Value(int64(0)))),
	).Build()
	if err != nil {
		return monitoringmodel.PersistenceSnapshot{}, err
	}
	var snapshot monitoringmodel.PersistenceSnapshot
	var oldest sql.NullInt64
	if err := s.db.QueryRowContext(ctx, statement, args...).Scan(&snapshot.EventCount, &snapshot.EventBytes, &oldest, &snapshot.RecentEvents); err != nil {
		return monitoringmodel.PersistenceSnapshot{}, fmt.Errorf("aggregate Audit monitoring: %w", err)
	}
	snapshot.ObservedAt = now
	if oldest.Valid {
		snapshot.OldestAt = time.UnixMilli(oldest.Int64).UTC()
	}
	return snapshot, nil
}
