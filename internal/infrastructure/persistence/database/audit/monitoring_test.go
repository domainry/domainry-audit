package auditstore

import (
	"testing"
	"time"

	"github.com/domainry/domainry-audit-sdk/contract"
)

func TestAuditMonitoringSnapshotUsesDurableLogicalBytesAndEventTime(t *testing.T) {
	database, renderer := openAuditStoreTestDatabase(t)
	store := NewStore(database, renderer)
	now := time.Now().UTC().Truncate(time.Second)
	for index, createdAt := range []time.Time{now.Add(-10 * time.Minute), now.Add(-time.Minute)} {
		event := contract.Event{
			AuditEventID: auditStoreTestEventID(string(rune('a' + index))), WorkspaceID: "workspace-monitoring",
			Family: contract.EventFamilyBusinessEntity, Event: "order.updated", ObjectKey: "order", RecordID: "record",
			ActorID: "user", Summary: "updated", Metadata: map[string]any{"result": "succeeded"},
			Before: map[string]any{"status": "new"}, After: map[string]any{"status": "done"}, CreatedAt: createdAt.Format(time.RFC3339Nano),
		}
		if _, err := store.AppendPrepared(t.Context(), event); err != nil {
			t.Fatal(err)
		}
	}
	snapshot, err := store.AuditMonitoringSnapshot(t.Context(), now)
	if err != nil {
		t.Fatal(err)
	}
	var storedBytes int64
	if err := database.QueryRowContext(t.Context(), `SELECT SUM(content_bytes) FROM _audit_events`).Scan(&storedBytes); err != nil {
		t.Fatal(err)
	}
	if snapshot.EventCount != 2 || snapshot.EventBytes != storedBytes || storedBytes <= 0 || snapshot.RecentEvents != 1 {
		t.Fatalf("snapshot=%+v stored_bytes=%d", snapshot, storedBytes)
	}
	if delta := snapshot.OldestAt.Sub(now.Add(-10 * time.Minute)); delta < -time.Millisecond || delta > time.Millisecond {
		t.Fatalf("oldest=%s delta=%s", snapshot.OldestAt, delta)
	}
}
