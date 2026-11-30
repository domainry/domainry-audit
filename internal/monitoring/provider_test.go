package monitoring

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/domainry/domainry-audit/internal/monitoringmodel"
	monitoringcontract "github.com/domainry/domainry-monitoring-sdk/contract"
)

type auditPersistenceStub struct {
	snapshot monitoringmodel.PersistenceSnapshot
}

func (source auditPersistenceStub) AuditMonitoringSnapshot(context.Context, time.Time) (monitoringmodel.PersistenceSnapshot, error) {
	return source.snapshot, nil
}

type auditTraceDetailSourceStub struct {
	auditPersistenceStub
	request   monitoringcontract.TraceDetailRequest
	principal monitoringcontract.TraceDetailPrincipal
}

func (source *auditTraceDetailSourceStub) AuditTraceDetail(_ context.Context, request monitoringcontract.TraceDetailRequest, principal monitoringcontract.TraceDetailPrincipal) (monitoringcontract.TraceDetail, error) {
	source.request, source.principal = request, principal
	content := json.RawMessage(`{"state":"committed"}`)
	digest := sha256.Sum256(content)
	return monitoringcontract.TraceDetail{
		ContractVersion: monitoringcontract.TraceDetailContractVersion, Owner: request.Owner,
		OwnerExecutionID: request.OwnerExecutionID, ContentReference: request.ContentReference, SpanKind: request.SpanKind,
		Title: "Audit event append", Redacted: true, RetrievedAt: time.Now().UTC(),
		Sections: []monitoringcontract.TraceDetailSection{{
			Key: "durable_state", Label: "Durable state", MediaType: monitoringcontract.TraceDetailMediaTypeJSON, Content: content,
			PayloadSHA256: hex.EncodeToString(digest[:]), OriginalBytes: int64(len(content)),
		}},
	}, nil
}

func TestProviderPublishesAuditOwnedStorageAndAppendEvidence(t *testing.T) {
	now := time.Date(2026, time.November, 30, 12, 0, 0, 0, time.UTC)
	provider, err := NewProvider(Sources{
		Persistence: auditPersistenceStub{snapshot: monitoringmodel.PersistenceSnapshot{EventCount: 12, EventBytes: 4096, OldestAt: now.Add(-24 * time.Hour), RecentEvents: 3}},
		Runtime: func() monitoringmodel.RuntimeSnapshot {
			return monitoringmodel.RuntimeSnapshot{Append: monitoringmodel.AppendSnapshot{Window: monitoringmodel.ObservationWindow, Total: 100, Failures: 2, LatencyTotal: 10 * time.Second}}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	provider.now = func() time.Time { return now }
	observation, err := provider.Observe(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := observation.Validate(); err != nil {
		t.Fatal(err)
	}
	if count := observation.Capacities[0]; count.Key != capacityEventCount || number(count.Current) != 12 {
		t.Fatalf("count=%+v", count)
	}
	capacity := observation.Capacities[1]
	if capacity.Key != capacityEventStorage || number(capacity.Current) != 4096 || number(capacity.OldestAgeSeconds) != 86400 || capacity.ConfiguredLimit != nil {
		t.Fatalf("capacity=%+v", capacity)
	}
	dependency := observation.Dependencies[0]
	if dependency.State != monitoringcontract.DependencyDegraded || number(dependency.ErrorRatio) != .02 || number(dependency.LatencySeconds) != .1 {
		t.Fatalf("dependency=%+v", dependency)
	}
	if observation.Status != monitoringcontract.OwnerStatusDegraded || number(observation.SLOInputs[0].Bad) != 2 {
		t.Fatalf("observation=%+v", observation)
	}
	for _, key := range append(observation.Descriptor.QueueKeys, observation.Descriptor.DependencyKeys...) {
		if key == "audit.archive" || key == "audit.retention" {
			t.Fatalf("Lifecycle-owned signal leaked into Audit descriptor: %q", key)
		}
	}
}

func TestProviderRoutesTraceDetailOnlyToAuditSource(t *testing.T) {
	source := &auditTraceDetailSourceStub{}
	provider, err := NewProvider(Sources{Persistence: source})
	if err != nil {
		t.Fatal(err)
	}
	request := monitoringcontract.TraceDetailRequest{
		ContractVersion: monitoringcontract.TraceDetailContractVersion, Owner: ownerAudit,
		OwnerExecutionID: "audevt_0123456789abcdef0123456789abcdef", ContentReference: "event:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		SpanKind: "audit", OperationKey: monitoringmodel.AuditEventAppendOperation,
	}
	principal := monitoringcontract.TraceDetailPrincipal{WorkspaceID: "workspace-a", SubjectID: "operator", RequestID: "0123456789abcdef0123456789abcdef"}
	detail, err := provider.ResolveTraceDetail(t.Context(), request, principal)
	if err != nil || detail.OwnerExecutionID != request.OwnerExecutionID {
		t.Fatalf("detail=%+v err=%v", detail, err)
	}
	if source.request != request || source.principal != principal {
		t.Fatalf("source request=%+v principal=%+v", source.request, source.principal)
	}
	request.Owner = "metadata"
	if _, err = provider.ResolveTraceDetail(t.Context(), request, principal); monitoringcontract.TraceDetailErrorCodeOf(err) != monitoringcontract.TraceDetailErrorInvalid {
		t.Fatalf("foreign owner err=%v", err)
	}
}

func number(value *float64) float64 {
	if value == nil {
		return -1
	}
	return *value
}
