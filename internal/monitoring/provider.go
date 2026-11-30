package monitoring

import (
	"context"
	"fmt"
	"math"
	"time"

	"github.com/domainry/domainry-audit/internal/monitoringmodel"
	monitoringcontract "github.com/domainry/domainry-monitoring-sdk/contract"
	monitoringmodulehost "github.com/domainry/domainry-monitoring-sdk/modulehost"
)

const (
	ownerAudit                  = "audit"
	capacityEventCount          = "audit.event_count"
	capacityEventStorage        = "audit.event_storage"
	dependencyPersistence       = "audit.persistence"
	sloAppendSuccess            = "audit.append_success"
	freshnessSeconds      int64 = 30
)

type PersistenceSource interface {
	AuditMonitoringSnapshot(context.Context, time.Time) (monitoringmodel.PersistenceSnapshot, error)
}

type TraceDetailSource interface {
	AuditTraceDetail(context.Context, monitoringcontract.TraceDetailRequest, monitoringcontract.TraceDetailPrincipal) (monitoringcontract.TraceDetail, error)
}

type Sources struct {
	Persistence PersistenceSource
	Runtime     func() monitoringmodel.RuntimeSnapshot
}

type Provider struct {
	sources    Sources
	descriptor monitoringcontract.OwnerDescriptor
	now        func() time.Time
}

func NewProvider(sources Sources) (*Provider, error) {
	if sources.Persistence == nil {
		return nil, fmt.Errorf("Audit monitoring persistence source is required")
	}
	descriptor := monitoringcontract.SealOwnerDescriptor(monitoringcontract.OwnerDescriptor{
		Owner: ownerAudit, Module: ownerAudit, Service: "domainry-audit", Topology: "module", FreshnessSeconds: freshnessSeconds,
		CapacityKeys: []string{capacityEventCount, capacityEventStorage}, DependencyKeys: []string{dependencyPersistence}, SLOKeys: []string{sloAppendSuccess},
	})
	return &Provider{sources: sources, descriptor: descriptor, now: func() time.Time { return time.Now().UTC() }}, nil
}

func (provider *Provider) Descriptor() monitoringcontract.OwnerDescriptor { return provider.descriptor }

func (provider *Provider) ResolveTraceDetail(ctx context.Context, request monitoringcontract.TraceDetailRequest, principal monitoringcontract.TraceDetailPrincipal) (monitoringcontract.TraceDetail, error) {
	if err := request.Validate(); err != nil || request.Owner != ownerAudit {
		return monitoringcontract.TraceDetail{}, monitoringcontract.NewTraceDetailError(monitoringcontract.TraceDetailErrorInvalid, err)
	}
	if err := principal.Validate(); err != nil {
		return monitoringcontract.TraceDetail{}, monitoringcontract.NewTraceDetailError(monitoringcontract.TraceDetailErrorDenied, err)
	}
	source, ok := provider.sources.Persistence.(TraceDetailSource)
	if !ok || source == nil {
		return monitoringcontract.TraceDetail{}, monitoringcontract.NewTraceDetailError(monitoringcontract.TraceDetailErrorUnavailable, nil)
	}
	detail, err := source.AuditTraceDetail(ctx, request, principal)
	if err != nil {
		return monitoringcontract.TraceDetail{}, err
	}
	if err := detail.ValidateFor(request); err != nil {
		return monitoringcontract.TraceDetail{}, monitoringcontract.NewTraceDetailError(monitoringcontract.TraceDetailErrorUnavailable, err)
	}
	return detail, nil
}

func (provider *Provider) Observe(ctx context.Context) (monitoringcontract.OwnerObservation, error) {
	observedAt := provider.now().UTC()
	persistence, err := provider.sources.Persistence.AuditMonitoringSnapshot(ctx, observedAt)
	if err != nil {
		return monitoringcontract.OwnerObservation{}, err
	}
	runtime := monitoringmodel.RuntimeSnapshot{}
	if provider.sources.Runtime != nil {
		runtime = provider.sources.Runtime()
	}
	observation := monitoringcontract.OwnerObservation{
		Descriptor: provider.descriptor, ObservedAt: observedAt,
		Capacities:   []monitoringcontract.CapacityObservation{eventCountCapacity(persistence, observedAt), eventStorageCapacity(persistence, observedAt)},
		Dependencies: []monitoringcontract.DependencyObservation{persistenceDependency(runtime, observedAt)},
		SLOInputs:    []monitoringcontract.SLOInput{appendSuccessSLO(runtime, observedAt)},
	}
	observation.Status = auditStatus(observation)
	return observation.Normalize(), nil
}

func eventStorageCapacity(snapshot monitoringmodel.PersistenceSnapshot, observedAt time.Time) monitoringcontract.CapacityObservation {
	out := monitoringcontract.CapacityObservation{
		Key: capacityEventStorage, Owner: ownerAudit, ResourceKind: "storage",
		Meta:    monitoringcontract.AvailableMeta(observedAt, "audit_event_logical_content", "bytes", 0),
		Current: monitoringcontract.Number(float64(snapshot.EventBytes)), State: monitoringcontract.CapacityStateNormal,
		ThresholdProfile: "audit.event_storage",
	}
	if !snapshot.OldestAt.IsZero() {
		out.OldestAgeSeconds = monitoringcontract.Number(math.Max(observedAt.Sub(snapshot.OldestAt).Seconds(), 0))
	}
	return out
}

func eventCountCapacity(snapshot monitoringmodel.PersistenceSnapshot, observedAt time.Time) monitoringcontract.CapacityObservation {
	return monitoringcontract.CapacityObservation{
		Key: capacityEventCount, Owner: ownerAudit, ResourceKind: "storage",
		Meta:    monitoringcontract.AvailableMeta(observedAt, "audit_events", "events", int64(monitoringmodel.ObservationWindow.Seconds())),
		Current: monitoringcontract.Number(float64(snapshot.EventCount)), State: monitoringcontract.CapacityStateNormal,
		ThresholdProfile: "audit.event_count", ArrivalRate: monitoringcontract.Number(float64(snapshot.RecentEvents) / monitoringmodel.ObservationWindow.Seconds()),
	}
}

func persistenceDependency(runtime monitoringmodel.RuntimeSnapshot, observedAt time.Time) monitoringcontract.DependencyObservation {
	window := runtime.Append.Window
	if window <= 0 {
		window = monitoringmodel.ObservationWindow
	}
	out := monitoringcontract.DependencyObservation{
		Key: dependencyPersistence, Owner: ownerAudit, Kind: "database_append", Required: true,
		Meta: monitoringcontract.AvailableMeta(observedAt, "audit_append_calls", "state", int64(window.Seconds())), State: monitoringcontract.DependencyAvailable,
	}
	if runtime.Append.Total > 0 {
		ratio := float64(runtime.Append.Failures) / float64(runtime.Append.Total)
		out.ErrorRatio = monitoringcontract.Number(ratio)
		out.LatencySeconds = monitoringcontract.Number(runtime.Append.LatencyTotal.Seconds() / float64(runtime.Append.Total))
		if ratio > .01 {
			out.State = monitoringcontract.DependencyDegraded
		}
	}
	return out
}

func appendSuccessSLO(runtime monitoringmodel.RuntimeSnapshot, observedAt time.Time) monitoringcontract.SLOInput {
	window := runtime.Append.Window
	if window <= 0 {
		window = monitoringmodel.ObservationWindow
	}
	return monitoringcontract.SLOInput{
		Key: sloAppendSuccess, Owner: ownerAudit,
		Meta:      monitoringcontract.AvailableMeta(observedAt, "audit_append_calls", "appends", int64(window.Seconds())),
		Objective: monitoringcontract.Number(.999), Total: monitoringcontract.Number(float64(runtime.Append.Total)),
		Good: monitoringcontract.Number(float64(runtime.Append.Total - runtime.Append.Failures)), Bad: monitoringcontract.Number(float64(runtime.Append.Failures)),
	}
}

func auditStatus(observation monitoringcontract.OwnerObservation) monitoringcontract.OwnerStatus {
	for _, dependency := range observation.Dependencies {
		if dependency.Required && dependency.State == monitoringcontract.DependencyUnavailable {
			return monitoringcontract.OwnerStatusUnavailable
		}
		if dependency.Required && dependency.State != monitoringcontract.DependencyAvailable {
			return monitoringcontract.OwnerStatusDegraded
		}
	}
	for _, slo := range observation.SLOInputs {
		if slo.Total != nil && slo.Bad != nil && *slo.Total > 0 && *slo.Bad / *slo.Total > .001 {
			return monitoringcontract.OwnerStatusDegraded
		}
	}
	return monitoringcontract.OwnerStatusHealthy
}

var _ monitoringmodulehost.Provider = (*Provider)(nil)
var _ monitoringmodulehost.TraceDetailResolver = (*Provider)(nil)
