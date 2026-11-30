package auditstore

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/domainry/domainry-audit-sdk/contract"
	"github.com/domainry/domainry-audit/internal/monitoringmodel"
	"github.com/domainry/domainry-foundation/entityid"
	monitoringcontract "github.com/domainry/domainry-monitoring-sdk/contract"
	"github.com/domainry/domainry-orm/query"
)

const (
	auditTraceDetailOwner    = "audit"
	auditTraceDetailSpanKind = "audit"
)

func (s *Store) AuditTraceDetail(ctx context.Context, request monitoringcontract.TraceDetailRequest, principal monitoringcontract.TraceDetailPrincipal) (monitoringcontract.TraceDetail, error) {
	if s == nil || s.db == nil || s.renderer == nil {
		return monitoringcontract.TraceDetail{}, auditTraceDetailError(monitoringcontract.TraceDetailErrorUnavailable, nil)
	}
	if err := request.Validate(); err != nil || request.Owner != auditTraceDetailOwner || request.SpanKind != auditTraceDetailSpanKind || !auditTraceDetailOperation(request.OperationKey) || request.Attempt != nil || request.Step != nil || entityid.Validate("audevt", request.OwnerExecutionID) != nil {
		return monitoringcontract.TraceDetail{}, auditTraceDetailError(monitoringcontract.TraceDetailErrorInvalid, err)
	}
	if err := principal.Validate(); err != nil {
		return monitoringcontract.TraceDetail{}, auditTraceDetailError(monitoringcontract.TraceDetailErrorDenied, err)
	}
	if request.ContentReference != monitoringmodel.AuditEventContentReference(request.OwnerExecutionID) {
		return monitoringcontract.TraceDetail{}, auditTraceDetailError(monitoringcontract.TraceDetailErrorNotFound, nil)
	}
	statement, args, err := query.NewWorkspaceSelectBuilder(s.renderer, "_audit_events", principal.WorkspaceID).Columns(
		"family", "event", "content_bytes", "created_at",
	).Where(query.Equal("audit_event_id", request.OwnerExecutionID)).Limit(1).Build()
	if err != nil {
		return monitoringcontract.TraceDetail{}, auditTraceDetailError(monitoringcontract.TraceDetailErrorUnavailable, err)
	}
	var family, eventName string
	var contentBytes, createdAt int64
	if err = s.db.QueryRowContext(ctx, statement, args...).Scan(&family, &eventName, &contentBytes, &createdAt); err == sql.ErrNoRows {
		return monitoringcontract.TraceDetail{}, auditTraceDetailError(monitoringcontract.TraceDetailErrorNotFound, nil)
	} else if err != nil {
		return monitoringcontract.TraceDetail{}, auditTraceDetailError(monitoringcontract.TraceDetailErrorUnavailable, err)
	}
	classification, err := auditTraceDetailSection("classification", "Event classification", map[string]any{
		"class": contract.ClassifyEvent(contract.Event{Family: family, Event: eventName}), "family": family, "event": eventName,
	})
	if err != nil {
		return monitoringcontract.TraceDetail{}, auditTraceDetailError(monitoringcontract.TraceDetailErrorUnavailable, err)
	}
	durable, err := auditTraceDetailSection("durable_state", "Durable state", map[string]any{
		"state": "committed", "content_bytes": contentBytes, "created_at": time.UnixMilli(createdAt).UTC(),
	})
	if err != nil {
		return monitoringcontract.TraceDetail{}, auditTraceDetailError(monitoringcontract.TraceDetailErrorUnavailable, err)
	}
	return monitoringcontract.TraceDetail{
		ContractVersion: monitoringcontract.TraceDetailContractVersion,
		Owner:           request.Owner, OwnerExecutionID: request.OwnerExecutionID, ContentReference: request.ContentReference,
		SpanKind: request.SpanKind, Title: "Audit event append", Sections: []monitoringcontract.TraceDetailSection{classification, durable},
		Redacted: true, RetrievedAt: time.Now().UTC(),
	}, nil
}

func auditTraceDetailOperation(operation string) bool {
	switch strings.TrimSpace(operation) {
	case monitoringmodel.AuditEventAppendOperation, monitoringmodel.AuditEventStageOperation:
		return true
	default:
		return false
	}
}

func auditTraceDetailSection(key, label string, value any) (monitoringcontract.TraceDetailSection, error) {
	payload, err := json.Marshal(value)
	if err != nil {
		return monitoringcontract.TraceDetailSection{}, err
	}
	originalBytes, truncated := int64(len(payload)), false
	if len(payload) > monitoringcontract.TraceDetailMaxSectionBytes {
		digest := sha256.Sum256(payload)
		payload, err = json.Marshal(map[string]any{"truncated": true, "original_bytes": originalBytes, "content_sha256": hex.EncodeToString(digest[:])})
		if err != nil {
			return monitoringcontract.TraceDetailSection{}, err
		}
		truncated = true
	}
	digest := sha256.Sum256(payload)
	return monitoringcontract.TraceDetailSection{
		Key: key, Label: label, MediaType: monitoringcontract.TraceDetailMediaTypeJSON, Content: payload,
		PayloadSHA256: hex.EncodeToString(digest[:]), OriginalBytes: originalBytes, Truncated: truncated,
		RedactionLabels: []string{"workspace_identity", "actor_identity", "record_identity", "operation_identity", "summary", "metadata", "before", "after", "idempotency"},
	}, nil
}

func auditTraceDetailError(code monitoringcontract.TraceDetailErrorCode, err error) error {
	return monitoringcontract.NewTraceDetailError(code, err)
}
