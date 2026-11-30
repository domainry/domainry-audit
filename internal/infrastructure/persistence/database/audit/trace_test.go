package auditstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"

	"github.com/domainry/domainry-audit-sdk/contract"
	"github.com/domainry/domainry-audit/internal/monitoringmodel"
	monitoringcontract "github.com/domainry/domainry-monitoring-sdk/contract"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

func TestAuditAppendTraceAndDetailAreWorkspaceScopedAndRedacted(t *testing.T) {
	database, renderer := openAuditStoreTestDatabase(t)
	store := NewStore(database, renderer)
	recorder := auditTraceRecorder(t)
	traceID, _ := trace.TraceIDFromHex("4bf92f3577b34da6a3ce929d0e0e4736")
	spanID, _ := trace.SpanIDFromHex("00f067aa0ba902b7")
	parent := trace.ContextWithSpanContext(t.Context(), trace.NewSpanContext(trace.SpanContextConfig{TraceID: traceID, SpanID: spanID, TraceFlags: trace.FlagsSampled}))
	event := contract.Event{
		AuditEventID: auditStoreTestEventID("trace-event"), WorkspaceID: "workspace-secret", Family: contract.EventFamilyBusinessEntity,
		Event: "order.updated", ObjectKey: "private-object", RecordID: "private-record", ActorID: "private-actor", RoleKey: "private-role",
		OperationID: "private-operation", CausationID: "private-causation", OwnerRunID: "private-run", Summary: "private-summary",
		Metadata: map[string]any{"credential": "private-metadata"}, Before: map[string]any{"password": "private-before"}, After: map[string]any{"token": "private-after"},
		CreatedAt: "2026-11-30T12:00:00Z",
	}
	if _, err := store.AppendPrepared(parent, event); err != nil {
		t.Fatal(err)
	}
	ended := recorder.Ended()
	if len(ended) != 1 || ended[0].Name() != monitoringmodel.AuditEventAppendOperation || ended[0].SpanKind() != trace.SpanKindInternal || ended[0].Parent().TraceID() != traceID || ended[0].Parent().SpanID() != spanID {
		t.Fatalf("spans=%+v", ended)
	}
	attributes := auditTraceAttributes(ended[0].Attributes())
	if attributes["domainry.execution_id"] != event.AuditEventID || attributes["domainry.content.reference"] != monitoringmodel.AuditEventContentReference(event.AuditEventID) || attributes["domainry.outcome"] != "appended" {
		t.Fatalf("attributes=%v", attributes)
	}
	for _, forbidden := range []string{event.WorkspaceID, event.ObjectKey, event.RecordID, event.ActorID, event.Summary, "private-metadata", "private-before", "private-after"} {
		for key, value := range attributes {
			if strings.Contains(key, forbidden) || strings.Contains(value, forbidden) {
				t.Fatalf("private value %q escaped into span: %v", forbidden, attributes)
			}
		}
	}

	request := monitoringcontract.TraceDetailRequest{
		ContractVersion: monitoringcontract.TraceDetailContractVersion, Owner: auditTraceDetailOwner,
		OwnerExecutionID: event.AuditEventID, ContentReference: monitoringmodel.AuditEventContentReference(event.AuditEventID),
		SpanKind: auditTraceDetailSpanKind, OperationKey: monitoringmodel.AuditEventAppendOperation,
	}
	principal := monitoringcontract.TraceDetailPrincipal{WorkspaceID: event.WorkspaceID, SubjectID: "operator", RequestID: "0123456789abcdef0123456789abcdef"}
	detail, err := store.AuditTraceDetail(t.Context(), request, principal)
	if err != nil || detail.ValidateFor(request) != nil {
		t.Fatalf("detail=%+v err=%v", detail, err)
	}
	encoded, _ := json.Marshal(detail)
	text := string(encoded)
	for _, forbidden := range []string{event.WorkspaceID, event.ObjectKey, event.RecordID, event.ActorID, event.RoleKey, event.OperationID, event.CausationID, event.OwnerRunID, event.Summary, "private-metadata", "private-before", "private-after"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("private value %q escaped into detail: %s", forbidden, text)
		}
	}
	for _, required := range []string{"business", "order.updated", "committed", "content_bytes", "created_at"} {
		if !strings.Contains(text, required) {
			t.Fatalf("authorized evidence %q missing: %s", required, text)
		}
	}
	foreign := principal
	foreign.WorkspaceID = "workspace-other"
	if _, err = store.AuditTraceDetail(t.Context(), request, foreign); monitoringcontract.TraceDetailErrorCodeOf(err) != monitoringcontract.TraceDetailErrorNotFound {
		t.Fatalf("cross-workspace lookup err=%v", err)
	}
	request.ContentReference = monitoringmodel.AuditEventContentReference(auditStoreTestEventID("invented"))
	if _, err = store.AuditTraceDetail(t.Context(), request, principal); monitoringcontract.TraceDetailErrorCodeOf(err) != monitoringcontract.TraceDetailErrorNotFound {
		t.Fatalf("forged reference err=%v", err)
	}
}

func TestAuditTransactionTraceSaysStagedAndRolledBackDetailIsNotFound(t *testing.T) {
	database, renderer := openAuditStoreTestDatabase(t)
	store := NewStore(database, renderer)
	recorder := auditTraceRecorder(t)
	tx, err := database.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	event := contract.Event{AuditEventID: auditStoreTestEventID("rolled-back"), WorkspaceID: "workspace", Family: contract.EventFamilyBusinessEntity, Event: "order.updated", ActorID: "actor", CreatedAt: "2026-11-30T12:00:00Z"}
	if _, err = store.AppendPreparedWithin(t.Context(), auditTraceTransaction{Tx: tx}, event); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	ended := recorder.Ended()
	if len(ended) != 1 || ended[0].Name() != monitoringmodel.AuditEventStageOperation || auditTraceAttributes(ended[0].Attributes())["domainry.outcome"] != "staged" {
		t.Fatalf("staged span=%+v", ended)
	}
	request := monitoringcontract.TraceDetailRequest{ContractVersion: monitoringcontract.TraceDetailContractVersion, Owner: auditTraceDetailOwner, OwnerExecutionID: event.AuditEventID, ContentReference: monitoringmodel.AuditEventContentReference(event.AuditEventID), SpanKind: auditTraceDetailSpanKind, OperationKey: monitoringmodel.AuditEventStageOperation}
	principal := monitoringcontract.TraceDetailPrincipal{WorkspaceID: event.WorkspaceID, SubjectID: "operator", RequestID: "0123456789abcdef0123456789abcdef"}
	if _, err = store.AuditTraceDetail(t.Context(), request, principal); monitoringcontract.TraceDetailErrorCodeOf(err) != monitoringcontract.TraceDetailErrorNotFound {
		t.Fatalf("rolled-back detail err=%v", err)
	}
	section, err := auditTraceDetailSection("durable_state", "Durable state", map[string]any{"value": strings.Repeat("x", monitoringcontract.TraceDetailMaxSectionBytes+1)})
	if err != nil || !section.Truncated || section.Validate() != nil {
		t.Fatalf("bounded section=%+v err=%v", section, err)
	}
}

type auditTraceTransaction struct{ *sql.Tx }

func (transaction auditTraceTransaction) ExecContext(ctx context.Context, statement string, arguments ...any) (contract.Result, error) {
	return transaction.Tx.ExecContext(ctx, statement, arguments...)
}

func (transaction auditTraceTransaction) QueryRowContext(ctx context.Context, statement string, arguments ...any) contract.Row {
	return transaction.Tx.QueryRowContext(ctx, statement, arguments...)
}

func auditTraceRecorder(t *testing.T) *tracetest.SpanRecorder {
	t.Helper()
	previous := otel.GetTracerProvider()
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	otel.SetTracerProvider(provider)
	t.Cleanup(func() {
		_ = provider.Shutdown(t.Context())
		otel.SetTracerProvider(previous)
	})
	return recorder
}

func auditTraceAttributes(values []attribute.KeyValue) map[string]string {
	out := make(map[string]string, len(values))
	for _, value := range values {
		out[string(value.Key)] = value.Value.AsString()
	}
	return out
}
