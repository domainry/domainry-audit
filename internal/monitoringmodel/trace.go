package monitoringmodel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"

	"github.com/domainry/domainry-foundation/requestcontext"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

const (
	AuditEventAppendOperation = "audit.event.append"
	AuditEventStageOperation  = "audit.event.stage"
)

var traceErrorCodePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func AuditEventContentReference(eventID string) string {
	digest := sha256.Sum256([]byte(strings.TrimSpace(eventID)))
	return "event:" + hex.EncodeToString(digest[:])
}

func StartAuditEventSpan(ctx context.Context, operation, eventID string) (context.Context, trace.Span) {
	eventID = strings.TrimSpace(eventID)
	ctx = requestcontext.WithOwnerExecutionID(ctx, eventID)
	operationKind := "append"
	if operation == AuditEventStageOperation {
		operationKind = "stage"
	}
	return otel.Tracer("github.com/domainry/domainry-audit/event").Start(ctx, operation,
		trace.WithSpanKind(trace.SpanKindInternal),
		trace.WithAttributes(
			attribute.String("domainry.owner", "audit"),
			attribute.String("domainry.module", "audit"),
			attribute.String("domainry.operation.key", operation),
			attribute.String("domainry.operation.kind", operationKind),
			attribute.String("domainry.span.kind", "audit"),
			attribute.String("domainry.execution_id", eventID),
			attribute.String("domainry.content.reference", AuditEventContentReference(eventID)),
		),
	)
}

func FinishAuditEventSpan(span trace.Span, outcome string, err error) {
	if span == nil {
		return
	}
	outcome = strings.TrimSpace(outcome)
	if outcome == "" {
		outcome = "completed"
	}
	if err != nil {
		code := AuditTraceErrorCode(err)
		outcome = "error"
		span.SetStatus(codes.Error, code)
		span.SetAttributes(
			attribute.String("domainry.error.code", code),
			attribute.String("domainry.error.kind", "audit_event"),
		)
	}
	span.SetAttributes(attribute.String("domainry.outcome", outcome))
	span.End()
}

func AuditTraceErrorCode(err error) string {
	const fallback = "audit.event_write_failed"
	if err == nil {
		return fallback
	}
	var coded interface{ ErrorCode() string }
	if errors.As(err, &coded) {
		candidate := strings.TrimSpace(coded.ErrorCode())
		if traceErrorCodePattern.MatchString(candidate) {
			return candidate
		}
	}
	return fallback
}
