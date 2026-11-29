package auditapp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/domainry/domainry-audit-sdk/contract"
	auditrepository "github.com/domainry/domainry-audit/internal/domain/audit/repository"
	auditservice "github.com/domainry/domainry-audit/internal/domain/audit/service"
	"github.com/domainry/domainry-foundation/requestcontext"
)

type Store interface {
	contract.PreparedAppender
	contract.Reader
	contract.SubjectLifecycle
	ListWithinDataScope(context.Context, string, contract.Query, auditrepository.DataScope) ([]contract.Event, error)
}

type Service struct {
	store          Store
	factory        *auditservice.EventFactory
	appendObserver AppendObserver
}

type AppendObserver interface {
	RecordAppend(time.Duration, error)
}

func NewService(store Store, clock auditservice.Clock, observers ...AppendObserver) *Service {
	var observer AppendObserver
	if len(observers) > 0 {
		observer = observers[0]
	}
	return &Service{store: store, factory: auditservice.NewEventFactory(clock), appendObserver: observer}
}

func (s *Service) Build(ctx context.Context, request contract.AppendRequest) (contract.Event, error) {
	if strings.TrimSpace(request.OperationID) == "" {
		request.OperationID = requestcontext.OwnerExecutionID(ctx)
	}
	return s.factory.Build(request)
}
func (s *Service) Append(ctx context.Context, request contract.AppendRequest) (contract.Event, error) {
	startedAt := time.Now()
	event, err := s.Build(ctx, request)
	if err != nil {
		s.recordAppend(startedAt, err)
		return event, err
	}
	event, err = s.store.AppendPrepared(ctx, event)
	s.recordAppend(startedAt, err)
	return event, err
}
func (s *Service) AppendWithin(ctx context.Context, tx contract.Transaction, request contract.AppendRequest) (contract.Event, error) {
	startedAt := time.Now()
	event, err := s.Build(ctx, request)
	if err != nil {
		s.recordAppend(startedAt, err)
		return event, err
	}
	event, err = s.store.AppendPreparedWithin(ctx, tx, event)
	s.recordAppend(startedAt, err)
	return event, err
}
func (s *Service) AppendPrepared(ctx context.Context, event contract.Event) (contract.Event, error) {
	startedAt := time.Now()
	result, err := s.store.AppendPrepared(ctx, event)
	s.recordAppend(startedAt, err)
	return result, err
}
func (s *Service) AppendPreparedWithin(ctx context.Context, tx contract.Transaction, event contract.Event) (contract.Event, error) {
	startedAt := time.Now()
	result, err := s.store.AppendPreparedWithin(ctx, tx, event)
	s.recordAppend(startedAt, err)
	return result, err
}

func (s *Service) recordAppend(startedAt time.Time, err error) {
	if s != nil && s.appendObserver != nil {
		s.appendObserver.RecordAppend(time.Since(startedAt), err)
	}
}
func (s *Service) List(ctx context.Context, workspaceID string, query contract.Query) ([]contract.Event, error) {
	return s.store.List(ctx, workspaceID, query)
}
func (s *Service) ListWithinDataScope(ctx context.Context, workspaceID string, query contract.Query, scope auditrepository.DataScope) ([]contract.Event, error) {
	return s.store.ListWithinDataScope(ctx, workspaceID, query, scope)
}
func (s *Service) ListSystem(ctx context.Context, query contract.Query) ([]contract.Event, error) {
	return s.store.ListSystem(ctx, query)
}
func (s *Service) Options(ctx context.Context, workspaceID string, query contract.OptionQuery) ([]contract.Option, error) {
	return s.store.Options(ctx, workspaceID, query)
}
func (s *Service) PreviewSubject(ctx context.Context, workspaceID, identity string) (json.RawMessage, error) {
	return s.store.PreviewSubject(ctx, workspaceID, identity)
}
func (s *Service) ExportSubject(ctx context.Context, workspaceID, identity string) (json.RawMessage, error) {
	return s.store.ExportSubject(ctx, workspaceID, identity)
}
func (s *Service) EraseSubject(ctx context.Context, workspaceID, identity string) (json.RawMessage, error) {
	return s.store.EraseSubject(ctx, workspaceID, identity)
}

func (s *Service) EraseSubjectResources(ctx context.Context, workspaceID, identity string, resources []contract.SubjectResource) (json.RawMessage, error) {
	store, ok := s.store.(contract.SubjectResourceLifecycle)
	if !ok {
		return nil, fmt.Errorf("audit subject resource erasure unavailable")
	}
	return store.EraseSubjectResources(ctx, workspaceID, identity, resources)
}
