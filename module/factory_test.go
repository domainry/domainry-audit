package module

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	auditsdk "github.com/domainry/domainry-audit-sdk"
	"github.com/domainry/domainry-audit-sdk/contract"
	"github.com/domainry/domainry-audit-sdk/modulehost"
	"github.com/domainry/domainry-audit/internal/testsupport/artifactfixture"
	"github.com/domainry/domainry-audit/internal/testsupport/migrationfixture"
	actioncontract "github.com/domainry/domainry-foundation/action"
	"github.com/domainry/domainry-foundation/apperror"
	sharedartifact "github.com/domainry/domainry-foundation/artifact"
	"github.com/domainry/domainry-foundation/modulehttp"
	"github.com/domainry/domainry-foundation/schemaownership"
	identitysdk "github.com/domainry/domainry-identity-sdk"
	monitoringmodulehost "github.com/domainry/domainry-monitoring-sdk/modulehost"
	ormdialect "github.com/domainry/domainry-orm/dialect"
	_ "modernc.org/sqlite"
)

func TestModulePublishesOnlyAuditOwnedSchema(t *testing.T) {
	tables := SchemaOwnership()
	if err := schemaownership.ValidateAll(tables); err != nil {
		t.Fatal(err)
	}
	if len(tables) != 1 || !slices.Equal(OwnedTables(), schemaownership.Names(tables)) {
		t.Fatalf("Audit schema ownership=%d tables=%v", len(tables), OwnedTables())
	}
	if tables[0].Owner != "audit" || tables[0].Name != "_audit_events" {
		t.Fatalf("Audit Module claimed foreign table: %+v", tables[0])
	}
}

type fixedClock struct{ value time.Time }

func (c fixedClock) Now() time.Time { return c.value }

type stepClock struct{ value time.Time }

func (c *stepClock) Now() time.Time {
	c.value = c.value.Add(time.Millisecond)
	return c.value
}

type testHost struct {
	database  *sql.DB
	dialect   modulehost.Dialect
	artifacts *artifactfixture.Store
}

func newTestHost(t *testing.T, db *sql.DB) testHost {
	t.Helper()
	dialect, err := ormdialect.ParseRenderer("sqlite", "", "")
	if err != nil {
		t.Fatal(err)
	}
	return testHost{database: db, dialect: dialect, artifacts: artifactfixture.New()}
}
func (h testHost) Database() modulehost.Database                       { return h.database }
func (h testHost) Dialect() modulehost.Dialect                         { return h.dialect }
func (h testHost) Migrations() modulehost.MigrationRegistrar           { return testMigrationRegistrar{host: h} }
func (h testHost) ArtifactContentStore() sharedartifact.ContentStore   { return h.artifacts }
func (h testHost) ArtifactContentWriter() sharedartifact.ContentWriter { return h.artifacts }

type testMigrationRegistrar struct{ host testHost }

func (testMigrationRegistrar) Driver() string { return "sqlite" }
func (testMigrationRegistrar) Schema() string { return "" }
func (r testMigrationRegistrar) ApplyOwnedMigrations(ctx context.Context, owner string, migrations []modulehost.SchemaMigration) error {
	return (migrationfixture.Registrar{Database: r.host.database}).Apply(ctx, owner, migrations)
}

// artifactOnlyHost proves that an Artifact-capable host can advertise export
// without constructing or injecting a shared Operation Store.
type artifactOnlyHost struct {
	database  *sql.DB
	dialect   modulehost.Dialect
	artifacts *artifactfixture.Store
}

func (h artifactOnlyHost) Database() modulehost.Database { return h.database }
func (h artifactOnlyHost) Dialect() modulehost.Dialect   { return h.dialect }
func (h artifactOnlyHost) Migrations() modulehost.MigrationRegistrar {
	return testMigrationRegistrar{host: testHost{database: h.database, dialect: h.dialect}}
}
func (h artifactOnlyHost) ArtifactContentStore() sharedartifact.ContentStore { return h.artifacts }
func (h artifactOnlyHost) ArtifactContentWriter() sharedartifact.ContentWriter {
	return h.artifacts
}

type testTransaction struct{ *sql.Tx }

func (t testTransaction) ExecContext(ctx context.Context, q string, args ...any) (contract.Result, error) {
	return t.Tx.ExecContext(ctx, q, args...)
}
func (t testTransaction) QueryRowContext(ctx context.Context, q string, args ...any) contract.Row {
	return t.Tx.QueryRowContext(ctx, q, args...)
}

type testAuditApplicationHost struct{ key []byte }

type scopedAuditApplicationHost struct {
	testAuditApplicationHost
	denied map[string]bool
}

func (h scopedAuditApplicationHost) AuthorizeAuditRecord(_ context.Context, _ modulehost.AuditPrincipal, _, recordID string) error {
	if h.denied[recordID] {
		return apperror.New(apperror.KindForbidden, "test.record_denied", nil, nil)
	}
	return nil
}

func (h testAuditApplicationHost) ResolveAuditPrincipal(_ context.Context, request modulehost.AuditPrincipalRequest) (modulehost.AuditPrincipal, error) {
	return modulehost.AuditPrincipal{
		Identity: request.Identity, BusinessProfileKey: request.BusinessProfileKey, BusinessProfileID: request.BusinessProfileID,
		RequestID: request.RequestID, AuthorizationRevision: request.Identity.AuthorizationRevision,
	}, nil
}
func (testAuditApplicationHost) AuthorizeAuditRecord(context.Context, modulehost.AuditPrincipal, string, string) error {
	return nil
}
func (testAuditApplicationHost) ProjectAuditEvents(_ context.Context, _ modulehost.AuditPrincipal, events []contract.Event) ([]contract.Event, error) {
	return append([]contract.Event(nil), events...), nil
}
func (h testAuditApplicationHost) AuditExportTokenKey() []byte { return append([]byte(nil), h.key...) }

func TestModuleUsesBorrowedHostDatabase(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	binding, err := NewFactory(Options{}).OpenModule(t.Context(), auditsdk.ApplicationRef{InstallationID: "test"}, newTestHost(t, db))
	if err != nil {
		t.Fatal(err)
	}
	monitoringBinding, ok := binding.(interface {
		MonitoringProvider() monitoringmodulehost.Provider
	})
	if !ok || monitoringBinding.MonitoringProvider() == nil {
		t.Fatal("Audit binding omitted its Monitoring provider")
	}
	if _, ok := monitoringBinding.MonitoringProvider().(monitoringmodulehost.TraceDetailResolver); !ok {
		t.Fatal("Audit Monitoring provider omitted its source-owned Trace detail resolver")
	}
	if _, err = binding.Appender().Append(t.Context(), contract.AppendRequest{Family: contract.EventFamilyBusinessEntity, Event: "record.updated", ObjectKey: "record", Actor: contract.Actor{WorkspaceID: "workspace", SubjectID: "user"}}); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM _audit_events`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("count=%d err=%v", count, err)
	}
	if err = db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM _audit_export_artifacts`).Scan(&count); err == nil {
		t.Fatal("private Audit export artifact table must not be created")
	}
}

func TestBusinessExportBuildsItsOwnOperationStoreFromHostPrimitives(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	base := newTestHost(t, db)
	binding, err := NewFactory(Options{}).OpenModule(t.Context(), auditsdk.ApplicationRef{InstallationID: "test"}, artifactOnlyHost{
		database: base.database, dialect: base.dialect, artifacts: base.artifacts,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer binding.Close(context.Background())
	if !binding.Descriptor().Capabilities.Export {
		t.Fatal("Artifact-capable Audit host did not advertise export after opening its local Operation Store")
	}
}

func TestAuthorizationActionsExposeGovernancePageFromSourceAdapter(t *testing.T) {
	actions := AuthorizationActions()
	found := false
	for _, action := range actions {
		if action.Key != "audit.governance.read" {
			continue
		}
		found = action.Permission != nil && action.Permission.Key == action.Key && len(action.Pages) == 1 && action.Pages[0].Route == "/admin/system/audit"
	}
	if !found {
		t.Fatalf("governance page Action missing from source projection: %#v", actions)
	}
	actions[0].Key = "mutated"
	if next := AuthorizationActions(); len(next) == 0 || next[0].Key == "mutated" {
		t.Fatal("AuthorizationActions leaked mutable source state")
	}
}

func TestTransactionalAppendClassificationReplayAndSubjectLifecycle(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	binding, err := NewFactory(Options{}).OpenModule(t.Context(), auditsdk.ApplicationRef{InstallationID: "test"}, newTestHost(t, db))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	request := contract.AppendRequest{Family: contract.EventFamilyIdentityGovernance, Event: "identity.role.changed", ObjectKey: "role", IdempotencyKey: "one", Actor: contract.Actor{WorkspaceID: "workspace", SubjectID: "user"}}
	if _, err = binding.TransactionalAppender().AppendWithin(t.Context(), testTransaction{tx}, request); err != nil {
		t.Fatal(err)
	}
	if _, err = binding.TransactionalAppender().AppendWithin(t.Context(), testTransaction{tx}, request); err != nil {
		t.Fatalf("exact replay: %v", err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	events, err := binding.Reader().List(t.Context(), "workspace", contract.Query{Class: contract.EventClassGovernance})
	if err != nil || len(events) != 1 {
		t.Fatalf("events=%v err=%v", events, err)
	}
	preview, err := binding.SubjectLifecycle().PreviewSubject(t.Context(), "workspace", "user")
	if err != nil || string(preview) != `{"audit_references":1}` {
		t.Fatalf("preview=%s err=%v", preview, err)
	}
	if _, err = binding.SubjectLifecycle().EraseSubject(t.Context(), "workspace", "user"); err != nil {
		t.Fatal(err)
	}
	events, err = binding.Reader().List(t.Context(), "workspace", contract.Query{})
	if err != nil || len(events) != 1 || events[0].ActorID == "user" {
		t.Fatalf("events=%v err=%v", events, err)
	}
}

func TestBusinessExportFiltersAndRechecksSourceRecords(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	host := newTestHost(t, db)
	binding, err := NewFactory(Options{Clock: fixedClock{time.Date(2026, 9, 27, 12, 0, 0, 0, time.UTC)}}).OpenModule(t.Context(), auditsdk.ApplicationRef{InstallationID: "test"}, host)
	if err != nil {
		t.Fatal(err)
	}
	defer binding.Close(t.Context())
	for _, recordID := range []string{"visible", "private"} {
		if _, err := binding.Appender().Append(t.Context(), contract.AppendRequest{
			Family: contract.EventFamilyBusinessEntity, Event: "note.updated", ObjectKey: "note", RecordID: recordID,
			Actor: contract.Actor{WorkspaceID: "workspace", SubjectID: "user"}, Summary: recordID,
		}); err != nil {
			t.Fatal(err)
		}
	}
	denied := map[string]bool{"private": true}
	binding.Exporter().ConfigureExport([]byte("0123456789abcdef0123456789abcdef"), func(_ context.Context, filter contract.ExportFilter, _ contract.ExportPrincipal) error {
		if denied[filter.RecordID] {
			return apperror.New(apperror.KindForbidden, "test.record_denied", nil, nil)
		}
		return nil
	})
	principal := contract.ExportPrincipal{WorkspaceID: "workspace", UserID: "user", RoleKey: "member", AuthorizationRevision: "r1"}
	prepared, err := binding.Exporter().PrepareExport(t.Context(), contract.ExportRequest{}, "scope-test", principal)
	if err != nil {
		t.Fatal(err)
	}
	content, _, err := binding.Exporter().DownloadExport(t.Context(), prepared.DownloadToken, principal)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(content, []byte{0xef, 0xbb, 0xbf}))).ReadAll()
	if err != nil || len(rows) != 2 || rows[1][3] != "visible" {
		t.Fatalf("export rows=%v err=%v", rows, err)
	}
	denied["visible"] = true
	if _, _, err := binding.Exporter().DownloadExport(t.Context(), prepared.DownloadToken, principal); err == nil {
		t.Fatal("download succeeded after source record access was revoked")
	}
}

func TestBusinessExportScansPastUnreadableEvents(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	binding, err := NewFactory(Options{Clock: &stepClock{value: time.Date(2026, 9, 27, 12, 0, 0, 0, time.UTC)}}).OpenModule(t.Context(), auditsdk.ApplicationRef{InstallationID: "test"}, newTestHost(t, db))
	if err != nil {
		t.Fatal(err)
	}
	defer binding.Close(t.Context())
	appendEvent := func(recordID string) {
		if _, err := binding.Appender().Append(t.Context(), contract.AppendRequest{
			Family: contract.EventFamilyBusinessEntity, Event: "note.updated", ObjectKey: "note", RecordID: recordID,
			Actor: contract.Actor{WorkspaceID: "workspace", SubjectID: "user"}, Summary: recordID,
		}); err != nil {
			t.Fatal(err)
		}
	}
	appendEvent("visible")
	for index := 0; index < 501; index++ {
		appendEvent("private")
	}
	binding.Exporter().ConfigureExport([]byte("0123456789abcdef0123456789abcdef"), func(_ context.Context, filter contract.ExportFilter, _ contract.ExportPrincipal) error {
		if filter.RecordID == "private" {
			return apperror.New(apperror.KindForbidden, "test.record_denied", nil, nil)
		}
		return nil
	})
	principal := contract.ExportPrincipal{WorkspaceID: "workspace", UserID: "user", RoleKey: "member", AuthorizationRevision: "r1"}
	prepared, err := binding.Exporter().PrepareExport(t.Context(), contract.ExportRequest{}, "scan-test", principal)
	if err != nil {
		t.Fatal(err)
	}
	content, _, err := binding.Exporter().DownloadExport(t.Context(), prepared.DownloadToken, principal)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(content, []byte{0xef, 0xbb, 0xbf}))).ReadAll()
	if err != nil || len(rows) != 2 || rows[1][3] != "visible" {
		t.Fatalf("export rows=%v err=%v", rows, err)
	}
}

func TestBusinessExportLifecycleIsOwnedByModule(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Date(2026, 8, 30, 12, 0, 0, 0, time.UTC)
	binding, err := NewFactory(Options{Clock: fixedClock{now}}).OpenModule(t.Context(), auditsdk.ApplicationRef{InstallationID: "test"}, newTestHost(t, db))
	if err != nil {
		t.Fatal(err)
	}
	_, err = binding.Appender().Append(t.Context(), contract.AppendRequest{Family: contract.EventFamilyBusinessEntity, Event: "order.completed", ObjectKey: "order", RecordID: "one", Actor: contract.Actor{WorkspaceID: "workspace", SubjectID: "user", RoleKey: "member", RequestID: "source-request"}, Metadata: map[string]any{"result": "completed", "reason": "order_fulfilled"}})
	if err != nil {
		t.Fatal(err)
	}
	binding.Exporter().ConfigureExport([]byte("0123456789abcdef0123456789abcdef"), func(context.Context, contract.ExportFilter, contract.ExportPrincipal) error { return nil })
	principal := contract.ExportPrincipal{WorkspaceID: "workspace", UserID: "user", RoleKey: "member", AuthorizationRevision: "r1", RequestID: "prepare-request-1"}
	prepared, err := binding.Exporter().PrepareExport(t.Context(), contract.ExportRequest{}, "idem-1", principal)
	if err != nil {
		t.Fatal(err)
	}
	replayPrincipal := principal
	replayPrincipal.RequestID = "prepare-request-2"
	replayed, err := binding.Exporter().PrepareExport(t.Context(), contract.ExportRequest{}, "idem-1", replayPrincipal)
	if err != nil || replayed.ArtifactID != prepared.ArtifactID {
		t.Fatalf("replay=%+v err=%v", replayed, err)
	}
	conflictPrincipal := principal
	conflictPrincipal.RequestID = "conflict-request-1"
	for attempt := 0; attempt < 2; attempt++ {
		if _, err = binding.Exporter().PrepareExport(t.Context(), contract.ExportRequest{Filters: contract.ExportFilter{Event: "order.completed"}}, "idem-1", conflictPrincipal); err == nil {
			t.Fatal("idempotency fingerprint conflict accepted")
		}
	}
	downloadPrincipal := principal
	downloadPrincipal.RequestID = "download-request-1"
	content, filename, err := binding.Exporter().DownloadExport(t.Context(), prepared.DownloadToken, downloadPrincipal)
	if err != nil || len(content) == 0 || filename == "" {
		t.Fatalf("filename=%q content=%d err=%v", filename, len(content), err)
	}
	rows, err := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(content, []byte{0xef, 0xbb, 0xbf}))).ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatalf("csv rows=%v err=%v", rows, err)
	}
	wantHeader := []string{"audit_event_id", "event", "object_key", "record_id", "actor_id", "role_key", "request_id", "result", "reason", "created_at"}
	if !slices.Equal(rows[0], wantHeader) || rows[1][5] != "member" || rows[1][6] != "source-request" || rows[1][7] != "completed" || rows[1][8] != "order_fulfilled" {
		t.Fatalf("csv=%v", rows)
	}
	if _, _, err = binding.Exporter().DownloadExport(t.Context(), prepared.DownloadToken, contract.ExportPrincipal{WorkspaceID: "workspace", UserID: "other", RoleKey: "member", AuthorizationRevision: "r1"}); err == nil {
		t.Fatal("requester mismatch accepted")
	}
	events, err := binding.Reader().List(t.Context(), "workspace", contract.Query{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	wantRequests := map[string]string{"prepare-request-1": "audit_export_prepared", "prepare-request-2": "audit_export_prepared", "conflict-request-1": "audit_export_conflict", "download-request-1": "audit_export_downloaded"}
	seen := map[string]int{}
	for _, event := range events {
		requestID, _ := event.Metadata["request_id"].(string)
		if wantEvent := wantRequests[requestID]; wantEvent != "" {
			if event.Event != wantEvent {
				t.Fatalf("request %s event=%s want=%s", requestID, event.Event, wantEvent)
			}
			wantReason := map[string]string{
				"audit_export_prepared":   "export_prepared",
				"audit_export_downloaded": "export_downloaded",
			}[event.Event]
			if wantReason != "" && event.Metadata["reason"] != wantReason {
				t.Fatalf("request %s reason=%v want=%s", requestID, event.Metadata["reason"], wantReason)
			}
			seen[requestID]++
		}
		if requestID == "conflict-request-1" {
			if event.Metadata["result"] != "conflict" || event.Metadata["reason"] != "idempotency_fingerprint_conflict" || event.Metadata["error_code"] != "backend.idempotency.key_conflict" {
				t.Fatalf("conflict metadata=%#v", event.Metadata)
			}
			if _, leaked := event.Metadata["idempotency_key"]; leaked {
				t.Fatalf("conflict leaked idempotency key: %#v", event.Metadata)
			}
		}
	}
	for requestID := range wantRequests {
		if seen[requestID] != 1 {
			t.Fatalf("request %s audit count=%d", requestID, seen[requestID])
		}
	}
}

func TestModuleOwnsAuditProductHTTPAdapter(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Date(2026, 8, 30, 12, 0, 0, 0, time.UTC)
	binding, err := NewFactory(Options{Clock: fixedClock{now}}).OpenModule(t.Context(), auditsdk.ApplicationRef{InstallationID: "test"}, newTestHost(t, db))
	if err != nil {
		t.Fatal(err)
	}
	if descriptor := binding.Descriptor(); descriptor.Validate() != nil || !descriptor.Capabilities.HTTPAdapter {
		t.Fatalf("Audit HTTP descriptor=%#v", descriptor)
	}
	binder, ok := binding.(auditsdk.ApplicationHostBinder)
	if !ok {
		t.Fatal("Audit Binding must accept its application host")
	}
	if err := binder.BindApplicationHost(testAuditApplicationHost{key: []byte("0123456789abcdef0123456789abcdef")}); err != nil {
		t.Fatal(err)
	}
	provider, ok := binding.(modulehttp.Provider)
	if !ok {
		t.Fatal("Audit Binding must provide HTTP adapters")
	}
	if len(provider.HTTPAdapters()) != 1 {
		t.Fatalf("Audit HTTP adapters=%v", provider.HTTPAdapters())
	}
	adapter := provider.HTTPAdapters()[0]
	if err := modulehttp.ValidateAdapter(adapter); err != nil {
		t.Fatal(err)
	}
	if len(adapter.Routes()) != 7 {
		t.Fatalf("routes=%d", len(adapter.Routes()))
	}
	expectedRoutes := map[string]struct {
		permission string
		auditClass string
	}{
		"GET /audit/events":                    {"audit.business.read", "business_audit_read"},
		"POST /audit/exports":                  {"audit.business.export.prepare", "business_audit_export_prepare_audit"},
		"GET /audit/exports/downloads/{token}": {"audit.business.export.download", "business_audit_export_download_audit"},
		"GET /audit/governance/events":         {"audit.governance.read", "tenant_governance_audit_read"},
		"GET /audit/governance/events/export":  {"audit.governance.export", "tenant_governance_audit_export"},
		"GET /audit/system/events":             {"audit.ops.read", "operations_audit_read"},
		"GET /audit/system/events/export":      {"audit.ops.export", "operations_audit_export"},
	}
	for _, route := range adapter.Routes() {
		pattern := route.Pattern()
		expected, ok := expectedRoutes[pattern]
		if !ok || route.Action.Authorization.Strategy != actioncontract.AuthorizationAuthenticated || route.Action.Permission == nil || route.Action.Permission.Key != expected.permission || route.Action.AuditClass != expected.auditClass {
			t.Fatalf("unexpected Audit route contract: %#v", route)
		}
		delete(expectedRoutes, pattern)
	}
	if len(expectedRoutes) != 0 {
		t.Fatalf("missing Audit routes: %#v", expectedRoutes)
	}

	request := httptest.NewRequest(http.MethodGet, "/audit/events", nil)
	response := httptest.NewRecorder()
	adapter.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || !bytes.Contains(response.Body.Bytes(), []byte("backend.auth.token_required")) {
		t.Fatalf("unauthenticated status=%d body=%s", response.Code, response.Body.String())
	}

	_, err = binding.Appender().Append(t.Context(), contract.AppendRequest{
		Family: contract.EventFamilyBusinessEntity, Event: "order.completed", ObjectKey: "order", RecordID: "one",
		Actor: contract.Actor{WorkspaceID: "workspace", SubjectID: "user", RoleKey: "member"}, Summary: "completed",
	})
	if err != nil {
		t.Fatal(err)
	}
	principal := auditHTTPTestPrincipal()
	request = httptest.NewRequest(http.MethodGet, "/audit/events?event=order.completed&page_size=20", nil)
	request = request.WithContext(identitysdk.WithRequestIdentity(request.Context(), identitysdk.RequestIdentity{Principal: principal}))
	response = httptest.NewRecorder()
	adapter.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", response.Code, response.Body.String())
	}
	var page struct {
		Items []map[string]any `json:"items"`
		Count int              `json:"count"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil || page.Count != 1 || len(page.Items) != 1 || page.Items[0]["id"] == "" {
		t.Fatalf("page=%#v err=%v", page, err)
	}

	request = httptest.NewRequest(http.MethodPost, "/audit/exports", bytes.NewBufferString(`{"filters":{},"unknown":true}`))
	request.Header.Set("Idempotency-Key", "invalid-body")
	request = request.WithContext(identitysdk.WithRequestIdentity(request.Context(), identitysdk.RequestIdentity{Principal: principal}))
	response = httptest.NewRecorder()
	adapter.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !bytes.Contains(response.Body.Bytes(), []byte("backend.audit.export_request_invalid")) {
		t.Fatalf("invalid export status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestBusinessAuditPagesExcludeUnreadableSourceRecords(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	binding, err := NewFactory(Options{Clock: fixedClock{time.Date(2026, 9, 27, 12, 0, 0, 0, time.UTC)}}).OpenModule(t.Context(), auditsdk.ApplicationRef{InstallationID: "test"}, newTestHost(t, db))
	if err != nil {
		t.Fatal(err)
	}
	defer binding.Close(t.Context())
	ids := map[string]string{}
	for _, recordID := range []string{"public-one", "private", "public-two"} {
		event, appendErr := binding.Appender().Append(t.Context(), contract.AppendRequest{
			Family: contract.EventFamilyBusinessEntity, Event: "note.updated", ObjectKey: "note", RecordID: recordID,
			Actor: contract.Actor{WorkspaceID: "workspace", SubjectID: "user"}, Summary: recordID,
		})
		if appendErr != nil {
			t.Fatal(appendErr)
		}
		ids[recordID] = event.AuditEventID
	}
	if err := binding.(auditsdk.ApplicationHostBinder).BindApplicationHost(scopedAuditApplicationHost{
		testAuditApplicationHost: testAuditApplicationHost{key: []byte("0123456789abcdef0123456789abcdef")},
		denied:                   map[string]bool{"private": true},
	}); err != nil {
		t.Fatal(err)
	}
	adapter := binding.(modulehttp.Provider).HTTPAdapters()[0]
	principal := auditHTTPTestPrincipal()
	seen := map[string]bool{}
	cursor := ""
	for pageIndex := 0; pageIndex < 4; pageIndex++ {
		path := "/audit/events?page_size=1"
		if cursor != "" {
			path += "&cursor=" + cursor
		}
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request = request.WithContext(identitysdk.WithRequestIdentity(request.Context(), identitysdk.RequestIdentity{Principal: principal}))
		response := httptest.NewRecorder()
		adapter.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusOK || bytes.Contains(response.Body.Bytes(), []byte("private")) {
			t.Fatalf("page status=%d body=%s", response.Code, response.Body.String())
		}
		var page struct {
			Items []struct {
				AuditEventID string `json:"audit_event_id"`
			} `json:"items"`
			NextCursor string `json:"next_cursor"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		for _, item := range page.Items {
			seen[item.AuditEventID] = true
		}
		cursor = page.NextCursor
		if cursor == "" {
			break
		}
	}
	if len(seen) != 2 || !seen[ids["public-one"]] || !seen[ids["public-two"]] || seen[ids["private"]] || cursor != "" {
		t.Fatalf("visible audit IDs=%v cursor=%q", seen, cursor)
	}
}

func TestAuditHTTPAdapterKeepsExactPermissionDataScopesIndependent(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Date(2026, 8, 30, 12, 0, 0, 0, time.UTC)
	binding, err := NewFactory(Options{Clock: fixedClock{now}}).OpenModule(t.Context(), auditsdk.ApplicationRef{InstallationID: "test"}, newTestHost(t, db))
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range []contract.AppendRequest{
		{Family: contract.EventFamilyBusinessEntity, Event: "order.completed", ObjectKey: "order", RecordID: "one", Actor: contract.Actor{WorkspaceID: "workspace", SubjectID: "user"}},
		{Family: contract.EventFamilyBusinessEntity, Event: "order.completed", ObjectKey: "order", RecordID: "two", Actor: contract.Actor{WorkspaceID: "workspace", SubjectID: "other"}},
		{Family: contract.EventFamilyIdentityGovernance, Event: "identity.role.changed", ObjectKey: "role", RecordID: "one", Actor: contract.Actor{WorkspaceID: "workspace", SubjectID: "user"}},
		{Family: contract.EventFamilyIdentityGovernance, Event: "identity.role.changed", ObjectKey: "role", RecordID: "two", Actor: contract.Actor{WorkspaceID: "workspace", SubjectID: "other"}},
	} {
		if _, err := binding.Appender().Append(t.Context(), event); err != nil {
			t.Fatal(err)
		}
	}
	binder := binding.(auditsdk.ApplicationHostBinder)
	if err := binder.BindApplicationHost(testAuditApplicationHost{key: []byte("0123456789abcdef0123456789abcdef")}); err != nil {
		t.Fatal(err)
	}
	adapter := binding.(modulehttp.Provider).HTTPAdapters()[0]
	principal := auditHTTPTestPrincipalWithScopes("user", map[string][]identitysdk.DataScope{
		"audit.business.read":   {identitysdk.DataScopeOwner},
		"audit.governance.read": {identitysdk.DataScopeAll},
	})

	request := httptest.NewRequest(http.MethodGet, "/audit/events?actor_id=other", nil)
	request = request.WithContext(identitysdk.WithRequestIdentity(request.Context(), identitysdk.RequestIdentity{Principal: principal}))
	response := httptest.NewRecorder()
	adapter.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("business status=%d body=%s", response.Code, response.Body.String())
	}
	var businessPage struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &businessPage); err != nil || businessPage.Count != 0 {
		t.Fatalf("owner business page=%#v err=%v", businessPage, err)
	}

	request = httptest.NewRequest(http.MethodGet, "/audit/governance/events", nil)
	request = request.WithContext(identitysdk.WithRequestIdentity(request.Context(), identitysdk.RequestIdentity{Principal: principal}))
	response = httptest.NewRecorder()
	adapter.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("governance status=%d body=%s", response.Code, response.Body.String())
	}
	var governancePage struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &governancePage); err != nil || governancePage.Count != 2 {
		t.Fatalf("all governance page=%#v err=%v", governancePage, err)
	}
}

func auditHTTPTestPrincipal() identitysdk.Principal {
	return auditHTTPTestPrincipalWithScopes("user", map[string][]identitysdk.DataScope{
		"audit.business.read":            {identitysdk.DataScopeAll},
		"audit.business.export.prepare":  {identitysdk.DataScopeAll},
		"audit.business.export.download": {identitysdk.DataScopeAll},
		"audit.governance.read":          {identitysdk.DataScopeAll},
		"audit.governance.export":        {identitysdk.DataScopeAll},
		"audit.ops.read":                 {identitysdk.DataScopeAll},
		"audit.ops.export":               {identitysdk.DataScopeAll},
	})
}

func auditHTTPTestPrincipalWithScopes(userID string, permissions map[string][]identitysdk.DataScope) identitysdk.Principal {
	grants := make([]identitysdk.FunctionGrant, 0, len(permissions))
	policies := make([]identitysdk.DataPolicy, 0, len(permissions))
	for permission, scopes := range permissions {
		for index := len(permission) - 1; index >= 0; index-- {
			if permission[index] != '.' {
				continue
			}
			resource, action := identitysdk.ResourceType(permission[:index]), identitysdk.Action(permission[index+1:])
			grants = append(grants, identitysdk.FunctionGrant{Resource: resource, Action: action, Effect: identitysdk.EffectAllow})
			policies = append(policies, identitysdk.DataPolicy{Key: "data-" + permission, Resource: resource, Action: action, Effect: identitysdk.EffectAllow, DataScopes: append([]identitysdk.DataScope(nil), scopes...), Predicate: auditHTTPTestScopePredicate(scopes)})
			break
		}
	}
	bundle := identitysdk.AccessBundle{
		ContractVersion: identitysdk.CurrentPolicyBundleVersion, AuthorizationRevision: "r1", ExpiresAt: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
		Subject: identitysdk.Subject{WorkspaceID: "workspace", SubjectID: identitysdk.SubjectID(userID)}, FunctionGrants: grants, DataPolicies: policies,
	}
	return identitysdk.Principal{
		ContractVersion: identitysdk.PrincipalContextContractVersion, Known: true, WorkspaceID: "workspace", UserID: userID, RoleKey: "member", AuthorizationRevision: "r1", AccessBundle: &bundle,
	}
}

func auditHTTPTestScopePredicate(scopes []identitysdk.DataScope) identitysdk.Predicate {
	parts := make([]identitysdk.Predicate, 0, len(scopes))
	for _, scope := range scopes {
		switch scope {
		case identitysdk.DataScopeAll:
			return identitysdk.Predicate{}
		case identitysdk.DataScopeOwner:
			parts = append(parts, identitysdk.Predicate{Fact: "owner_user_id", Operator: identitysdk.OperatorEqual, Value: "$subject.id"})
		case identitysdk.DataScopeOrg:
			parts = append(parts, identitysdk.Predicate{Fact: "owner_org_id", Operator: identitysdk.OperatorEqual, Value: "$subject.org_id"})
		case identitysdk.DataScopeOrgChild:
			parts = append(parts, identitysdk.Predicate{Fact: "owner_org_id", Operator: identitysdk.OperatorIn, Value: "$subject.org_scope_ids"})
		case identitysdk.DataScopeTargetOrg:
			parts = append(parts, identitysdk.Predicate{Fact: "owner_org_id", Operator: identitysdk.OperatorIn, Value: "$subject.support_org_scope_ids"})
		}
	}
	if len(parts) == 1 {
		return parts[0]
	}
	return identitysdk.Predicate{Any: parts}
}
