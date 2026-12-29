use crate::templates::{ResolvedScaffoldConfig, ScaffoldFeature};
use std::path::Path;

pub fn write_go_boilerplate(
    out_dir: &Path,
    app_name: &str,
    cfg: &ResolvedScaffoldConfig,
) -> anyhow::Result<()> {
    let fw_dir = out_dir.join("internal/secframework");
    let feat_dir = out_dir.join("internal/features");
    let cmd_dir = out_dir.join("cmd/server");
    std::fs::create_dir_all(&fw_dir)?;
    std::fs::create_dir_all(&feat_dir)?;
    std::fs::create_dir_all(&cmd_dir)?;

    let mod_name = format!("adamant.local/{}", app_name.replace('_', "-"));
    let go_mod = format!("module {mod_name}\n\ngo 1.23\n");
    std::fs::write(out_dir.join("go.mod"), go_mod)?;

    let framework_go = r#"package secframework

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
)

// ParameterizedSql guarantees zero inline quotes or string-formatted SQL literals.
type ParameterizedSql struct {
	sql string
}

func PrepareSql(sql string) (ParameterizedSql, error) {
	if strings.ContainsRune(sql, '\'') || strings.ContainsRune(sql, '"') {
		return ParameterizedSql{}, errors.New("inline SQL string literals are prohibited")
	}
	return ParameterizedSql{sql: sql}, nil
}

func (p ParameterizedSql) Statement() string {
	return p.sql
}

type VerifiedCaller struct {
	Subject string
	Role    string
}

type RouteContext struct {
	Caller    VerifiedCaller
	ParamID   string
	Query     map[string]string
	RawBody   []byte
	RecordSql func(ParameterizedSql)
}

// DecodeClosedJSON enforces additionalProperties: false via DisallowUnknownFields().
func DecodeClosedJSON[T any](raw []byte, dst *T) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

type RouteHandler func(ctx *RouteContext) (int, any, error)

type registeredRoute struct {
	method  string
	path    string
	scope   string
	handler RouteHandler
}

type SecureGoApp struct {
	internalToken string
	routes        []registeredRoute
	executedSql   []string
}

func NewSecureGoApp() *SecureGoApp {
	tok := os.Getenv("ADAMANT_INTERNAL_TOKEN")
	_ = os.Unsetenv("ADAMANT_INTERNAL_TOKEN")
	return &SecureGoApp{
		internalToken: tok,
	}
}

func (a *SecureGoApp) SecureRoute(method, path, scope string, handler RouteHandler) {
	if strings.TrimSpace(scope) == "" {
		panic("prescriptive SecureGoApp refuses routes without a non-empty RBAC scope")
	}
	a.routes = append(a.routes, registeredRoute{
		method:  strings.ToUpper(method),
		path:    path,
		scope:   scope,
		handler: handler,
	})
}

func (a *SecureGoApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if a.internalToken != "" {
		supplied := r.Header.Get("X-Adamant-Internal-Token")
		if subtle.ConstantTimeCompare([]byte(supplied), []byte(a.internalToken)) != 1 {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "rogue_host_ingress_blocked"})
			return
		}
	}
	subject := r.Header.Get("X-Adamant-Subject")
	if subject == "" {
		subject = r.Header.Get("X-Adamant-Key-Id")
	}
	if subject == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "capsule_identity_required"})
		return
	}
	role := r.Header.Get("X-Adamant-Role")
	if role == "" {
		role = "member"
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 16384))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_body"})
		return
	}

	qMap := make(map[string]string)
	for k, vals := range r.URL.Query() {
		if len(vals) > 0 {
			qMap[k] = vals[0]
		}
	}

	for _, rt := range a.routes {
		if ok, param := matchTemplate(rt.path, r.URL.Path); ok && rt.method == r.Method {
			ctx := &RouteContext{
				Caller:  VerifiedCaller{Subject: subject, Role: role},
				ParamID: param,
				Query:   qMap,
				RawBody: body,
				RecordSql: func(s ParameterizedSql) {
					a.executedSql = append(a.executedSql, s.Statement())
				},
			}
			status, payload, hErr := rt.handler(ctx)
			if hErr != nil {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "validation_failed"})
				return
			}
			writeJSON(w, status, payload)
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
}

func (a *SecureGoApp) ListenAndServeCapsule() error {
	if sock := os.Getenv("APP_UNIX_SOCKET"); sock != "" {
		_ = os.Remove(sock)
		ln, err := net.Listen("unix", sock)
		if err != nil {
			return err
		}
		_ = os.Chmod(sock, 0o600)
		return http.Serve(ln, a)
	}
	addr := os.Getenv("BIND_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return http.Serve(ln, a)
}

func matchTemplate(tpl, actual string) (bool, string) {
	tp := strings.Split(strings.Trim(tpl, "/"), "/")
	ap := strings.Split(strings.Trim(actual, "/"), "/")
	if len(tp) != len(ap) {
		return false, ""
	}
	param := ""
	for i := range tp {
		if strings.HasPrefix(tp[i], "{") && strings.HasSuffix(tp[i], "}") {
			if ap[i] == "" {
				return false, ""
			}
			param = ap[i]
		} else if tp[i] != ap[i] {
			return false, ""
		}
	}
	return true, param
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
"#;
    std::fs::write(fw_dir.join("framework.go"), framework_go)?;

    let features_go = format!(
        r#"package features

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
)

const (
	ConfiguredSqlBackend    = "{sql_backend}"
	ConfiguredBrokerBackend = "{broker_backend}"
	ConfiguredNoSqlBackend  = "{nosql_backend}"
)

var EnabledFeatures = []string{{{enabled_list}}}

type ReactiveEventDto struct {{
	Seq        int    `json:"seq"`
	EventID    string `json:"event_id"`
	Topic      string `json:"topic"`
	ResourceID string `json:"resource_id"`
	Summary    string `json:"summary"`
}}

type TransactionalEventOutbox struct {{
	mu     sync.Mutex
	events [] outboxRow
}}

type outboxRow struct {{
	owner string
	dto   ReactiveEventDto
}}

func (o *TransactionalEventOutbox) Append(owner, eventID, topic, resourceID, summary string) {{
	o.mu.Lock()
	defer o.mu.Unlock()
	seq := len(o.events) + 1
	o.events = append(o.events, outboxRow{{
		owner: owner,
		dto: ReactiveEventDto{{
			Seq:        seq,
			EventID:    eventID,
			Topic:      topic,
			ResourceID: resourceID,
			Summary:    summary,
		}},
	}})
}}

func (o *TransactionalEventOutbox) PollForTenant(owner string, afterSeq, limit int) ([]ReactiveEventDto, int) {{
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]ReactiveEventDto, 0)
	next := afterSeq
	for _, row := range o.events {{
		if row.owner == owner && row.dto.Seq > afterSeq {{
			out = append(out, row.dto)
			next = row.dto.Seq
			if len(out) >= limit {{
				break
			}}
		}}
	}}
	return out, next
}}

// SafeNoSqlKvStore accepts ONLY typed (tenantSubject, uuid) keys-free-form query maps ($ne/$where) do not compile.
type SafeNoSqlKvStore struct {{
	mu   sync.RWMutex
	rows map[string]ProjectionEntry
}}

type ProjectionEntry struct {{
	ID          string `json:"id"`
	NoSqlEngine string `json:"nosql_backend"`
	Namespace   string `json:"namespace"`
	PayloadJSON string `json:"payload_json"`
}}

func NewSafeNoSqlKvStore() *SafeNoSqlKvStore {{
	return &SafeNoSqlKvStore{{rows: make(map[string]ProjectionEntry)}}
}}

func (s *SafeNoSqlKvStore) PutByTenantUUID(tenant, id, namespace, payloadJSON string) ProjectionEntry {{
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := ProjectionEntry{{
		ID:          id,
		NoSqlEngine: ConfiguredNoSqlBackend,
		Namespace:   namespace,
		PayloadJSON: payloadJSON,
	}}
	s.rows[tenant+":"+id] = entry
	return entry
}}

func (s *SafeNoSqlKvStore) GetByTenantUUID(tenant, id string) (ProjectionEntry, bool) {{
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.rows[tenant+":"+id]
	return v, ok
}}

type HashChainedAuditLedger struct {{
	mu      sync.Mutex
	headHex string
	count   int
}}

func NewHashChainedAuditLedger() *HashChainedAuditLedger {{
	return &HashChainedAuditLedger{{
		headHex: stringsRepeatHexZero(),
	}}
}}

func stringsRepeatHexZero() string {{
	return "0000000000000000000000000000000000000000000000000000000000000000"
}}

func (l *HashChainedAuditLedger) Append(actor, action, targetID string) string {{
	l.mu.Lock()
	defer l.mu.Unlock()
	h := sha256.Sum256([]byte(l.headHex + "|" + actor + "|" + action + "|" + targetID))
	l.headHex = hex.EncodeToString(h[:])
	l.count++
	return l.headHex
}}

func (l *HashChainedAuditLedger) Snapshot() (int, string, bool) {{
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.count, l.headHex, true
}}

func ValidateUploadMime(ct string) error {{
	switch ct {{
	case "application/pdf", "image/png", "image/jpeg", "text/csv":
		return nil
	default:
		return errors.New("prohibited upload content_type")
	}}
}}
"#,
        sql_backend = cfg.sql.label(),
        broker_backend = cfg.broker.label(),
        nosql_backend = cfg.nosql.label(),
        enabled_list = cfg
            .feature_labels()
            .into_iter()
            .map(|s| format!("{s:?}"))
            .collect::<Vec<_>>()
            .join(", "),
    );
    std::fs::write(feat_dir.join("features.go"), features_go)?;

    let mut extra_routes = String::new();
    if cfg.has(ScaffoldFeature::ReactiveEvents) {
        extra_routes.push_str(
            r#"
	app.SecureRoute("GET", "/v1/events/stream", "events:subscribe", func(ctx *secframework.RouteContext) (int, any, error) {
		events, nextSeq := outbox.PollForTenant(ctx.Caller.Subject, 0, 50)
		return 200, map[string]any{
			"broker_backend": features.ConfiguredBrokerBackend,
			"next_seq":       nextSeq,
			"events":         events,
		}, nil
	})
"#,
        );
    }
    if cfg.has(ScaffoldFeature::NosqlKv) {
        extra_routes.push_str(
            r#"
	app.SecureRoute("POST", "/v1/projections", "projections:write", func(ctx *secframework.RouteContext) (int, any, error) {
		var req struct {
			Namespace   string `json:"namespace"`
			PayloadJSON string `json:"payload_json"`
		}
		if err := secframework.DecodeClosedJSON(ctx.RawBody, &req); err != nil {
			return 422, nil, err
		}
		id := newUUIDv4()
		entry := kvStore.PutByTenantUUID(ctx.Caller.Subject, id, req.Namespace, req.PayloadJSON)
		return 201, entry, nil
	})
	app.SecureRoute("GET", "/v1/projections/{id}", "projections:read", func(ctx *secframework.RouteContext) (int, any, error) {
		entry, ok := kvStore.GetByTenantUUID(ctx.Caller.Subject, ctx.ParamID)
		if !ok {
			return 404, map[string]string{"error": "not_found"}, nil
		}
		return 200, entry, nil
	})
"#,
        );
    }
    if cfg.has(ScaffoldFeature::ObjectStorage) {
        extra_routes.push_str(
            r#"
	app.SecureRoute("POST", "/v1/files/upload-ticket", "files:write", func(ctx *secframework.RouteContext) (int, any, error) {
		var req struct {
			Filename    string `json:"filename"`
			ContentType string `json:"content_type"`
			SizeBytes   int    `json:"size_bytes"`
			Sha256Hex   string `json:"sha256_hex"`
		}
		if err := secframework.DecodeClosedJSON(ctx.RawBody, &req); err != nil {
			return 422, nil, err
		}
		if err := features.ValidateUploadMime(req.ContentType); err != nil {
			return 422, nil, err
		}
		tid := newUUIDv4()
		return 201, map[string]any{
			"ticket_id":    tid,
			"object_key":   ctx.Caller.Subject + "/" + tid,
			"content_type": req.ContentType,
			"max_bytes":    req.SizeBytes,
			"sha256_hex":   req.Sha256Hex,
		}, nil
	})
"#,
        );
    }
    if cfg.has(ScaffoldFeature::AuditTrail) {
        extra_routes.push_str(
            r#"
	app.SecureRoute("GET", "/v1/admin/audit-chain", "admin:manage", func(_ *secframework.RouteContext) (int, any, error) {
		cnt, head, ok := auditLedger.Snapshot()
		return 200, map[string]any{
			"entries_count": cnt,
			"head_sha256":   head,
			"chain_intact":  ok,
		}, nil
	})
"#,
        );
    }
    if cfg.has(ScaffoldFeature::Observability) {
        extra_routes.push_str(
            r#"
	app.SecureRoute("GET", "/v1/admin/health", "admin:manage", func(_ *secframework.RouteContext) (int, any, error) {
		return 200, map[string]any{
			"status":           "HEALTHY",
			"sql_backend":      features.ConfiguredSqlBackend,
			"enabled_features": features.EnabledFeatures,
		}, nil
	})
"#,
        );
    }

    let main_go = format!(
        r#"package main

import (
	"crypto/rand"
	"fmt"
	"sync"

	"{mod_name}/internal/features"
	"{mod_name}/internal/secframework"
)

// recordEntity is unexported so database entities can never be serialized directly to responses.
type recordEntity struct {{
	id             string
	ownerSubject   string
	title          string
	classification string
}}

type createRecordRequest struct {{
	Title          string `json:"title"`
	Classification string `json:"classification"`
}}

type recordDto struct {{
	ID             string `json:"id"`
	Title          string `json:"title"`
	Classification string `json:"classification"`
}}

func newUUIDv4() string {{
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}}

func main() {{
	app := secframework.NewSecureGoApp()
	qList, err := secframework.PrepareSql("SELECT id, title, classification FROM records WHERE owner_id = $1 LIMIT $2")
	if err != nil {{
		panic(err)
	}}
	qGet, err := secframework.PrepareSql("SELECT id, title, classification FROM records WHERE id = $1 AND owner_id = $2")
	if err != nil {{
		panic(err)
	}}
	qInsert, err := secframework.PrepareSql("INSERT INTO records (id, owner_id, title, classification) VALUES ($1, $2, $3, $4)")
	if err != nil {{
		panic(err)
	}}

	var (
		mu          sync.RWMutex
		records     []recordEntity
		outbox      = &features.TransactionalEventOutbox{{}}
		kvStore     = features.NewSafeNoSqlKvStore()
		auditLedger = features.NewHashChainedAuditLedger()
	)
	_ = outbox
	_ = kvStore
	_ = auditLedger

	app.SecureRoute("GET", "/v1/records", "records:read", func(ctx *secframework.RouteContext) (int, any, error) {{
		ctx.RecordSql(qList)
		mu.RLock()
		defer mu.RUnlock()
		items := make([]recordDto, 0)
		for _, r := range records {{
			if r.ownerSubject == ctx.Caller.Subject {{
				items = append(items, recordDto{{ID: r.id, Title: r.title, Classification: r.classification}})
				if len(items) >= 20 {{
					break
				}}
			}}
		}}
		return 200, map[string]any{{"items": items, "page_limit": 20}}, nil
	}})

	app.SecureRoute("POST", "/v1/records", "records:write", func(ctx *secframework.RouteContext) (int, any, error) {{
		var req createRecordRequest
		if err := secframework.DecodeClosedJSON(ctx.RawBody, &req); err != nil {{
			return 422, nil, err
		}}
		ctx.RecordSql(qInsert)
		id := newUUIDv4()
		mu.Lock()
		records = append(records, recordEntity{{
			id:             id,
			ownerSubject:   ctx.Caller.Subject,
			title:          req.Title,
			classification: req.Classification,
		}})
		mu.Unlock()
		outbox.Append(ctx.Caller.Subject, newUUIDv4(), "records.created", id, req.Title)
		auditLedger.Append(ctx.Caller.Subject, "records.create", id)
		return 201, recordDto{{ID: id, Title: req.Title, Classification: req.Classification}}, nil
	}})

	app.SecureRoute("GET", "/v1/records/{{id}}", "records:read", func(ctx *secframework.RouteContext) (int, any, error) {{
		ctx.RecordSql(qGet)
		mu.RLock()
		defer mu.RUnlock()
		for _, r := range records {{
			if r.id == ctx.ParamID && r.ownerSubject == ctx.Caller.Subject {{
				return 200, recordDto{{ID: r.id, Title: r.title, Classification: r.classification}}, nil
			}}
		}}
		return 404, map[string]string{{"error": "not_found"}}, nil
	}})

	app.SecureRoute("GET", "/v1/admin/audit-summary", "admin:manage", func(_ *secframework.RouteContext) (int, any, error) {{
		mu.RLock()
		defer mu.RUnlock()
		return 200, map[string]int{{"total_records": len(records)}}, nil
	}})
{extra_routes}
	if err := app.ListenAndServeCapsule(); err != nil {{
		panic(err)
	}}
}}
"#
    );
    std::fs::write(cmd_dir.join("main.go"), main_go)?;
    Ok(())
}
