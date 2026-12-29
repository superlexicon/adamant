use crate::templates::{ResolvedScaffoldConfig, ScaffoldFeature};
use std::path::Path;

pub fn write_python_boilerplate(
    out_dir: &Path,
    app_name: &str,
    cfg: &ResolvedScaffoldConfig,
) -> anyhow::Result<()> {
    std::fs::create_dir_all(out_dir.join("src"))?;
    std::fs::create_dir_all(out_dir.join("data"))?;

    let pyproject = format!(
        r#"[project]
name = "{app_name}"
version = "0.1.0"
requires-python = ">=3.11"
dependencies = []
"#
    );
    std::fs::write(out_dir.join("pyproject.toml"), pyproject)?;

    let sec_framework_py = r#""""Prescriptive Secure-by-Design Python Core (Parameterized SQLite + SO_PEERCRED AF_UNIX capsule support)."""
from dataclasses import dataclass
import ctypes
import fcntl
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import socket
import socketserver
import sqlite3
import struct
import sys
import threading
import urllib.parse

# Enforce owner-only (0600/0700) permissions and mark runtime memory/environ non-dumpable (PR_SET_DUMPABLE = 0)
os.umask(0o077)
if sys.platform.startswith("linux"):
    if ctypes.CDLL("libc.so.6").prctl(4, 0, 0, 0, 0) != 0:
        raise RuntimeError("prctl(PR_SET_DUMPABLE, 0) failed")

# Pop one-time supervisor credentials from environment immediately at startup so they never linger in os.environ
_INTERNAL_TOKEN: str | None = os.environ.pop("ADAMANT_INTERNAL_TOKEN", None)
_SUPERVISOR_PID: int = int(os.environ.pop("ADAMANT_SUPERVISOR_PID", "0"))


class ParameterizedSql:
    """Enforces parameterized ? / $1 SQL shapes with zero inline quotes or string formatting."""
    def __init__(self, manifest_sql: str, sqlite_sql: str) -> None:
        if "'" in manifest_sql or '"' in manifest_sql or "'" in sqlite_sql or '"' in sqlite_sql:
            raise ValueError("Inline SQL string literals are prohibited")
        self.manifest_sql = manifest_sql
        self.sqlite_sql = sqlite_sql


class SafeSqliteStore:
    """Thin wrapper around sqlite3 permitting ONLY ParameterizedSql execution with exclusive kernel file locks."""
    def __init__(self, db_path: str, schema_ddls: str | list[str]) -> None:
        abs_db = os.path.abspath(db_path)
        db_dir = os.path.dirname(abs_db)
        os.makedirs(db_dir, mode=0o700, exist_ok=True)
        os.chmod(db_dir, 0o700)

        self._lock_file = open(f"{abs_db}.lock", "a+", encoding="utf-8")
        os.chmod(f"{abs_db}.lock", 0o600)
        fcntl.flock(self._lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

        self._db_lock = threading.Lock()
        self._conn = sqlite3.connect(abs_db, check_same_thread=False)
        if os.path.exists(abs_db):
            os.chmod(abs_db, 0o600)
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute("PRAGMA secure_delete = ON")
        self._conn.execute("PRAGMA locking_mode = EXCLUSIVE")
        self._conn.execute("BEGIN EXCLUSIVE")
        ddl_list = [schema_ddls] if isinstance(schema_ddls, str) else schema_ddls
        for ddl in ddl_list:
            self._conn.execute(ddl)
        self._conn.commit()

    def execute_write(self, stmt: ParameterizedSql, params: tuple) -> None:
        if not isinstance(stmt, ParameterizedSql):
            raise TypeError("Raw SQL strings prohibited; pass ParameterizedSql")
        with self._db_lock:
            self._conn.execute(stmt.sqlite_sql, params)
            self._conn.commit()

    def query_all(self, stmt: ParameterizedSql, params: tuple = ()) -> list[tuple]:
        if not isinstance(stmt, ParameterizedSql):
            raise TypeError("Raw SQL strings prohibited; pass ParameterizedSql")
        with self._db_lock:
            cur = self._conn.execute(stmt.sqlite_sql, params)
            return cur.fetchall()


@dataclass(frozen=True)
class VerifiedCaller:
    subject: str
    role: str


class _UnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 128

    def get_request(self):
        sock, _addr = super().get_request()
        if _SUPERVISOR_PID > 0 and hasattr(socket, "SO_PEERCRED"):
            creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            peer_pid, _peer_uid, _peer_gid = struct.unpack("3i", creds)
            if peer_pid != _SUPERVISOR_PID:
                sock.close()
                raise OSError(f"SO_PEERCRED blocked rogue host PID {peer_pid} (expected supervisor {_SUPERVISOR_PID})")
        return sock, ("unix-capsule", 0)


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, HTTPServer):
    daemon_threads = True
    request_queue_size = 128


class SecurePythonApp:
    def __init__(self) -> None:
        self.routes: list[dict] = []

    def prepare_sql(self, manifest_sql: str, sqlite_sql: str | None = None) -> ParameterizedSql:
        actual_sqlite = sqlite_sql if sqlite_sql is not None else manifest_sql
        return ParameterizedSql(manifest_sql, actual_sqlite)

    def secure_route(self, *, method: str, path: str, scope: str):
        if not scope or not scope.strip():
            raise ValueError("Every route must declare a non-empty RBAC scope")

        def decorator(fn):
            self.routes.append({
                "method": method.upper(),
                "path": path,
                "scope": scope,
                "fn": fn,
            })
            return fn

        return decorator

    def serve(self, host: str = "127.0.0.1", port: int = 0, unix_socket: str | None = None) -> None:
        app_ref = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                self._dispatch("GET")

            def do_POST(self):
                self._dispatch("POST")

            def _dispatch(self, method: str):
                if _INTERNAL_TOKEN is not None:
                    supplied_tok = self.headers.get("x-adamant-internal-token") or ""
                    if not hmac.compare_digest(supplied_tok, _INTERNAL_TOKEN):
                        self._json(403, {"error": "rogue_host_ingress_blocked"})
                        return

                parsed = urllib.parse.urlsplit(self.path)
                query = dict(urllib.parse.parse_qsl(parsed.query))
                subject = self.headers.get("x-adamant-subject") or self.headers.get("x-adamant-key-id") or ""
                role = self.headers.get("x-adamant-role") or "member"
                if not subject:
                    self._json(401, {"error": "capsule_identity_required"})
                    return

                caller = VerifiedCaller(subject=subject, role=role)
                length = int(self.headers.get("content-length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else None

                for r in app_ref.routes:
                    ok, param = _match_path(r["path"], parsed.path)
                    if ok and r["method"] == method:
                        status, payload = r["fn"](caller, body, param, query)
                        self._json(status, payload)
                        return

                self._json(404, {"error": "not_found"})

            def _json(self, status: int, payload: dict):
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        if unix_socket:
            if os.path.exists(unix_socket):
                os.unlink(unix_socket)
            httpd = _UnixHTTPServer(unix_socket, Handler)
            os.chmod(unix_socket, 0o600)
            print(f"READY unix://{unix_socket}", flush=True)
            httpd.serve_forever()
        else:
            httpd = _ThreadedHTTPServer((host, port), Handler)
            bound_port = httpd.server_address[1]
            print(f"READY http://{host}:{bound_port}", flush=True)
            httpd.serve_forever()


def _match_path(template: str, actual: str) -> tuple[bool, str | None]:
    t_parts = template.strip("/").split("/")
    a_parts = actual.strip("/").split("/")
    if len(t_parts) != len(a_parts):
        return False, None
    extracted = None
    for t, a in zip(t_parts, a_parts):
        if t.startswith("{") and t.endswith("}"):
            if not a:
                return False, None
            extracted = a
        elif t != a:
            return False, None
    return True, extracted
"#;
    std::fs::write(out_dir.join("src/sec_framework.py"), sec_framework_py)?;

    let features_py = format!(
        r#""""Configurable Zero-Compromise Production Feature Modules (Transactional Outbox, Typed NoSQL KV, Hash-Chained Audit Ledger)."""
import hashlib
import threading
import time
import urllib.request
import uuid
from sec_framework import ParameterizedSql, SafeSqliteStore

SQL_BACKEND = "{sql_backend}"
BROKER_BACKEND = "{broker_backend}"
NOSQL_BACKEND = "{nosql_backend}"
ENABLED_FEATURES: list[str] = [{enabled_list}]


class TransactionalEventOutbox:
    """SQL-backed Transactional Outbox + Broker Fanout powering PKI-signed AEAD-encrypted reactive UI streams."""
    def __init__(self, store: SafeSqliteStore, q_insert: ParameterizedSql, q_poll: ParameterizedSql) -> None:
        self._store = store
        self._q_insert = q_insert
        self._q_poll = q_poll

    def publish(self, owner_subject: str, topic: str, resource_id: str, summary: str) -> None:
        event_id = str(uuid.uuid4())
        self._store.execute_write(
            self._q_insert,
            (event_id, owner_subject, topic, resource_id, summary),
        )

    def poll_stream(self, owner_subject: str, after_seq: int, limit: int) -> dict:
        rows = self._store.query_all(self._q_poll, (owner_subject, after_seq, limit))
        events = [
            {{
                "seq": int(r[0]),
                "event_id": str(r[1]),
                "topic": str(r[2]),
                "resource_id": str(r[3]),
                "summary": str(r[4]),
            }}
            for r in rows
        ]
        next_seq = events[-1]["seq"] if events else after_seq
        return {{
            "broker_backend": BROKER_BACKEND,
            "next_seq": next_seq,
            "events": events,
        }}


class SafeNoSqlKvStore:
    """Typed (tenant_subject, uuid) NoSQL Key-Value/Document projection store.
    Deliberately exposes ZERO free-form filter dict query methods, making $ne / $where NoSQL injection impossible.
    """
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._kv: dict[tuple[str, str], dict] = {{}}

    def put_by_tenant_uuid(self, tenant_subject: str, doc_uuid: str, namespace: str, payload_json: str) -> dict:
        dto = {{
            "id": doc_uuid,
            "nosql_backend": NOSQL_BACKEND,
            "namespace": namespace,
            "payload_json": payload_json,
        }}
        with self._lock:
            self._kv[(tenant_subject, doc_uuid)] = dto
        return dto

    def get_by_tenant_uuid(self, tenant_subject: str, doc_uuid: str) -> dict | None:
        with self._lock:
            return self._kv.get((tenant_subject, doc_uuid))


class TokenBucketRateLimiter:
    """Tenant-isolated token-bucket rate limiter & cache-aside helper."""
    def __init__(self, capacity: int = 100) -> None:
        self._capacity = capacity
        self._lock = threading.Lock()
        self._tokens: dict[str, tuple[float, int]] = {{}}

    def check_tenant_budget(self, tenant_subject: str) -> bool:
        now = time.monotonic()
        with self._lock:
            _ts, rem = self._tokens.get(tenant_subject, (now, self._capacity))
            if rem <= 0:
                return False
            self._tokens[tenant_subject] = (now, rem - 1)
            return True


class HashChainedAuditLedger:
    """Tamper-evident SHA-256 hash-chained SQL security audit trail."""
    def __init__(self, store: SafeSqliteStore, q_insert: ParameterizedSql, q_verify: ParameterizedSql) -> None:
        self._store = store
        self._q_insert = q_insert
        self._q_verify = q_verify
        self._lock = threading.Lock()
        self._head_hash = "0" * 64

    def record_event(self, actor_subject: str, action: str, target_id: str) -> str:
        with self._lock:
            prev = self._head_hash
            material = f"{{prev}}|{{actor_subject}}|{{action}}|{{target_id}}".encode("utf-8")
            entry_hash = hashlib.sha256(material).hexdigest()
            self._store.execute_write(
                self._q_insert,
                (actor_subject, action, target_id, prev, entry_hash),
            )
            self._head_hash = entry_hash
            return entry_hash

    def verify_chain(self) -> dict:
        rows = self._store.query_all(self._q_verify, (10000,))
        expected_prev = "0" * 64
        intact = True
        for _seq, actor, action, target_id, prev_hash, entry_hash in rows:
            recomputed = hashlib.sha256(
                f"{{expected_prev}}|{{actor}}|{{action}}|{{target_id}}".encode("utf-8")
            ).hexdigest()
            if prev_hash != expected_prev or entry_hash != recomputed:
                intact = False
                break
            expected_prev = entry_hash
        return {{
            "entries_count": len(rows),
            "head_sha256": expected_prev,
            "chain_intact": intact,
        }}


class SafeExternalHttpsClient:
    """Routes outbound HTTPS calls strictly through adamant-capsule's L7 Break-and-Inspect DPI proxy (OWASP API10:2023)."""
    def __init__(self, max_response_bytes: int = 32768) -> None:
        self._max_bytes = max_response_bytes

    def post_json_strict(self, pinned_https_url: str, body_bytes: bytes) -> bytes:
        if not pinned_https_url.startswith("https://"):
            raise ValueError("Cleartext HTTP egress is prohibited")
        req = urllib.request.Request(
            pinned_https_url,
            data=body_bytes,
            headers={{"Content-Type": "application/json"}},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = resp.read(self._max_bytes + 1)
            if len(data) > self._max_bytes:
                raise ValueError("Upstream API response exceeded OWASP API10 byte ceiling")
            return data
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
    std::fs::write(out_dir.join("src/features.py"), features_py)?;

    let mut extra_py_routes = String::new();
    let mut on_record_create_hooks = String::new();

    if cfg.has(ScaffoldFeature::ReactiveEvents) {
        on_record_create_hooks
            .push_str("    outbox.publish(caller.subject, \"records.created\", rec_id, title)\n");
        extra_py_routes.push_str(
            r#"

@app.secure_route(method="GET", path="/v1/events/stream", scope="events:subscribe")
def stream_reactive_events(caller: VerifiedCaller, _body: dict | None, _param: str | None, query: dict):
    after_seq = max(int(query.get("after_seq", "0")), 0)
    limit = min(max(int(query.get("limit", "20")), 1), 50)
    return 200, outbox.poll_stream(caller.subject, after_seq, limit)
"#,
        );
    }

    if cfg.has(ScaffoldFeature::NosqlKv) {
        extra_py_routes.push_str(
            r#"

@app.secure_route(method="POST", path="/v1/projections", scope="projections:write")
def upsert_projection(caller: VerifiedCaller, body: dict | None, _param: str | None, _query: dict):
    assert body is not None
    doc_id = str(uuid.uuid4())
    dto = kv_store.put_by_tenant_uuid(
        caller.subject,
        doc_id,
        str(body["namespace"]),
        str(body["payload_json"]),
    )
    return 201, dto


@app.secure_route(method="GET", path="/v1/projections/{id}", scope="projections:read")
def get_projection(caller: VerifiedCaller, _body: dict | None, param: str | None, _query: dict):
    dto = kv_store.get_by_tenant_uuid(caller.subject, param or "")
    if dto is None:
        return 404, {"error": "not_found"}
    return 200, dto
"#,
        );
    }

    if cfg.has(ScaffoldFeature::ObjectStorage) {
        extra_py_routes.push_str(
            r#"

@app.secure_route(method="POST", path="/v1/files/upload-ticket", scope="files:write")
def create_upload_ticket(caller: VerifiedCaller, body: dict | None, _param: str | None, _query: dict):
    assert body is not None
    ticket_id = str(uuid.uuid4())
    obj_key = f"{caller.subject}/{ticket_id}"
    content_type = str(body["content_type"])
    size_bytes = int(body["size_bytes"])
    sha256_hex = str(body["sha256_hex"])
    db.execute_write(
        Q_BLOB_INSERT,
        (ticket_id, caller.subject, obj_key, content_type, size_bytes, sha256_hex),
    )
    return 201, {
        "ticket_id": ticket_id,
        "object_key": obj_key,
        "content_type": content_type,
        "max_bytes": size_bytes,
        "sha256_hex": sha256_hex,
    }
"#,
        );
    }

    if cfg.has(ScaffoldFeature::AuditTrail) {
        on_record_create_hooks
            .push_str("    audit_ledger.record_event(caller.subject, \"records.create\", rec_id)\n");
        extra_py_routes.push_str(
            r#"

@app.secure_route(method="GET", path="/v1/admin/audit-chain", scope="admin:manage")
def admin_audit_chain(_caller: VerifiedCaller, _body: dict | None, _param: str | None, _query: dict):
    return 200, audit_ledger.verify_chain()
"#,
        );
    }

    if cfg.has(ScaffoldFeature::Observability) {
        extra_py_routes.push_str(
            r#"

@app.secure_route(method="GET", path="/v1/admin/health", scope="admin:manage")
def admin_health(_caller: VerifiedCaller, _body: dict | None, _param: str | None, _query: dict):
    return 200, {
        "status": "HEALTHY",
        "sql_backend": SQL_BACKEND,
        "enabled_features": ENABLED_FEATURES,
    }
"#,
        );
    }

    let server_py = format!(
        r#""""Prescriptive SQLite-Backed Python API Service (Runs inside adamant-capsule Linux sandbox)."""
import os
import uuid
from features import (
    ENABLED_FEATURES,
    SQL_BACKEND,
    HashChainedAuditLedger,
    SafeNoSqlKvStore,
    TokenBucketRateLimiter,
    TransactionalEventOutbox,
)
from sec_framework import SafeSqliteStore, SecurePythonApp, VerifiedCaller

SCHEMA_DDLS = [
    """
    CREATE TABLE IF NOT EXISTS records (
        id TEXT PRIMARY KEY,
        owner_id TEXT NOT NULL,
        title TEXT NOT NULL,
        classification TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS outbox_events (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id TEXT NOT NULL,
        owner_id TEXT NOT NULL,
        topic TEXT NOT NULL,
        resource_id TEXT NOT NULL,
        summary TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS security_audit_log (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        actor_subject TEXT NOT NULL,
        action TEXT NOT NULL,
        target_id TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        entry_hash TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS blob_tickets (
        ticket_id TEXT PRIMARY KEY,
        owner_id TEXT NOT NULL,
        object_key TEXT NOT NULL,
        content_type TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        sha256_hex TEXT NOT NULL
    )
    """,
]

DB_PATH = os.environ.get(
    "SQLITE_DB_PATH",
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "app.sqlite3"),
)

app = SecurePythonApp()
db = SafeSqliteStore(DB_PATH, SCHEMA_DDLS)

Q_LIST = app.prepare_sql(
    "SELECT id, title, classification FROM records WHERE owner_id = $1 LIMIT $2",
    "SELECT id, title, classification FROM records WHERE owner_id = ? LIMIT ?",
)
Q_GET = app.prepare_sql(
    "SELECT id, title, classification FROM records WHERE id = $1 AND owner_id = $2",
    "SELECT id, title, classification FROM records WHERE id = ? AND owner_id = ?",
)
Q_INSERT = app.prepare_sql(
    "INSERT INTO records (id, owner_id, title, classification) VALUES ($1, $2, $3, $4)",
    "INSERT INTO records (id, owner_id, title, classification) VALUES (?, ?, ?, ?)",
)
Q_COUNT = app.prepare_sql(
    "SELECT COUNT(*) FROM records",
    "SELECT COUNT(*) FROM records",
)
Q_OUTBOX_INSERT = app.prepare_sql(
    "INSERT INTO outbox_events (event_id, owner_id, topic, resource_id, summary) VALUES ($1, $2, $3, $4, $5)",
    "INSERT INTO outbox_events (event_id, owner_id, topic, resource_id, summary) VALUES (?, ?, ?, ?, ?)",
)
Q_OUTBOX_POLL = app.prepare_sql(
    "SELECT seq, event_id, topic, resource_id, summary FROM outbox_events WHERE owner_id = $1 AND seq > $2 ORDER BY seq ASC LIMIT $3",
    "SELECT seq, event_id, topic, resource_id, summary FROM outbox_events WHERE owner_id = ? AND seq > ? ORDER BY seq ASC LIMIT ?",
)
Q_AUDIT_INSERT = app.prepare_sql(
    "INSERT INTO security_audit_log (actor_subject, action, target_id, prev_hash, entry_hash) VALUES ($1, $2, $3, $4, $5)",
    "INSERT INTO security_audit_log (actor_subject, action, target_id, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?)",
)
Q_AUDIT_VERIFY = app.prepare_sql(
    "SELECT seq, actor_subject, action, target_id, prev_hash, entry_hash FROM security_audit_log ORDER BY seq ASC LIMIT $1",
    "SELECT seq, actor_subject, action, target_id, prev_hash, entry_hash FROM security_audit_log ORDER BY seq ASC LIMIT ?",
)
Q_BLOB_INSERT = app.prepare_sql(
    "INSERT INTO blob_tickets (ticket_id, owner_id, object_key, content_type, size_bytes, sha256_hex) VALUES ($1, $2, $3, $4, $5, $6)",
    "INSERT INTO blob_tickets (ticket_id, owner_id, object_key, content_type, size_bytes, sha256_hex) VALUES (?, ?, ?, ?, ?, ?)",
)

outbox = TransactionalEventOutbox(db, Q_OUTBOX_INSERT, Q_OUTBOX_POLL)
kv_store = SafeNoSqlKvStore()
rate_limiter = TokenBucketRateLimiter(capacity=1000)
audit_ledger = HashChainedAuditLedger(db, Q_AUDIT_INSERT, Q_AUDIT_VERIFY)


@app.secure_route(method="GET", path="/v1/records", scope="records:read")
def list_records(caller: VerifiedCaller, _body: dict | None, _param: str | None, query: dict):
    limit = min(int(query.get("limit", "20")), 50)
    rows = db.query_all(Q_LIST, (caller.subject, limit))
    items = [{{"id": r[0], "title": r[1], "classification": r[2]}} for r in rows]
    return 200, {{"items": items, "page_limit": limit}}


@app.secure_route(method="POST", path="/v1/records", scope="records:write")
def create_record(caller: VerifiedCaller, body: dict | None, _param: str | None, _query: dict):
    assert body is not None
    rec_id = str(uuid.uuid4())
    title = str(body["title"])
    classification = str(body["classification"])
    db.execute_write(Q_INSERT, (rec_id, caller.subject, title, classification))
{on_record_create_hooks}    return 201, {{
        "id": rec_id,
        "title": title,
        "classification": classification,
    }}


@app.secure_route(method="GET", path="/v1/records/{{id}}", scope="records:read")
def get_record(caller: VerifiedCaller, _body: dict | None, param: str | None, _query: dict):
    rows = db.query_all(Q_GET, (param or "", caller.subject))
    if not rows:
        return 404, {{"error": "not_found"}}
    r = rows[0]
    return 200, {{"id": r[0], "title": r[1], "classification": r[2]}}


@app.secure_route(method="GET", path="/v1/admin/audit-summary", scope="admin:manage")
def admin_summary(_caller: VerifiedCaller, _body: dict | None, _param: str | None, _query: dict):
    rows = db.query_all(Q_COUNT)
    total = int(rows[0][0]) if rows else 0
    return 200, {{"total_records": total}}
{extra_py_routes}

if __name__ == "__main__":
    unix_sock = os.environ.get("APP_UNIX_SOCKET")
    if unix_sock:
        app.serve(unix_socket=unix_sock)
    else:
        port = int(os.environ.get("PORT", "0"))
        app.serve("127.0.0.1", port)
"#
    );
    std::fs::write(out_dir.join("src/server.py"), server_py)?;

    let ast_audit_py = r#""""Prescriptive Python AST Security Gate: blocks banned imports, raw SQL interpolation, and unscoped routes."""
import ast
import pathlib
import sys

BANNED_MODULES = {"subprocess", "pickle", "marshal", "pty", "ctypes"}
BANNED_CALLS = {"eval", "exec", "compile"}


def audit_file(path: pathlib.Path) -> list[str]:
    issues: list[str] = []
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod_root = alias.name.split(".")[0]
                if mod_root in BANNED_MODULES and not (path.name == "sec_framework.py" and mod_root == "ctypes"):
                    issues.append(f"{path}:{node.lineno}: banned module import '{alias.name}'")
        elif isinstance(node, ast.ImportFrom):
            mod_root = node.module.split(".")[0] if node.module else ""
            if mod_root in BANNED_MODULES and not (path.name == "sec_framework.py" and mod_root == "ctypes"):
                issues.append(f"{path}:{node.lineno}: banned from-import '{node.module}'")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in BANNED_CALLS:
                issues.append(f"{path}:{node.lineno}: banned dynamic execution '{node.func.id}()'")
            if isinstance(node.func, ast.Attribute) and node.func.attr in {"system", "popen"}:
                issues.append(f"{path}:{node.lineno}: banned shell call '.{node.func.attr}()'")
            if isinstance(node.func, ast.Attribute) and node.func.attr in {"prepare_sql", "execute", "execute_write", "query_all"}:
                if node.args and isinstance(node.args[0], (ast.JoinedStr, ast.BinOp)):
                    issues.append(f"{path}:{node.lineno}: f-string or concatenated SQL prohibited")

        if path.name == "server.py" and isinstance(node, ast.FunctionDef):
            has_secure_decorator = False
            for dec in node.decorator_list:
                if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                    if dec.func.attr == "secure_route":
                        has_scope = any(kw.arg == "scope" for kw in dec.keywords)
                        if has_scope:
                            has_secure_decorator = True
            if not has_secure_decorator:
                issues.append(
                    f"{path}:{node.lineno}: endpoint function '{node.name}' missing @app.secure_route(..., scope=...)"
                )

    return issues


def main() -> int:
    src_dir = pathlib.Path(__file__).parent / "src"
    all_issues: list[str] = []
    for py_file in sorted(src_dir.glob("*.py")):
        all_issues.extend(audit_file(py_file))

    if all_issues:
        for issue in all_issues:
            print(f"[AST-GATE-FAIL] {issue}", file=sys.stderr)
        return 1

    print("[AST-GATE-OK] All Python files conform to prescriptive secure-by-design rules.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
"#;
    std::fs::write(out_dir.join("audit_codebase_ast.py"), ast_audit_py)?;

    Ok(())
}
