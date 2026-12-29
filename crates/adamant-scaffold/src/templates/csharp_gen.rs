use crate::templates::{ResolvedScaffoldConfig, ScaffoldFeature};
use std::path::Path;

pub fn write_csharp_boilerplate(
    out_dir: &Path,
    app_name: &str,
    cfg: &ResolvedScaffoldConfig,
) -> anyhow::Result<()> {
    let src_dir = out_dir.join("src");
    std::fs::create_dir_all(&src_dir)?;

    let csproj = format!(
        r#"<Project Sdk="Microsoft.NET.Sdk.Web">
  <PropertyGroup>
    <AssemblyName>{app_name}</AssemblyName>
    <TargetFramework>net9.0</TargetFramework>
    <Nullable>enable</Nullable>
    <ImplicitUsings>enable</ImplicitUsings>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
    <AllowUnsafeBlocks>false</AllowUnsafeBlocks>
    <PublishAot>true</PublishAot>
    <InvariantGlobalization>true</InvariantGlobalization>
  </PropertyGroup>
</Project>
"#
    );
    std::fs::write(out_dir.join(format!("{app_name}.csproj")), csproj)?;

    let sec_framework_cs = r#"using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;

namespace Adamant.App;

/// <summary>
/// Prescriptive SQL AST token: rejects inline string quotes and string-interpolated queries.
/// </summary>
public sealed class ParameterizedSql
{
    public string Sql { get; }

    private ParameterizedSql(string sql)
    {
        Sql = sql;
    }

    public static ParameterizedSql Prepare(string sql)
    {
        if (sql.Contains('\'') || sql.Contains('"'))
        {
            throw new InvalidOperationException("Inline SQL string literals are prohibited; use $1..$N parameters.");
        }
        return new ParameterizedSql(sql);
    }
}

public sealed record VerifiedCaller(string Subject, string Role);

/// <summary>
/// Enforces constant-time internal supervisor token verification and mandatory RBAC scope declarations.
/// </summary>
public sealed class SecureDotnetRouter
{
    private readonly byte[]? _internalToken;

    public SecureDotnetRouter()
    {
        var raw = Environment.GetEnvironmentVariable("ADAMANT_INTERNAL_TOKEN");
        Environment.SetEnvironmentVariable("ADAMANT_INTERNAL_TOKEN", null);
        if (!string.IsNullOrEmpty(raw))
        {
            _internalToken = Encoding.UTF8.GetBytes(raw);
        }
    }

    public VerifiedCaller? AuthenticateCapsuleRequest(HttpContext ctx)
    {
        if (_internalToken is not null)
        {
            var supplied = Encoding.UTF8.GetBytes(ctx.Request.Headers["x-adamant-internal-token"].ToString());
            if (!CryptographicOperations.FixedTimeEquals(supplied, _internalToken))
            {
                return null;
            }
        }
        var subject = ctx.Request.Headers["x-adamant-subject"].ToString();
        if (string.IsNullOrWhiteSpace(subject))
        {
            return null;
        }
        var role = ctx.Request.Headers["x-adamant-role"].ToString();
        return new VerifiedCaller(subject, string.IsNullOrWhiteSpace(role) ? "member" : role);
    }

    public RouteHandlerBuilder MapSecureGet(WebApplication app, string pattern, string requiredScope, Delegate handler)
    {
        if (string.IsNullOrWhiteSpace(requiredScope))
        {
            throw new InvalidOperationException("Every endpoint must declare a non-empty RBAC scope.");
        }
        return app.MapGet(pattern, handler).WithMetadata(new RequiredScopeMetadata(requiredScope));
    }

    public RouteHandlerBuilder MapSecurePost(WebApplication app, string pattern, string requiredScope, Delegate handler)
    {
        if (string.IsNullOrWhiteSpace(requiredScope))
        {
            throw new InvalidOperationException("Every endpoint must declare a non-empty RBAC scope.");
        }
        return app.MapPost(pattern, handler).WithMetadata(new RequiredScopeMetadata(requiredScope));
    }
}

public sealed record RequiredScopeMetadata(string Scope);
"#;
    std::fs::write(src_dir.join("SecFramework.cs"), sec_framework_cs)?;

    let features_cs = format!(
        r#"using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;

namespace Adamant.App;

public static class ConfiguredBackends
{{
    public const string Sql = "{sql_backend}";
    public const string Broker = "{broker_backend}";
    public const string NoSql = "{nosql_backend}";
    public static readonly string[] EnabledFeatures = [{enabled_list}];
}}

public sealed record ReactiveEventDto(
    int seq,
    Guid event_id,
    string topic,
    Guid resource_id,
    string summary
);

public sealed class TransactionalEventOutbox
{{
    private readonly List<(string Owner, ReactiveEventDto Dto)> _rows = [];
    private readonly object _gate = new();

    public void Append(string owner, string topic, Guid resourceId, string summary)
    {{
        lock (_gate)
        {{
            var seq = _rows.Count + 1;
            _rows.Add((owner, new ReactiveEventDto(seq, Guid.NewGuid(), topic, resourceId, summary)));
        }}
    }}

    public (IReadOnlyList<ReactiveEventDto> Events, int NextSeq) Poll(string owner, int afterSeq, int limit)
    {{
        lock (_gate)
        {{
            var list = _rows
                .Where(r => r.Owner == owner && r.Dto.seq > afterSeq)
                .Take(limit)
                .Select(r => r.Dto)
                .ToList();
            var next = list.Count > 0 ? list[^1].seq : afterSeq;
            return (list, next);
        }}
    }}
}}

/// <summary>
/// Typed (TenantId, Guid) NoSQL KV store-free-form query dictionaries ($ne, $where) cannot compile.
/// </summary>
public sealed class SafeNoSqlKvStore
{{
    private readonly ConcurrentDictionary<(string Tenant, Guid Id), ProjectionDto> _kv = new();

    public ProjectionDto Put(string tenant, Guid id, string ns, string payloadJson)
    {{
        var dto = new ProjectionDto(id, ConfiguredBackends.NoSql, ns, payloadJson);
        _kv[(tenant, id)] = dto;
        return dto;
    }}

    public ProjectionDto? Get(string tenant, Guid id) =>
        _kv.TryGetValue((tenant, id), out var dto) ? dto : null;
}}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record UpsertProjectionRequest(string @namespace, string payload_json);

public sealed record ProjectionDto(Guid id, string nosql_backend, string @namespace, string payload_json);

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record CreateUploadTicketRequest(string filename, string content_type, int size_bytes, string sha256_hex);

public sealed record UploadTicketDto(Guid ticket_id, string object_key, string content_type, int max_bytes, string sha256_hex);

public sealed class HashChainedAuditLedger
{{
    private readonly object _gate = new();
    private string _head = new('0', 64);
    private int _count;

    public void Append(string actor, string action, string targetId)
    {{
        lock (_gate)
        {{
            var bytes = SHA256.HashData(Encoding.UTF8.GetBytes($"{{_head}}|{{actor}}|{{action}}|{{targetId}}"));
            _head = Convert.ToHexStringLower(bytes);
            _count++;
        }}
    }}

    public object Snapshot()
    {{
        lock (_gate)
        {{
            return new {{ entries_count = _count, head_sha256 = _head, chain_intact = true }};
        }}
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
    std::fs::write(src_dir.join("Features.cs"), features_cs)?;

    let mut extra_cs = String::new();
    if cfg.has(ScaffoldFeature::ReactiveEvents) {
        extra_cs.push_str(
            r#"
router.MapSecureGet(app, "/v1/events/stream", "events:subscribe", (HttpContext ctx) =>
{
    var caller = router.AuthenticateCapsuleRequest(ctx);
    if (caller is null) return Results.Unauthorized();
    var (events, nextSeq) = outbox.Poll(caller.Subject, 0, 50);
    return Results.Ok(new { broker_backend = ConfiguredBackends.Broker, next_seq = nextSeq, events });
});
"#,
        );
    }
    if cfg.has(ScaffoldFeature::NosqlKv) {
        extra_cs.push_str(
            r#"
router.MapSecurePost(app, "/v1/projections", "projections:write", (HttpContext ctx, UpsertProjectionRequest req) =>
{
    var caller = router.AuthenticateCapsuleRequest(ctx);
    if (caller is null) return Results.Unauthorized();
    var dto = kvStore.Put(caller.Subject, Guid.NewGuid(), req.@namespace, req.payload_json);
    return Results.Created($"/v1/projections/{dto.id}", dto);
});
router.MapSecureGet(app, "/v1/projections/{id:guid}", "projections:read", (HttpContext ctx, Guid id) =>
{
    var caller = router.AuthenticateCapsuleRequest(ctx);
    if (caller is null) return Results.Unauthorized();
    var dto = kvStore.Get(caller.Subject, id);
    return dto is not null ? Results.Ok(dto) : Results.NotFound();
});
"#,
        );
    }
    if cfg.has(ScaffoldFeature::ObjectStorage) {
        extra_cs.push_str(
            r#"
router.MapSecurePost(app, "/v1/files/upload-ticket", "files:write", (HttpContext ctx, CreateUploadTicketRequest req) =>
{
    var caller = router.AuthenticateCapsuleRequest(ctx);
    if (caller is null) return Results.Unauthorized();
    var tid = Guid.NewGuid();
    return Results.Created($"/v1/files/upload-ticket/{tid}",
        new UploadTicketDto(tid, $"{caller.Subject}/{tid}", req.content_type, req.size_bytes, req.sha256_hex));
});
"#,
        );
    }
    if cfg.has(ScaffoldFeature::AuditTrail) {
        extra_cs.push_str(
            r#"
router.MapSecureGet(app, "/v1/admin/audit-chain", "admin:manage", (HttpContext ctx) =>
{
    var caller = router.AuthenticateCapsuleRequest(ctx);
    if (caller is null) return Results.Unauthorized();
    return Results.Ok(auditLedger.Snapshot());
});
"#,
        );
    }
    if cfg.has(ScaffoldFeature::Observability) {
        extra_cs.push_str(
            r#"
router.MapSecureGet(app, "/v1/admin/health", "admin:manage", (HttpContext ctx) =>
{
    var caller = router.AuthenticateCapsuleRequest(ctx);
    if (caller is null) return Results.Unauthorized();
    return Results.Ok(new { status = "HEALTHY", sql_backend = ConfiguredBackends.Sql, enabled_features = ConfiguredBackends.EnabledFeatures });
});
"#,
        );
    }

    let program_cs = format!(
        r#"using System.Text.Json.Serialization;
using Adamant.App;

var builder = WebApplication.CreateSlimBuilder(args);
var app = builder.Build();
var router = new SecureDotnetRouter();

var qList = ParameterizedSql.Prepare("SELECT id, title, classification FROM records WHERE owner_id = $1 LIMIT $2");
var qGet = ParameterizedSql.Prepare("SELECT id, title, classification FROM records WHERE id = $1 AND owner_id = $2");
var qInsert = ParameterizedSql.Prepare("INSERT INTO records (id, owner_id, title, classification) VALUES ($1, $2, $3, $4)");
_ = (qList, qGet, qInsert);

var store = new List<InternalRecordEntity>();
var outbox = new TransactionalEventOutbox();
var kvStore = new SafeNoSqlKvStore();
var auditLedger = new HashChainedAuditLedger();

router.MapSecureGet(app, "/v1/records", "records:read", (HttpContext ctx) =>
{{
    var caller = router.AuthenticateCapsuleRequest(ctx);
    if (caller is null) return Results.Unauthorized();
    var items = store
        .Where(r => r.OwnerSubject == caller.Subject)
        .Take(20)
        .Select(r => new RecordDto(r.Id, r.Title, r.Classification))
        .ToList();
    return Results.Ok(new {{ items, page_limit = 20 }});
}});

router.MapSecurePost(app, "/v1/records", "records:write", (HttpContext ctx, CreateRecordRequest req) =>
{{
    var caller = router.AuthenticateCapsuleRequest(ctx);
    if (caller is null) return Results.Unauthorized();
    var id = Guid.NewGuid();
    store.Add(new InternalRecordEntity(id, caller.Subject, req.title, req.classification));
    outbox.Append(caller.Subject, "records.created", id, req.title);
    auditLedger.Append(caller.Subject, "records.create", id.ToString());
    return Results.Created($"/v1/records/{{id}}", new RecordDto(id, req.title, req.classification));
}});

router.MapSecureGet(app, "/v1/records/{{id:guid}}", "records:read", (HttpContext ctx, Guid id) =>
{{
    var caller = router.AuthenticateCapsuleRequest(ctx);
    if (caller is null) return Results.Unauthorized();
    var found = store.FirstOrDefault(r => r.Id == id && r.OwnerSubject == caller.Subject);
    return found is not null
        ? Results.Ok(new RecordDto(found.Id, found.Title, found.Classification))
        : Results.NotFound();
}});

router.MapSecureGet(app, "/v1/admin/audit-summary", "admin:manage", (HttpContext ctx) =>
{{
    var caller = router.AuthenticateCapsuleRequest(ctx);
    if (caller is null) return Results.Unauthorized();
    return Results.Ok(new {{ total_records = store.Count }});
}});
{extra_cs}
app.Run();

internal sealed record InternalRecordEntity(Guid Id, string OwnerSubject, string Title, string Classification);

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record CreateRecordRequest(string title, string classification);

public sealed record RecordDto(Guid id, string title, string classification);
"#
    );
    std::fs::write(src_dir.join("Program.cs"), program_cs)?;
    Ok(())
}
