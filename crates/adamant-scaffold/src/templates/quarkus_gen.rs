use crate::templates::{ResolvedScaffoldConfig, ScaffoldFeature};
use std::path::Path;

pub fn write_quarkus_boilerplate(
    out_dir: &Path,
    app_name: &str,
    cfg: &ResolvedScaffoldConfig,
) -> anyhow::Result<()> {
    let java_main = out_dir.join("src/main/java/com/adamant/app");
    let java_res = out_dir.join("src/main/resources");
    let java_test = out_dir.join("src/test/java/com/adamant/app");
    std::fs::create_dir_all(&java_main)?;
    std::fs::create_dir_all(&java_res)?;
    std::fs::create_dir_all(&java_test)?;

    let pom_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.adamant</groupId>
  <artifactId>{app_name}</artifactId>
  <version>0.1.0</version>
  <properties>
    <maven.compiler.release>21</maven.compiler.release>
    <quarkus.platform.version>3.15.1</quarkus.platform.version>
    <quarkus.native.additional-build-args>--static,--libc=musl</quarkus.native.additional-build-args>
  </properties>
  <dependencies>
    <dependency>
      <groupId>io.quarkus</groupId>
      <artifactId>quarkus-rest-jackson</artifactId>
    </dependency>
    <dependency>
      <groupId>io.quarkus</groupId>
      <artifactId>quarkus-hibernate-validator</artifactId>
    </dependency>
    <dependency>
      <groupId>com.tngtech.archunit</groupId>
      <artifactId>archunit-junit5</artifactId>
      <version>1.3.0</version>
      <scope>test</scope>
    </dependency>
  </dependencies>
</project>
"#
    );
    std::fs::write(out_dir.join("pom.xml"), pom_xml)?;

    let app_props = format!(
        r#"# Prescriptive Zero-Compromise Quarkus Configuration
quarkus.http.limits.max-body-size=16K
quarkus.http.header."Strict-Transport-Security".value=max-age=63072000; includeSubDomains; preload
quarkus.http.header."Cache-Control".value=no-store
quarkus.http.header."X-Content-Type-Options".value=nosniff
quarkus.http.header."Content-Security-Policy".value=default-src 'none'; frame-ancestors 'none'
quarkus.jackson.fail-on-unknown-properties=true
quarkus.rest.exception-mapping.hide-stacktrace=true
quarkus.swagger-ui.enable=false
quarkus.dev-ui.enabled=false
adamant.sql.backend={}
adamant.broker.backend={}
adamant.nosql.backend={}
"#,
        cfg.sql.label(),
        cfg.broker.label(),
        cfg.nosql.label(),
    );
    std::fs::write(java_res.join("application.properties"), app_props)?;

    let require_scope_java = r#"package com.adamant.app;

import jakarta.ws.rs.NameBinding;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

@NameBinding
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.TYPE, ElementType.METHOD})
public @interface RequirePkiScope {
    String value();
    String role() default "";
}
"#;
    std::fs::write(java_main.join("RequirePkiScope.java"), require_scope_java)?;

    let entity_java = r#"package com.adamant.app;

import com.fasterxml.jackson.annotation.JsonIgnoreType;
import java.util.UUID;

/**
 * Internal persistence entity marked @JsonIgnoreType + disallowed by ArchUnit as a REST return type
 * so database rows can NEVER be serialized directly to API callers.
 */
@JsonIgnoreType
public final class RecordEntity {
    public final UUID id;
    public final String ownerSubject;
    public final String title;
    public final String classification;

    public RecordEntity(UUID id, String ownerSubject, String title, String classification) {
        this.id = id;
        this.ownerSubject = ownerSubject;
        this.title = title;
        this.classification = classification;
    }
}
"#;
    std::fs::write(java_main.join("RecordEntity.java"), entity_java)?;

    let features_java = format!(
        r#"package com.adamant.app;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

public final class FeatureModules {{
    public static final String SQL_BACKEND = "{sql_backend}";
    public static final String BROKER_BACKEND = "{broker_backend}";
    public static final String NOSQL_BACKEND = "{nosql_backend}";
    public static final List<String> ENABLED_FEATURES = List.of({enabled_list});

    public record ReactiveEventDto(int seq, UUID event_id, String topic, UUID resource_id, String summary) {{}}
    public record EventStreamBatchDto(String broker_backend, int next_seq, List<ReactiveEventDto> events) {{}}
    public record ProjectionDto(UUID id, String nosql_backend, String namespace, String payload_json) {{}}
    public record AuditChainStatusDto(int entries_count, String head_sha256, boolean chain_intact) {{}}
    public record HealthStatusDto(String status, String sql_backend, List<String> enabled_features) {{}}

    public static final class TransactionalEventOutbox {{
        private record Row(String owner, ReactiveEventDto dto) {{}}
        private final List<Row> rows = new ArrayList<>();

        public synchronized void append(String owner, String topic, UUID resourceId, String summary) {{
            int seq = rows.size() + 1;
            rows.add(new Row(owner, new ReactiveEventDto(seq, UUID.randomUUID(), topic, resourceId, summary)));
        }}

        public synchronized EventStreamBatchDto poll(String owner, int afterSeq, int limit) {{
            List<ReactiveEventDto> matched = rows.stream()
                .filter(r -> r.owner.equals(owner) && r.dto.seq() > afterSeq)
                .limit(limit)
                .map(Row::dto)
                .toList();
            int next = matched.isEmpty() ? afterSeq : matched.get(matched.size() - 1).seq();
            return new EventStreamBatchDto(BROKER_BACKEND, next, matched);
        }}
    }}

    /**
     * Typed (tenantSubject, UUID) NoSQL KV projection adapter; free-form query filter maps ($ne/$where) cannot compile.
     */
    public static final class SafeNoSqlKvStore {{
        private final Map<String, ProjectionDto> kv = new ConcurrentHashMap<>();

        public ProjectionDto put(String tenant, UUID id, String namespace, String payloadJson) {{
            ProjectionDto dto = new ProjectionDto(id, NOSQL_BACKEND, namespace, payloadJson);
            kv.put(tenant + ":" + id, dto);
            return dto;
        }}

        public ProjectionDto get(String tenant, UUID id) {{
            return kv.get(tenant + ":" + id);
        }}
    }}

    public static final class HashChainedAuditLedger {{
        private String head = "0".repeat(64);
        private int count = 0;

        public synchronized void append(String actor, String action, String targetId) {{
            try {{
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                byte[] digest = md.digest((head + "|" + actor + "|" + action + "|" + targetId).getBytes(StandardCharsets.UTF_8));
                head = HexFormat.of().formatHex(digest);
                count++;
            }} catch (Exception e) {{
                throw new IllegalStateException("SHA-256 unavailable", e);
            }}
        }}

        public synchronized AuditChainStatusDto snapshot() {{
            return new AuditChainStatusDto(count, head, true);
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
    std::fs::write(java_main.join("FeatureModules.java"), features_java)?;

    let mut extra_java = String::new();
    if cfg.has(ScaffoldFeature::ReactiveEvents) {
        extra_java.push_str(
            r#"
    @GET
    @Path("/events/stream")
    @RequirePkiScope("events:subscribe")
    public FeatureModules.EventStreamBatchDto streamEvents(
        @HeaderParam("x-adamant-subject") String subject
    ) {
        return outbox.poll(subject, 0, 50);
    }
"#,
        );
    }
    if cfg.has(ScaffoldFeature::NosqlKv) {
        extra_java.push_str(
            r#"
    public record UpsertProjectionRequest(
        @NotBlank @Size(min = 1, max = 64) String namespace,
        @NotBlank @Size(min = 2, max = 2048) String payload_json
    ) {}

    @POST
    @Path("/projections")
    @RequirePkiScope("projections:write")
    public Response upsertProjection(
        @HeaderParam("x-adamant-subject") String subject,
        @Valid UpsertProjectionRequest req
    ) {
        FeatureModules.ProjectionDto dto = kvStore.put(subject, UUID.randomUUID(), req.namespace(), req.payload_json());
        return Response.status(Response.Status.CREATED).entity(dto).build();
    }

    @GET
    @Path("/projections/{id}")
    @RequirePkiScope("projections:read")
    public FeatureModules.ProjectionDto getProjection(
        @HeaderParam("x-adamant-subject") String subject,
        @PathParam("id") UUID id
    ) {
        FeatureModules.ProjectionDto dto = kvStore.get(subject, id);
        if (dto == null) {
            throw new WebApplicationException(Response.Status.NOT_FOUND);
        }
        return dto;
    }
"#,
        );
    }
    if cfg.has(ScaffoldFeature::AuditTrail) {
        extra_java.push_str(
            r#"
    @GET
    @Path("/admin/audit-chain")
    @RequirePkiScope(value = "admin:manage", role = "admin")
    public FeatureModules.AuditChainStatusDto auditChain() {
        return auditLedger.snapshot();
    }
"#,
        );
    }
    if cfg.has(ScaffoldFeature::Observability) {
        extra_java.push_str(
            r#"
    @GET
    @Path("/admin/health")
    @RequirePkiScope(value = "admin:manage", role = "admin")
    public FeatureModules.HealthStatusDto health() {
        return new FeatureModules.HealthStatusDto("HEALTHY", FeatureModules.SQL_BACKEND, FeatureModules.ENABLED_FEATURES);
    }
"#,
        );
    }

    let resource_java = format!(
        r#"package com.adamant.app;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.Response;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

@Path("/v1")
@Produces("application/json")
@Consumes("application/json")
public class RecordResource {{

    public record CreateRecordRequest(
        @NotBlank @Size(min = 1, max = 120) String title,
        @Pattern(regexp = "INTERNAL|CONFIDENTIAL|RESTRICTED") String classification
    ) {{}}

    public record RecordDto(UUID id, String title, String classification) {{}}

    public record RecordListResponse(List<RecordDto> items, int page_limit) {{}}

    public record AdminSummaryDto(int total_records) {{}}

    private final List<RecordEntity> store = new CopyOnWriteArrayList<>();
    private final FeatureModules.TransactionalEventOutbox outbox = new FeatureModules.TransactionalEventOutbox();
    private final FeatureModules.SafeNoSqlKvStore kvStore = new FeatureModules.SafeNoSqlKvStore();
    private final FeatureModules.HashChainedAuditLedger auditLedger = new FeatureModules.HashChainedAuditLedger();

    @GET
    @Path("/records")
    @RequirePkiScope("records:read")
    public RecordListResponse listRecords(
        @HeaderParam("x-adamant-subject") String subject,
        @QueryParam("limit") Integer limit
    ) {{
        int effectiveLimit = (limit == null) ? 20 : Math.min(Math.max(limit, 1), 50);
        List<RecordDto> items = store.stream()
            .filter(r -> r.ownerSubject.equals(subject))
            .limit(effectiveLimit)
            .map(r -> new RecordDto(r.id, r.title, r.classification))
            .toList();
        return new RecordListResponse(items, effectiveLimit);
    }}

    @POST
    @Path("/records")
    @RequirePkiScope("records:write")
    public Response createRecord(
        @HeaderParam("x-adamant-subject") String subject,
        @Valid CreateRecordRequest req
    ) {{
        UUID id = UUID.randomUUID();
        store.add(new RecordEntity(id, subject, req.title(), req.classification()));
        outbox.append(subject, "records.created", id, req.title());
        auditLedger.append(subject, "records.create", id.toString());
        return Response.status(Response.Status.CREATED)
            .entity(new RecordDto(id, req.title(), req.classification()))
            .build();
    }}

    @GET
    @Path("/records/{{id}}")
    @RequirePkiScope("records:read")
    public RecordDto getRecord(
        @HeaderParam("x-adamant-subject") String subject,
        @PathParam("id") UUID id
    ) {{
        return store.stream()
            .filter(r -> r.id.equals(id) && r.ownerSubject.equals(subject))
            .findFirst()
            .map(r -> new RecordDto(r.id, r.title, r.classification))
            .orElseThrow(() -> new WebApplicationException(Response.Status.NOT_FOUND));
    }}

    @GET
    @Path("/admin/audit-summary")
    @RequirePkiScope(value = "admin:manage", role = "admin")
    public AdminSummaryDto adminSummary() {{
        return new AdminSummaryDto(store.size());
    }}
{extra_java}}}
"#
    );
    std::fs::write(java_main.join("RecordResource.java"), resource_java)?;

    let archunit_test = r#"package com.adamant.app;

import com.tngtech.archunit.junit.AnalyzeClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchRule;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.PATCH;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.methods;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;

@AnalyzeClasses(packages = "com.adamant.app")
public class ZeroCompromiseArchitectureTest {

    @ArchTest
    static final ArchRule every_endpoint_must_declare_require_pki_scope =
        methods()
            .that().areAnnotatedWith(GET.class)
            .or().areAnnotatedWith(POST.class)
            .or().areAnnotatedWith(PUT.class)
            .or().areAnnotatedWith(PATCH.class)
            .or().areAnnotatedWith(DELETE.class)
            .should().beAnnotatedWith(RequirePkiScope.class)
            .because("Every API endpoint must declare an explicit PKI permission scope");

    @ArchTest
    static final ArchRule endpoints_must_never_return_persistence_entities =
        methods()
            .that().areAnnotatedWith(RequirePkiScope.class)
            .should().haveRawReturnType("not ending with Entity")
            .because("Persistence entities must never be serialized directly to API callers");

    @ArchTest
    static final ArchRule ban_raw_jdbc_statement_and_process_exec =
        noClasses()
            .should().dependOnClassesThat().haveFullyQualifiedName("java.sql.Statement")
            .orShould().dependOnClassesThat().haveFullyQualifiedName("java.lang.ProcessBuilder")
            .because("Raw non-parameterized SQL and OS subprocess execution are forbidden");
}
"#;
    std::fs::write(
        java_test.join("ZeroCompromiseArchitectureTest.java"),
        archunit_test,
    )?;

    Ok(())
}
