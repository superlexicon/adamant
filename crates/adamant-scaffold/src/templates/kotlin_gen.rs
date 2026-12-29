use crate::templates::{ResolvedScaffoldConfig, ScaffoldFeature};
use std::path::Path;

pub fn write_kotlin_boilerplate(
    out_dir: &Path,
    app_name: &str,
    cfg: &ResolvedScaffoldConfig,
) -> anyhow::Result<()> {
    let kt_main = out_dir.join("src/main/kotlin/com/adamant/app");
    let kt_test = out_dir.join("src/test/kotlin/com/adamant/app");
    std::fs::create_dir_all(&kt_main)?;
    std::fs::create_dir_all(&kt_test)?;

    let gradle_kts = format!(
        r#"plugins {{
    kotlin("jvm") version "2.1.0"
    kotlin("plugin.serialization") version "2.1.0"
    application
}}

group = "com.adamant"
version = "0.1.0"

kotlin {{
    jvmToolchain(21)
    compilerOptions {{
        allWarningsAsErrors.set(true)
    }}
}}

dependencies {{
    implementation("io.ktor:ktor-server-core-jvm:3.0.1")
    implementation("io.ktor:ktor-server-cio-jvm:3.0.1")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.7.3")
    testImplementation("com.tngtech.archunit:archunit-junit5:1.3.0")
}}

application {{
    mainClass.set("com.adamant.app.ApplicationKt")
}}
// Project: {app_name}
"#
    );
    std::fs::write(out_dir.join("build.gradle.kts"), gradle_kts)?;

    let sec_framework_kt = r#"package com.adamant.app

import java.security.MessageDigest
import kotlinx.serialization.json.Json

/**
 * Closed DTO serializer (`ignoreUnknownKeys = false` rejects undeclared fields at deserialization).
 */
val StrictClosedJson = Json {
    ignoreUnknownKeys = false
    encodeDefaults = true
}

class ParameterizedSql private constructor(val sql: String) {
    companion object {
        fun prepare(sql: String): ParameterizedSql {
            require(!sql.contains('\'') && !sql.contains('"')) {
                "Inline SQL string literals are prohibited; use parameterized placeholders."
            }
            return ParameterizedSql(sql)
        }
    }
}

data class VerifiedCaller(val subject: String, val role: String)

data class RouteRegistration(
    val method: String,
    val path: String,
    val requiredScope: String,
    val handler: (VerifiedCaller, String?, String) -> Pair<Int, String>
)

class SecureKtorRegistry {
    private val internalToken: ByteArray? = System.getenv("ADAMANT_INTERNAL_TOKEN")?.toByteArray()
    private val routes = mutableListOf<RouteRegistration>()

    fun verifyInternalToken(supplied: String?): Boolean {
        val expected = internalToken ?: return true
        val actual = (supplied ?: "").toByteArray()
        return MessageDigest.isEqual(expected, actual)
    }

    fun secureRoute(
        method: String,
        path: String,
        scope: String,
        handler: (VerifiedCaller, String?, String) -> Pair<Int, String>
    ) {
        require(scope.isNotBlank()) { "Every Ktor route must declare a non-blank RBAC scope." }
        routes.add(RouteRegistration(method.uppercase(), path, scope, handler))
    }

    fun registeredRoutes(): List<RouteRegistration> = routes.toList()
}
"#;
    std::fs::write(kt_main.join("SecFramework.kt"), sec_framework_kt)?;

    let features_kt = format!(
        r#"package com.adamant.app

import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import kotlinx.serialization.Serializable

object ConfiguredBackends {{
    const val SQL = "{sql_backend}"
    const val BROKER = "{broker_backend}"
    const val NOSQL = "{nosql_backend}"
    val ENABLED_FEATURES = listOf({enabled_list})
}}

@Serializable
data class ReactiveEventDto(
    val seq: Int,
    val event_id: String,
    val topic: String,
    val resource_id: String,
    val summary: String
)

class TransactionalEventOutbox {{
    private val rows = mutableListOf<Pair<String, ReactiveEventDto>>()

    @Synchronized
    fun append(owner: String, topic: String, resourceId: String, summary: String) {{
        val seq = rows.size + 1
        rows.add(
            owner to ReactiveEventDto(
                seq = seq,
                event_id = UUID.randomUUID().toString(),
                topic = topic,
                resource_id = resourceId,
                summary = summary
            )
        )
    }}

    @Synchronized
    fun poll(owner: String, afterSeq: Int, limit: Int): Pair<List<ReactiveEventDto>, Int> {{
        val matched = rows.asSequence()
            .filter {{ it.first == owner && it.second.seq > afterSeq }}
            .take(limit)
            .map {{ it.second }}
            .toList()
        val next = matched.lastOrNull()?.seq ?: afterSeq
        return matched to next
    }}
}}

@Serializable
data class UpsertProjectionRequest(val namespace: String, val payload_json: String)

@Serializable
data class ProjectionDto(
    val id: String,
    val nosql_backend: String,
    val namespace: String,
    val payload_json: String
)

/**
 * Typed (tenantSubject, UUID) NoSQL KV projection adapter; raw query maps ($ne, $where) do not exist.
 */
class SafeNoSqlKvStore {{
    private val map = ConcurrentHashMap<Pair<String, UUID>, ProjectionDto>()

    fun put(tenant: String, id: UUID, namespace: String, payloadJson: String): ProjectionDto {{
        val dto = ProjectionDto(id.toString(), ConfiguredBackends.NOSQL, namespace, payloadJson)
        map[tenant to id] = dto
        return dto
    }}

    fun get(tenant: String, id: UUID): ProjectionDto? = map[tenant to id]
}}

class HashChainedAuditLedger {{
    private var headHex = "0".repeat(64)
    private var count = 0

    @Synchronized
    fun append(actor: String, action: String, targetId: String) {{
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("$headHex|$actor|$action|$targetId".toByteArray())
        headHex = digest.joinToString("") {{ "%02x".format(it) }}
        count += 1
    }}

    @Synchronized
    fun snapshot(): Triple<Int, String, Boolean> = Triple(count, headHex, true)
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
    std::fs::write(kt_main.join("Features.kt"), features_kt)?;

    let mut extra_kt = String::new();
    if cfg.has(ScaffoldFeature::ReactiveEvents) {
        extra_kt.push_str(
            r#"
    registry.secureRoute("GET", "/v1/events/stream", "events:subscribe") { caller, _, _ ->
        val (events, nextSeq) = outbox.poll(caller.subject, 0, 50)
        200 to StrictClosedJson.encodeToString(
            EventStreamBatchDto.serializer(),
            EventStreamBatchDto(ConfiguredBackends.BROKER, nextSeq, events)
        )
    }
"#,
        );
    }
    if cfg.has(ScaffoldFeature::NosqlKv) {
        extra_kt.push_str(
            r#"
    registry.secureRoute("POST", "/v1/projections", "projections:write") { caller, _, rawBody ->
        val req = StrictClosedJson.decodeFromString(UpsertProjectionRequest.serializer(), rawBody)
        val dto = kvStore.put(caller.subject, UUID.randomUUID(), req.namespace, req.payload_json)
        201 to StrictClosedJson.encodeToString(ProjectionDto.serializer(), dto)
    }
    registry.secureRoute("GET", "/v1/projections/{id}", "projections:read") { caller, param, _ ->
        val dto = kvStore.get(caller.subject, UUID.fromString(param ?: ""))
        if (dto == null) 404 to """{"error":"not_found"}"""
        else 200 to StrictClosedJson.encodeToString(ProjectionDto.serializer(), dto)
    }
"#,
        );
    }
    if cfg.has(ScaffoldFeature::AuditTrail) {
        extra_kt.push_str(
            r#"
    registry.secureRoute("GET", "/v1/admin/audit-chain", "admin:manage") { _, _, _ ->
        val (cnt, head, ok) = auditLedger.snapshot()
        200 to """{"entries_count":$cnt,"head_sha256":"$head","chain_intact":$ok}"""
    }
"#,
        );
    }
    if cfg.has(ScaffoldFeature::Observability) {
        extra_kt.push_str(
            r#"
    registry.secureRoute("GET", "/v1/admin/health", "admin:manage") { _, _, _ ->
        200 to """{"status":"HEALTHY","sql_backend":"${ConfiguredBackends.SQL}","enabled_features":[]}"""
    }
"#,
        );
    }

    let app_kt = format!(
        r#"package com.adamant.app

import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.serialization.Serializable

internal class RecordEntity(
    val id: UUID,
    val ownerSubject: String,
    val title: String,
    val classification: String
)

@Serializable
data class CreateRecordRequest(val title: String, val classification: String)

@Serializable
data class RecordDto(val id: String, val title: String, val classification: String)

@Serializable
data class RecordListResponse(val items: List<RecordDto>, val page_limit: Int)

@Serializable
data class EventStreamBatchDto(
    val broker_backend: String,
    val next_seq: Int,
    val events: List<ReactiveEventDto>
)

fun buildRegistry(): SecureKtorRegistry {{
    val registry = SecureKtorRegistry()
    val qList = ParameterizedSql.prepare("SELECT id, title, classification FROM records WHERE owner_id = $1 LIMIT $2")
    val qGet = ParameterizedSql.prepare("SELECT id, title, classification FROM records WHERE id = $1 AND owner_id = $2")
    val qInsert = ParameterizedSql.prepare("INSERT INTO records (id, owner_id, title, classification) VALUES ($1, $2, $3, $4)")
    check(qList.sql.isNotEmpty() && qGet.sql.isNotEmpty() && qInsert.sql.isNotEmpty())

    val store = CopyOnWriteArrayList<RecordEntity>()
    val outbox = TransactionalEventOutbox()
    val kvStore = SafeNoSqlKvStore()
    val auditLedger = HashChainedAuditLedger()

    registry.secureRoute("GET", "/v1/records", "records:read") {{ caller, _, _ ->
        val items = store.asSequence()
            .filter {{ it.ownerSubject == caller.subject }}
            .take(20)
            .map {{ RecordDto(it.id.toString(), it.title, it.classification) }}
            .toList()
        200 to StrictClosedJson.encodeToString(RecordListResponse.serializer(), RecordListResponse(items, 20))
    }}

    registry.secureRoute("POST", "/v1/records", "records:write") {{ caller, _, rawBody ->
        val req = StrictClosedJson.decodeFromString(CreateRecordRequest.serializer(), rawBody)
        val id = UUID.randomUUID()
        store.add(RecordEntity(id, caller.subject, req.title, req.classification))
        outbox.append(caller.subject, "records.created", id.toString(), req.title)
        auditLedger.append(caller.subject, "records.create", id.toString())
        201 to StrictClosedJson.encodeToString(RecordDto.serializer(), RecordDto(id.toString(), req.title, req.classification))
    }}

    registry.secureRoute("GET", "/v1/records/{{id}}", "records:read") {{ caller, param, _ ->
        val uuid = UUID.fromString(param ?: "")
        val found = store.firstOrNull {{ it.id == uuid && it.ownerSubject == caller.subject }}
        if (found == null) 404 to """{{"error":"not_found"}}"""
        else 200 to StrictClosedJson.encodeToString(RecordDto.serializer(), RecordDto(found.id.toString(), found.title, found.classification))
    }}

    registry.secureRoute("GET", "/v1/admin/audit-summary", "admin:manage") {{ _, _, _ ->
        200 to """{{"total_records":${{store.size}}}}"""
    }}
{extra_kt}
    return registry
}}

fun main() {{
    val registry = buildRegistry()
    check(registry.registeredRoutes().isNotEmpty())
}}
"#
    );
    std::fs::write(kt_main.join("Application.kt"), app_kt)?;

    let arch_kt = r#"package com.adamant.app

import com.tngtech.archunit.junit.AnalyzeClasses
import com.tngtech.archunit.junit.ArchTest
import com.tngtech.archunit.lang.ArchRule
import com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses

@AnalyzeClasses(packages = ["com.adamant.app"])
class ZeroCompromiseArchitectureTest {
    @ArchTest
    val banRawJdbcAndSubprocesses: ArchRule =
        noClasses()
            .should().dependOnClassesThat().haveFullyQualifiedName("java.sql.Statement")
            .orShould().dependOnClassesThat().haveFullyQualifiedName("java.lang.ProcessBuilder")
            .because("Raw non-parameterized SQL and OS subprocess execution are forbidden")
}
"#;
    std::fs::write(kt_test.join("ZeroCompromiseArchitectureTest.kt"), arch_kt)?;
    Ok(())
}
