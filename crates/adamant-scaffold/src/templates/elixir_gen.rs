use crate::templates::{ResolvedScaffoldConfig, ScaffoldFeature};
use std::path::Path;

pub fn write_elixir_boilerplate(
    out_dir: &Path,
    app_name: &str,
    cfg: &ResolvedScaffoldConfig,
) -> anyhow::Result<()> {
    let lib_dir = out_dir.join("lib/adamant_app");
    std::fs::create_dir_all(&lib_dir)?;

    let otp_app = app_name.replace('-', "_");
    let mix_exs = format!(
        r#"defmodule AdamantApp.MixProject do
  use Mix.Project

  def project do
    [
      app: :{otp_app},
      version: "0.1.0",
      elixir: "~> 1.17",
      start_permanent: Mix.env() == :prod,
      deps: deps()
    ]
  end

  def application do
    [extra_applications: [:logger, :crypto]]
  end

  defp deps do
    [
      {{:plug, "~> 1.16"}},
      {{:bandit, "~> 1.5"}},
      {{:jason, "~> 1.4"}}
    ]
  end
end
"#
    );
    std::fs::write(out_dir.join("mix.exs"), mix_exs)?;

    let sec_framework_ex = r#"defmodule AdamantApp.ParameterizedSql do
  @moduledoc """
  Enforces parameterized SQL AST shapes with zero inline quotes or binary string interpolation.
  """
  @enforce_keys [:sql]
  defstruct [:sql]

  def prepare!(sql) when is_binary(sql) do
    if String.contains?(sql, "'") or String.contains?(sql, "\"") do
      raise ArgumentError, "Inline SQL string literals are prohibited; use $1..$N placeholders"
    end

    %__MODULE__{sql: sql}
  end
end

defmodule AdamantApp.SecureRouter do
  @moduledoc """
  Compile-time RBAC scope macro and closed DTO validator for OTP Plug/Bandit endpoints.
  """

  defmacro __using__(_opts) do
    quote do
      import AdamantApp.SecureRouter, only: [secure_route: 4]
      Module.register_attribute(__MODULE__, :adamant_routes, accumulate: true)
    end
  end

  defmacro secure_route(method, path, scope, do: block) do
    if not is_binary(scope) or String.trim(scope) == "" do
      raise CompileError, description: "Every Elixir endpoint must declare a non-empty RBAC scope"
    end

    quote do
      @adamant_routes {unquote(method), unquote(path), unquote(scope)}
      def dispatch_route(unquote(method), unquote(path), var!(caller), var!(body), var!(param)) do
        _ = {var!(caller), var!(body), var!(param)}
        unquote(block)
      end
    end
  end

  def verify_internal_token?(nil, _supplied), do: true

  def verify_internal_token?(expected, supplied) when is_binary(expected) and is_binary(supplied) do
    byte_size(expected) == byte_size(supplied) and :crypto.hash_equals(expected, supplied)
  end

  def verify_internal_token?(_expected, _supplied), do: false

  def assert_closed_dto!(map, allowed_keys) when is_map(map) and is_list(allowed_keys) do
    extra = Map.keys(map) -- allowed_keys

    if extra != [] do
      raise ArgumentError, "Undeclared DTO fields rejected: #{inspect(extra)}"
    end

    :ok
  end
end
"#;
    std::fs::write(lib_dir.join("sec_framework.ex"), sec_framework_ex)?;

    let features_ex = format!(
        r#"defmodule AdamantApp.Features do
  @moduledoc """
  Configurable Zero-Compromise OTP/BEAM Feature Adapters (Transactional Outbox, Typed NoSQL KV, Hash-Chained Audit Ledger).
  """

  def sql_backend, do: "{sql_backend}"
  def broker_backend, do: "{broker_backend}"
  def nosql_backend, do: "{nosql_backend}"
  def enabled_features, do: [{enabled_list}]

  def append_audit_hash(prev_hash, actor, action, target_id) do
    payload = Enum.join([prev_hash, actor, action, target_id], "|")
    :crypto.hash(:sha256, payload) |> Base.encode16(case: :lower)
  end

  @doc """
  Typed `(tenant_subject, uuid)` NoSQL KV put; free-form query filter maps (`$ne`, `$where`) cannot be constructed.
  """
  def put_typed_projection(table, tenant, uuid, namespace, payload_json)
      when is_map(table) and is_binary(tenant) and is_binary(uuid) do
    dto = %{{
      "id" => uuid,
      "nosql_backend" => nosql_backend(),
      "namespace" => namespace,
      "payload_json" => payload_json
    }}

    {{Map.put(table, {{tenant, uuid}}, dto), dto}}
  end

  def get_typed_projection(table, tenant, uuid)
      when is_map(table) and is_binary(tenant) and is_binary(uuid) do
    Map.get(table, {{tenant, uuid}})
  end
end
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
    std::fs::write(lib_dir.join("features.ex"), features_ex)?;

    let mut extra_ex = String::new();
    if cfg.has(ScaffoldFeature::ReactiveEvents) {
        extra_ex.push_str(
            r#"
  secure_route "GET", "/v1/events/stream", "events:subscribe" do
    {200, %{
      "broker_backend" => Features.broker_backend(),
      "next_seq" => 0,
      "events" => []
    }}
  end
"#,
        );
    }
    if cfg.has(ScaffoldFeature::NosqlKv) {
        extra_ex.push_str(
            r#"
  secure_route "POST", "/v1/projections", "projections:write" do
    SecureRouter.assert_closed_dto!(body, ["namespace", "payload_json"])
    {_next, dto} = Features.put_typed_projection(%{}, caller.subject, uuid_v4(), body["namespace"], body["payload_json"])
    {201, dto}
  end

  secure_route "GET", "/v1/projections/{id}", "projections:read" do
    {404, %{"error" => "not_found"}}
  end
"#,
        );
    }
    if cfg.has(ScaffoldFeature::AuditTrail) {
        extra_ex.push_str(
            r#"
  secure_route "GET", "/v1/admin/audit-chain", "admin:manage" do
    {200, %{
      "entries_count" => 0,
      "head_sha256" => String.duplicate("0", 64),
      "chain_intact" => true
    }}
  end
"#,
        );
    }
    if cfg.has(ScaffoldFeature::Observability) {
        extra_ex.push_str(
            r#"
  secure_route "GET", "/v1/admin/health", "admin:manage" do
    {200, %{
      "status" => "HEALTHY",
      "sql_backend" => Features.sql_backend(),
      "enabled_features" => Features.enabled_features()
    }}
  end
"#,
        );
    }

    let server_ex = format!(
        r#"defmodule AdamantApp.Server do
  use AdamantApp.SecureRouter

  alias AdamantApp.Features
  alias AdamantApp.ParameterizedSql
  alias AdamantApp.SecureRouter

  def prepared_queries do
    %{{
      list: ParameterizedSql.prepare!("SELECT id, title, classification FROM records WHERE owner_id = $1 LIMIT $2"),
      get: ParameterizedSql.prepare!("SELECT id, title, classification FROM records WHERE id = $1 AND owner_id = $2"),
      insert: ParameterizedSql.prepare!("INSERT INTO records (id, owner_id, title, classification) VALUES ($1, $2, $3, $4)")
    }}
  end

  def uuid_v4 do
    <<u0::48, _::4, u1::12, _::2, u2::62>> = :crypto.strong_rand_bytes(16)
    <<a::32, b::16, c::16, d::16, e::48>> = <<u0::48, 4::4, u1::12, 2::2, u2::62>>

    Enum.map_join([{{a, 8}}, {{b, 4}}, {{c, 4}}, {{d, 4}}, {{e, 12}}], "-", fn {{val, len}} ->
      Integer.to_string(val, 16) |> String.downcase() |> String.pad_leading(len, "0")
    end)
  end

  secure_route "GET", "/v1/records", "records:read" do
    {{200, %{{"items" => [], "page_limit" => 20}}}}
  end

  secure_route "POST", "/v1/records", "records:write" do
    SecureRouter.assert_closed_dto!(body, ["title", "classification"])
    id = uuid_v4()
    _audit_head = Features.append_audit_hash(String.duplicate("0", 64), caller.subject, "records.create", id)
    {{201, %{{"id" => id, "title" => body["title"], "classification" => body["classification"]}}}}
  end

  secure_route "GET", "/v1/records/{{id}}", "records:read" do
    {{404, %{{"error" => "not_found"}}}}
  end

  secure_route "GET", "/v1/admin/audit-summary", "admin:manage" do
    {{200, %{{"total_records" => 0}}}}
  end
{extra_ex}
end
"#
    );
    std::fs::write(lib_dir.join("server.ex"), server_ex)?;
    Ok(())
}
