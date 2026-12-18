defmodule RsolvCore.VerifyPlanV3PropertyTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias RsolvCore.{ChangeSet, VerifyPlan}

  @sha String.duplicate("a", 40)

  # Verbatim from verify_plan_test.exs (private there; rsolv_core compiles no test/support).
  defp entries do
    [
      %{
        "path" => "src/app.js",
        "op" => "modify",
        "base_mode" => "100644",
        "base_blob_sha" => @sha,
        "mode" => "100644",
        "new_blob_sha" => String.duplicate("c", 40)
      },
      %{
        "path" => "test/app.test.js",
        "op" => "add",
        "base_mode" => nil,
        "base_blob_sha" => nil,
        "mode" => "100644",
        "new_blob_sha" => @sha
      }
    ]
  end

  defp digest(json), do: json |> ChangeSet.from_json() |> elem(1) |> ChangeSet.digest()

  defp plan(overrides) do
    Map.merge(
      %{
        "v" => 1,
        "framework" => "jest",
        "install" => [],
        "prepare" => [],
        "test" => [
          "npx",
          "--no-install",
          "jest",
          "--ci",
          "--json",
          "--outputFile=/tmp/rsolv-report/report.json",
          "--runTestsByPath",
          "test/app.test.js"
        ],
        "report" => %{
          "format" => "jest_json",
          "argv" => ["cat", "--", "/tmp/rsolv-report/report.json"]
        },
        "install_timeout_s" => 1_800,
        "test_timeout_s" => 900,
        "change_set" => entries(),
        "change_set_digest" => digest(entries()),
        "red_paths" => ["test/app.test.js"],
        "red_digest" => digest([Enum.at(entries(), 1)]),
        "policy_version" => "2026-11-v1"
      },
      overrides
    )
  end

  defp v3(services),
    do: plan(%{"v" => 3, "test_prepare" => [], "env" => %{}, "services" => services})

  # The plan §4 contract, written out here rather than read from
  # RsolvCore.Sidecars, so a change to the table or the decoder must change this too.
  @pinned %{"postgres" => [15, 16, 17, 18]}
  @keys ~w(aliases db kind major port user)

  defp valid_services?(services) when is_list(services) and length(services) <= 1,
    do: Enum.all?(services, &valid_service?/1)

  defp valid_services?(_services), do: false

  defp valid_service?(%{} = s) do
    Enum.sort(Map.keys(s)) == @keys and pinned?(s["kind"], s["major"]) and port?(s["port"]) and
      pg_name?(s["user"]) and (s["db"] == nil or pg_name?(s["db"])) and aliases?(s["aliases"])
  end

  defp valid_service?(_service), do: false

  defp pinned?(kind, major), do: is_integer(major) and major in Map.get(@pinned, kind, [])

  defp port?(port), do: is_integer(port) and port >= 1024 and port <= 65_535

  defp aliases?(aliases) when is_list(aliases) and length(aliases) <= 4,
    do: Enum.all?(aliases, &label?/1) and length(Enum.uniq(aliases)) == length(aliases)

  defp aliases?(_aliases), do: false

  defp pg_name?(name), do: is_binary(name) and Regex.match?(~r/\A[a-z_][a-z0-9_]{0,62}\z/, name)

  defp label?(label),
    do: is_binary(label) and Regex.match?(~r/\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/, label)

  # Each field is mostly valid, sometimes just past the contract's edge and
  # rarely any term, so both verdicts are common (about half accepted).
  defp field(valid, edge), do: frequency([{16, valid}, {2, edge}, {1, junk()}])

  defp name do
    field(
      string(Enum.concat([?a..?z, ?0..?9, [?_]]), min_length: 1, max_length: 63)
      |> filter(&(&1 =~ ~r/\A[a-z_]/)),
      one_of([
        string(Enum.concat([?a..?z, [?_, ?A, ?-, ?;]]), max_length: 66),
        constant(String.duplicate("u", 64))
      ])
    )
  end

  defp label, do: string(Enum.concat([?a..?c, [?-]]), min_length: 1, max_length: 3)

  defp field("kind"), do: field(constant("postgres"), member_of(["mysql", "Postgres", nil]))
  defp field("major"), do: field(integer(15..18), member_of([14, 19, 16.0, "16"]))
  defp field("port"), do: field(integer(1024..65_535), member_of([1023, 65_536, 5432.0, "5432"]))
  defp field("user"), do: name()
  defp field("db"), do: one_of([constant(nil), name()])

  defp field("aliases") do
    field(
      uniq_list_of(string(Enum.concat(?a..?z, ?0..?9), min_length: 1, max_length: 10),
        max_length: 4
      ),
      list_of(one_of([label(), string(?a..?c, length: 64), constant("a.b")]), max_length: 6)
    )
  end

  defp service do
    entry = fixed_map(Map.new(@keys, &{&1, field(&1)}))

    frequency([
      {8, entry},
      {1, bind(entry, fn s -> map(member_of(@keys), &Map.delete(s, &1)) end)},
      {1, bind(entry, fn s -> map(junk(), &Map.put(s, "extra", &1)) end)},
      {1, map_of(string(:printable, max_length: 8), junk(), max_length: 8)},
      {1, junk()}
    ])
  end

  # Small terms: nested inside maps inside lists, full-size ones take minutes.
  defp junk, do: resize(term(), 6)

  defp services, do: frequency([{8, list_of(service(), max_length: 2)}, {1, junk()}])

  defp decoded(s),
    do: %{
      kind: s["kind"],
      major: s["major"],
      user: s["user"],
      db: s["db"],
      port: s["port"],
      aliases: s["aliases"]
    }

  property "decodes exactly the services the §4 contract allows, and never raises" do
    check all(services <- services(), max_runs: 500) do
      case {valid_services?(services), VerifyPlan.decode(v3(services))} do
        {true, {:ok, %VerifyPlan{services: got}}} ->
          assert got == Enum.map(services, &decoded/1)

        {false, {:error, :invalid_plan}} ->
          :ok

        mismatch ->
          flunk("contract and decode disagree on #{inspect(services)}: #{inspect(mismatch)}")
      end
    end
  end
end
