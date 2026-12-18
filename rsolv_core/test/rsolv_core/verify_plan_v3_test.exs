defmodule RsolvCore.VerifyPlanV3Test do
  use ExUnit.Case, async: true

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

  @pg %{
    "kind" => "postgres",
    "major" => 16,
    "user" => "postgres",
    "db" => "app_test",
    "port" => 5432,
    "aliases" => ["postgres"]
  }

  defp v3(services, overrides \\ %{}),
    do:
      plan(
        Map.merge(
          %{"v" => 3, "test_prepare" => [], "env" => %{}, "services" => services},
          overrides
        )
      )

  describe "decode/1, plan v3 (sidecar services)" do
    test "decodes a service into the struct" do
      assert {:ok,
              %VerifyPlan{
                services: [
                  %{
                    kind: "postgres",
                    major: 16,
                    user: "postgres",
                    db: "app_test",
                    port: 5432,
                    aliases: ["postgres"]
                  }
                ]
              }} = VerifyPlan.decode(v3([@pg]))
    end

    test "decodes no services as services: []" do
      assert {:ok, %VerifyPlan{services: []}} = VerifyPlan.decode(v3([]))
    end

    test "decodes v1 and v2 with services: []" do
      assert {:ok, %VerifyPlan{services: []}} = VerifyPlan.decode(plan(%{"v" => 1}))

      assert {:ok, %VerifyPlan{services: []}} =
               VerifyPlan.decode(plan(%{"v" => 2, "test_prepare" => [], "env" => %{}}))
    end

    test "keeps v2's members: test_prepare and env decode as in v2" do
      steps = [["bundle", "exec", "rake", "db:prepare"]]

      assert {:ok, %VerifyPlan{test_prepare: ^steps, env: %{"RAILS_ENV" => "test"}}} =
               VerifyPlan.decode(
                 v3([@pg], %{"test_prepare" => steps, "env" => %{"RAILS_ENV" => "test"}})
               )
    end

    test "accepts every pinned major and the port bounds" do
      for major <- [15, 16, 17, 18], port <- [1024, 65_535] do
        assert {:ok, %VerifyPlan{services: [%{major: ^major, port: ^port}]}} =
                 VerifyPlan.decode(v3([%{@pg | "major" => major, "port" => port}]))
      end
    end

    test "accepts a null db, no aliases, and four aliases" do
      assert {:ok, %{services: [%{db: nil, aliases: []}]}} =
               VerifyPlan.decode(v3([%{@pg | "db" => nil, "aliases" => []}]))

      assert {:ok, %{services: [%{aliases: ~w(db pg postgres a-1)}]}} =
               VerifyPlan.decode(v3([%{@pg | "aliases" => ~w(db pg postgres a-1)}]))
    end
  end

  describe "decode/1, a v3 service is refused" do
    for {name, bad} <- [
          unknown_kind: %{"kind" => "mysql"},
          kind_case: %{"kind" => "Postgres"},
          kind_null: %{"kind" => nil},
          unpinned_major: %{"major" => 19},
          eol_major: %{"major" => 14},
          string_major: %{"major" => "16"},
          float_major: %{"major" => 16.0},
          low_port: %{"port" => 1023},
          high_port: %{"port" => 65_536},
          string_port: %{"port" => "5432"},
          float_port: %{"port" => 5432.0},
          user_shape: %{"user" => "Postgres"},
          user_null: %{"user" => nil},
          user_too_long: %{"user" => String.duplicate("u", 64)},
          db_shape: %{"db" => "x;drop"},
          db_empty: %{"db" => ""},
          db_integer: %{"db" => 1},
          alias_shape: %{"aliases" => ["-bad"]},
          alias_empty: %{"aliases" => [""]},
          alias_upper: %{"aliases" => ["Postgres"]},
          alias_dot: %{"aliases" => ["db.local"]},
          alias_too_long: %{"aliases" => [String.duplicate("a", 64)]},
          alias_integer: %{"aliases" => [1]},
          alias_dup: %{"aliases" => ["pg", "pg"]},
          five_aliases: %{"aliases" => ~w(a b c d e)},
          aliases_string: %{"aliases" => "postgres"},
          extra_key: %{"image" => "evil/postgres"},
          digest_key: %{"digest" => "sha256:" <> String.duplicate("0", 64)}
        ] do
      test "refuses #{name}" do
        assert VerifyPlan.decode(v3([Map.merge(@pg, unquote(Macro.escape(bad)))])) ==
                 {:error, :invalid_plan}
      end
    end

    for key <- ~w(kind major user db port aliases) do
      test "refuses a service without #{key}" do
        assert VerifyPlan.decode(v3([Map.delete(@pg, unquote(key))])) == {:error, :invalid_plan}
      end
    end

    for {name, services} <- [
          null: nil,
          string: "postgres",
          map: %{"0" => %{}},
          null_entry: [nil],
          list_entry: [[]]
        ] do
      test "refuses services as #{name}" do
        assert VerifyPlan.decode(v3(unquote(Macro.escape(services)))) == {:error, :invalid_plan}
      end
    end

    test "refuses two services in Phase 1, even on distinct ports" do
      assert VerifyPlan.decode(v3([@pg, %{@pg | "port" => 5433}])) == {:error, :invalid_plan}
    end
  end

  describe "decode/1, the v3 plan shape" do
    test "refuses services on v1 and v2" do
      assert VerifyPlan.decode(plan(%{"v" => 1, "services" => []})) == {:error, :invalid_plan}

      assert VerifyPlan.decode(
               plan(%{"v" => 2, "test_prepare" => [], "env" => %{}, "services" => []})
             ) ==
               {:error, :invalid_plan}
    end

    test "refuses v3 without services, test_prepare or env" do
      for key <- ~w(services test_prepare env) do
        assert VerifyPlan.decode(Map.delete(v3([@pg]), key)) == {:error, :invalid_plan}, key
      end
    end

    test "refuses an extra member" do
      assert VerifyPlan.decode(Map.put(v3([@pg]), "sidecars", [])) == {:error, :invalid_plan}
    end

    test "keeps v2's env allowlist: no DATABASE_URL, PATH or PG* through the plan" do
      for key <- ~w(DATABASE_URL PATH PGHOST PGCLUSTER PGPASSWORD) do
        assert VerifyPlan.decode(v3([@pg], %{"env" => %{key => "test"}})) ==
                 {:error, :invalid_plan},
               key
      end
    end

    test "keeps v2's argv rules on test_prepare" do
      assert VerifyPlan.decode(v3([@pg], %{"test_prepare" => [["sh", "-c", "id"]]})) ==
               {:error, :invalid_plan}
    end

    test "keeps the change-set checks" do
      assert VerifyPlan.decode(v3([@pg], %{"change_set_digest" => String.duplicate("0", 64)})) ==
               {:error, :invalid_plan}
    end
  end
end
