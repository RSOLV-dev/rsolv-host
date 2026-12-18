defmodule RsolvHost.Roles.ScanTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  import RsolvHost.PlatformStub, only: [body: 1]

  alias RsolvHost.{FakeExec, Frame, GitHub, Oidc, Platform}
  alias RsolvHost.Roles.Scan

  @moduletag :tmp_dir
  @run "0b0e5f7c-7d3c-4d8e-9a55-3f6f1b0c2a11"

  setup %{tmp_dir: dir} do
    workspace = Path.join(dir, "checkout")
    File.mkdir_p!(workspace)
    {:ok, io} = StringIO.open("")
    Req.Test.stub(Oidc, &Req.Test.json(&1, %{value: "e30.e30.sig"}))

    env = %{
      "RUNNER_TEMP" => dir,
      "GITHUB_WORKSPACE" => workspace,
      "GITHUB_RUN_ID" => "41",
      "GITHUB_REPOSITORY" => "acme/app",
      "GITHUB_TOKEN" => "ghs_test",
      "GITHUB_OUTPUT" => Path.join(dir, "output"),
      "ACTIONS_ID_TOKEN_REQUEST_URL" => "https://token.actions.example/id?v=1",
      "ACTIONS_ID_TOKEN_REQUEST_TOKEN" => "t"
    }

    %{env: env, io: io}
  end

  defp platform do
    test = self()

    Req.Test.stub(Platform, fn conn ->
      case conn.request_path do
        "/api/v1/runs/token" ->
          {body, conn} = body(conn)
          send(test, {:exchanged, body})

          Req.Test.json(conn, %{
            token: "rsolv_rt_scanAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            expires_at: "2099-01-01T00:00:00Z",
            protocol_version: 1
          })

        "/api/v1/runs/register" ->
          {body, conn} = body(conn)
          send(test, {:registered, body})

          Req.Test.json(conn, %{
            pipeline_run_id: @run,
            base_sha: String.duplicate("b", 40),
            target_branch: "main"
          })
      end
    end)
  end

  defp github(status \\ 201) do
    Req.Test.stub(GitHub, fn conn ->
      conn
      |> Plug.Conn.put_status(status)
      |> Req.Test.json(%{number: 7, html_url: "https://github.com/acme/app/issues/7"})
    end)
  end

  # The scanner: reads the config frame, files issues for `titles`, then reports done.
  defp scanner(titles, extra \\ %{}) do
    test = self()

    sim =
      spawn_link(fn ->
        receive do: ({:command, config} -> send(test, {:config, config}))

        numbers =
          for title <- titles do
            issue = %{"title" => title, "body" => "b", "labels" => ["rsolv:detected"]}

            send(
              test,
              {self(), {:data, Frame.encode(%{"call" => "create_issue", "args" => issue})}}
            )

            receive do: ({:command, reply} ->
                           reply |> Frame.decode(1_000_000) |> elem(1) |> get_in(["ok", "number"]))
          end

        issues = for n <- numbers, do: %{"number" => n, "cwe_id" => "CWE-89"}

        done = %{
          "issues" => issues,
          "manifest_files" => %{"Gemfile" => "x"},
          "files_scanned" => 12
        }

        done = Map.merge(done, extra)

        send(test, {self(), {:data, Frame.encode(%{"call" => "done", "args" => done})}})
      end)

    FakeExec.script([
      {fn {"docker", ["exec" | args], _} -> List.last(args) == "scan" end, {:ok, sim}}
    ])
  end

  defp deps(context), do: [io: context.io, probe: fn _ip -> :ok end]

  defp outputs(context), do: File.read!(context.env["GITHUB_OUTPUT"])

  describe "run/3" do
    test "files the scanner's issues and registers them", context do
      platform()
      github()
      scanner(["SQL injection in a.rb:3"])

      assert Scan.run(%{max_issues: 2}, context.env, deps(context)) == :ok

      assert_received {:exchanged, %{"issue" => nil}}
      assert [{"cp", ["-a", "--", _, copy], _} | _] = FakeExec.calls()
      assert copy == Path.join([context.tmp_dir, "rsolv", "scan"])

      assert {"docker", ["run", "-d", "--name", "rsolv-41-scan", "--network", "none" | _], _} =
               Enum.find(FakeExec.calls(), &match?({"docker", ["run" | _], _}, &1))

      assert {"docker",
              [
                "exec",
                "-i",
                "rsolv-41-scan",
                "timeout",
                "-k",
                "10",
                "1800",
                "rsolv-sandbox",
                "scan"
              ], _} =
               Enum.find(FakeExec.calls(), &match?({"docker", ["exec" | _], _}, &1))

      assert_received {:config, config}

      assert Frame.decode(config, 1_000) ==
               {:ok,
                %{
                  "repository" => "acme/app",
                  "max_issues" => 2,
                  "issue_label" => "rsolv:detected"
                }, ""}

      assert_received {:registered,
                       %{
                         "issues" => [%{"number" => 7, "cwe_id" => "CWE-89"}],
                         "manifest_files" => %{"Gemfile" => "x"},
                         "files_scanned" => 12
                       }}

      assert outputs(context) == "pipeline_run_id=#{@run}\nissues=[7]\n"
      assert {"docker", ["rm", "-f", id], _} = List.last(FakeExec.calls())
      assert id == FakeExec.docker_id("rsolv-41-scan")
    end

    test "with no findings, registers nothing and outputs no issues", context do
      platform()
      github()
      scanner([])

      assert Scan.run(%{}, context.env, deps(context)) == :ok
      refute_received {:registered, _}
      assert outputs(context) == "issues=[]\n"
    end

    test "defaults to 3 issues, and refuses more than 50", context do
      platform()
      github()
      scanner([])

      assert Scan.run(%{}, context.env, deps(context)) == :ok
      assert_received {:config, config}
      assert {:ok, %{"max_issues" => 3}, ""} = Frame.decode(config, 1_000)

      assert Scan.run(%{max_issues: 51}, context.env, deps(context)) == {:error, :usage}
      assert Scan.run(%{max_issues: 0}, context.env, deps(context)) == {:error, :usage}
    end

    test "when GitHub refuses to create an issue, fails as configuration", context do
      platform()
      github(403)
      scanner(["SQL injection in a.rb:3"])

      result = Scan.run(%{}, context.env, deps(context))

      assert result == {:error, {:github, 403, :forbidden}}
      assert RsolvHost.Outcome.exit_code(result) == 2
      refute_received {:registered, _}
    end
  end

  describe "run/3 relays the scan's ci_workflows (RFC-151 §5.2)" do
    test "a valid listing reaches the register body unchanged", context do
      platform()
      github()
      listing = [%{"path" => ".github/workflows/ci.yml", "bytes" => 120}]
      scanner(["SQL injection in a.rb:3"], %{"ci_workflows" => listing})

      assert Scan.run(%{}, context.env, deps(context)) == :ok
      assert_received {:registered, %{"ci_workflows" => ^listing}}
    end

    test "null is relayed as null, never as an empty listing", context do
      platform()
      github()
      scanner(["SQL injection in a.rb:3"], %{"ci_workflows" => nil})

      assert Scan.run(%{}, context.env, deps(context)) == :ok
      assert_received {:registered, %{"ci_workflows" => nil}}
    end

    test "an absent key is relayed as null (an older sandbox): unknown, not dropped", context do
      platform()
      github()
      scanner(["SQL injection in a.rb:3"])

      assert Scan.run(%{}, context.env, deps(context)) == :ok
      assert_received {:registered, %{"ci_workflows" => nil}}
    end

    test "an invalid listing is relayed as null, and registration still succeeds", context do
      platform()
      github()
      scanner(["SQL injection in a.rb:3"], %{"ci_workflows" => [%{"path" => "../x.yml"}]})

      assert Scan.run(%{}, context.env, deps(context)) == :ok
      assert_received {:registered, %{"ci_workflows" => nil}}
      assert outputs(context) == "pipeline_run_id=#{@run}\nissues=[7]\n"
    end
  end

  describe "ci_workflows/1" do
    defp wf(name, bytes), do: %{"path" => ".github/workflows/" <> name, "bytes" => bytes}

    test "accepts up to 64 files, whatever their sizes: T24 bounds them with its own reasons" do
      sixty_four = for i <- 1..64, do: wf("w#{i}.yaml", 0)
      assert Scan.ci_workflows(sixty_four) == sixty_four
      assert Scan.ci_workflows([]) == []

      # Over the platform's probe bounds (16 files, 64 KiB each, 512 KiB in all), relayed as is,
      # so T24 can refuse ci_workflows_too_many / ci_workflows_too_large, not ci_workflows_unknown.
      seventeen_large = for i <- 1..17, do: wf("w#{i}.yml", 64 * 1024 + 1)
      assert Scan.ci_workflows(seventeen_large) == seventeen_large
      huge = [wf("ci.yml", 10 * 1024 * 1024 * 1024)]
      assert Scan.ci_workflows(huge) == huge
    end

    test "a 65th file is null" do
      assert Scan.ci_workflows(for(i <- 1..65, do: wf("w#{i}.yml", 0))) == nil
    end

    test "a malformed entry makes the whole listing null, never a shorter listing" do
      # A distinct path, so the uniqueness check can never mask the guard under test.
      good = wf("good.yml", 1)

      for bad <- [
            wf("../ci.yml", 1),
            wf("nested/ci.yml", 1),
            wf("ci.json", 1),
            wf("ü.yml", 1),
            wf(<<0xFF, ".yml">>, 1),
            wf("ci.yml\n", 1),
            wf(String.duplicate("a", 101) <> ".yml", 1),
            %{"path" => "x/.github/workflows/ci.yml", "bytes" => 1},
            wf("ci.yml", -1),
            wf("ci.yml", 1.0),
            wf("ci.yml", "1"),
            wf("ci.yml", nil),
            Map.put(wf("ci.yml", 1), "sha", "x"),
            %{"path" => ".github/workflows/ci.yml"},
            %{path: ".github/workflows/ci.yml", bytes: 1},
            [".github/workflows/ci.yml", 1],
            ".github/workflows/ci.yml",
            nil
          ] do
        assert Scan.ci_workflows([good, bad]) == nil, inspect(bad)
      end
    end

    test "a duplicated path is null: the count and total would be wrong" do
      assert Scan.ci_workflows([wf("ci.yml", 1), wf("ci.yml", 1)]) == nil
    end

    test "anything but a list is null" do
      for v <- [nil, %{}, "[]", 0, true, [wf("ci.yml", 1) | :tail], wf("ci.yml", 1)] do
        assert Scan.ci_workflows(v) == nil
      end
    end

    property "never raises, and answers null or its input" do
      check all(v <- term(), max_runs: 500) do
        assert Scan.ci_workflows(v) in [nil, v]
      end
    end

    property "valid listings pass unchanged; one malformed entry anywhere makes it null" do
      name =
        string(Enum.concat([?a..?z, ?A..?Z, ?0..?9, [?., ?_, ?\s, ?-]]),
          min_length: 1,
          max_length: 20
        )

      entry =
        gen(all(n <- name, ext <- member_of([".yml", ".yaml"]), b <- integer(0..4096)),
          do: wf(n <> ext, b)
        )

      bad =
        one_of([
          map(term(), &%{"path" => ".github/workflows/ci.yml", "bytes" => &1})
          |> filter(&(not is_integer(&1["bytes"]) or &1["bytes"] < 0)),
          map(string(:printable, min_length: 1), &wf("../" <> &1 <> ".yml", 1)),
          map(binary(min_length: 1), &wf(&1, 1)) |> filter(&(not (&1["path"] =~ ~r/\.ya?ml\z/))),
          map(term(), &Map.put(wf("ci.yml", 1), "extra", &1)),
          term() |> filter(&(not is_map(&1)))
        ])

      check all(
              entries <- uniq_list_of(entry, uniq_fun: & &1["path"], max_length: 15),
              b <- bad,
              at <- integer(0..length(entries))
            ) do
        assert Scan.ci_workflows(entries) == entries
        assert Scan.ci_workflows(List.insert_at(entries, at, b)) == nil
      end
    end
  end
end
