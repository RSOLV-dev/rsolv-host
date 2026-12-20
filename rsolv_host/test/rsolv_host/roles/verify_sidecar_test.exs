defmodule RsolvHost.Roles.VerifySidecarTest do
  # RFC-151 T10: the verify role runs each side with a sealed sidecar (§2.4).
  use ExUnit.Case, async: true

  import ExUnit.CaptureIO, only: [capture_io: 1]
  import RsolvHost.PlatformStub

  alias RsolvCore.ChangeSet
  alias RsolvHost.{Exec, FakeExec, Oidc, Outcome, Platform}
  alias RsolvHost.Roles.Verify

  @moduletag :tmp_dir

  @exported_green_death Path.expand(
                          "../../fixtures/exported/verification_sandbox_died_green.json",
                          __DIR__
                        )
  @exported_rails_pg Path.expand("../../fixtures/exported/verification_rails_pg.json", __DIR__)
  @run "0b0e5f7c-7d3c-4d8e-9a55-3f6f1b0c2a11"
  @source "eval(x)\n"
  @fixed "String(x)\n"
  @test "test('x', () => {});\n"
  @policy "2026-11-v1"
  @side "rsolv-41-2-7-verify-"
  @image_id "sha256:" <> String.duplicate("ab", 32)
  @evidence_out "170012 #{String.duplicate("1", 64)} #{String.duplicate("2", 64)}\n"
  @ns_format "{{.HostConfig.PidMode}}|{{.HostConfig.IpcMode}}|{{.HostConfig.NetworkMode}}"
  @test_format "{{.State.Running}} {{.State.OOMKilled}} {{.State.ExitCode}}"
  @sidecar_format "{{.State.Running}} {{.State.ExitCode}} {{.RestartCount}}"
  @path "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
  @meminfo "MemTotal:       16000000 kB\n"
  @events "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\n"
  @oom_events "low 0\nhigh 0\nmax 4123\noom 1\noom_kill 1\noom_group_kill 0\n"
  # TEST's PID 1 per side, as `docker inspect -f {{.State.Pid}}` answers it.
  @test_pids %{"red" => "4101", "green" => "4102"}

  defp change_set do
    [
      %{
        "path" => "src/a.js",
        "op" => "modify",
        "base_mode" => "100644",
        "base_blob_sha" => ChangeSet.blob_sha(@source),
        "mode" => "100644",
        "new_blob_sha" => ChangeSet.blob_sha(@fixed)
      },
      %{
        "path" => "test/a.test.js",
        "op" => "add",
        "base_mode" => nil,
        "base_blob_sha" => nil,
        "mode" => "100644",
        "new_blob_sha" => ChangeSet.blob_sha(@test)
      }
    ]
  end

  defp digest(json), do: json |> ChangeSet.from_json() |> elem(1) |> ChangeSet.digest()

  defp plan_v2 do
    %{
      "v" => 2,
      "framework" => "jest",
      "install" => [["npx", "--yes", "npm@10", "ci"]],
      "prepare" => [],
      "test_prepare" => [["rm", "-f", "--", "/tmp/r.json"]],
      "env" => %{"RAILS_ENV" => "test"},
      "test" => ["npx", "--no-install", "jest", "--ci", "--json", "--outputFile=/tmp/r.json"],
      "report" => %{"format" => "jest_json", "argv" => ["cat", "--", "/tmp/r.json"]},
      "install_timeout_s" => 60,
      "test_timeout_s" => 60,
      "change_set" => change_set(),
      "change_set_digest" => digest(change_set()),
      "red_paths" => ["test/a.test.js"],
      "red_digest" => digest([Enum.at(change_set(), 1)]),
      "policy_version" => @policy
    }
  end

  defp plan_v3 do
    Map.merge(plan_v2(), %{
      "v" => 3,
      "services" => [
        %{
          "kind" => "postgres",
          "major" => 17,
          "user" => "postgres",
          "db" => nil,
          "port" => 5432,
          "aliases" => ["postgres", "db"]
        }
      ]
    })
  end

  defp verdict do
    %{
      status: "accepted",
      reasons: [],
      flags: [],
      change_set_digest: plan_v2()["change_set_digest"],
      red_digest: plan_v2()["red_digest"],
      policy_version: @policy
    }
  end

  defp images,
    do: %{"src/a.js" => Base.encode64(@fixed), "test/a.test.js" => Base.encode64(@test)}

  defp git(dir, args) do
    env = [
      {"GIT_CONFIG_GLOBAL", "/dev/null"},
      {"GIT_CONFIG_NOSYSTEM", "1"},
      {"GIT_AUTHOR_NAME", "t"},
      {"GIT_AUTHOR_EMAIL", "t@example.com"},
      {"GIT_COMMITTER_NAME", "t"},
      {"GIT_COMMITTER_EMAIL", "t@example.com"}
    ]

    {out, 0} = System.cmd("git", args, cd: dir, env: env, stderr_to_stdout: true)
    String.trim(out)
  end

  setup %{tmp_dir: dir} do
    workspace = Path.join(dir, "checkout")
    File.mkdir_p!(Path.join(workspace, "src"))
    File.write!(Path.join(workspace, "src/a.js"), @source)
    git(workspace, ["init", "-q"])
    git(workspace, ["add", "-A"])
    git(workspace, ["commit", "-q", "-m", "base"])
    base = git(workspace, ["rev-parse", "HEAD"])

    {:ok, io} = StringIO.open("")
    Req.Test.stub(Oidc, &Req.Test.json(&1, %{value: "e30.e30.sig"}))

    env = %{
      "RUNNER_TEMP" => dir,
      "RUNNER_ENVIRONMENT" => "github-hosted",
      "GITHUB_WORKSPACE" => workspace,
      "GITHUB_RUN_ID" => "41",
      "GITHUB_RUN_ATTEMPT" => "2",
      "GITHUB_REPOSITORY" => "acme/app",
      "ACTIONS_ID_TOKEN_REQUEST_URL" => "https://token.actions.example/id?v=1",
      "ACTIONS_ID_TOKEN_REQUEST_TOKEN" => "t"
    }

    {:ok, entry} = RsolvCore.Sidecars.fetch("postgres", 17)
    %{env: env, io: io, base: base, entry: entry}
  end

  # The platform's verify endpoints, serving `plan`; every request is sent to
  # the test as {:request, name, body}.
  defp platform(context, plan) do
    test = self()

    answers = %{
      "touched-paths" => {200, %{paths: ["src/a.js", "test/a.test.js"], work_attempt: 1}},
      "base-facts" => {200, verdict()},
      "verify-plan" => {200, plan},
      "post-images" => {200, %{files: images()}},
      "verification" => {200, %{verification: "verify_error", reasons: ["sandbox"]}}
    }

    Req.Test.stub(Platform, fn conn ->
      case {conn.method, conn.request_path} do
        {"POST", "/api/v1/runs/token"} ->
          Req.Test.json(conn, Map.put(token(), :base_sha, context.base))

        {method, "/api/v1/runs/" <> @run <> "/issues/7/" <> name} ->
          answer(conn, method, name, answers[name], test)
      end
    end)
  end

  defp answer(conn, method, name, {status, json}, test) do
    {body, conn} = if method == "POST", do: body(conn), else: {nil, conn}
    send(test, {:request, name, body})
    conn |> Plug.Conn.put_status(status) |> Req.Test.json(json)
  end

  defp report(status) do
    JSON.encode!(%{
      "testResults" => [
        %{
          "name" => "/work/test/a.test.js",
          "status" => status,
          "assertionResults" => [%{"fullName" => "x", "status" => status}]
        }
      ]
    })
  end

  # A `docker exec -i`'s container, its `-e` values and its argv.
  defp exec_call({"docker", ["exec", "-i" | rest], _}), do: exec_rest(rest, [])
  defp exec_call(_call), do: nil

  defp exec_rest(["-e", value | rest], env), do: exec_rest(rest, [value | env])

  defp exec_rest([container, "timeout", "-k", _kill, _s | argv], env),
    do: {container, Enum.reverse(env), argv}

  defp exec_rest(_other, _env), do: nil

  defp in_test?(call, side) do
    match?({container, _env, _argv} when container == @side <> side <> "-test", exec_call(call))
  end

  defp in_build?(call) do
    case exec_call(call) do
      {container, _env, _argv} -> String.ends_with?(container, "-build")
      nil -> false
    end
  end

  defp runs?(call, exe), do: match?({_container, _env, [^exe | _]}, exec_call(call))

  defp test_id(side), do: FakeExec.docker_id(@side <> side <> "-test")
  defp side_of(id), do: if(id == test_id("red"), do: "red", else: "green")
  defp sidecar_name(side), do: @side <> side <> "-test-svc-postgres"
  defp sidecar_id(side), do: FakeExec.docker_id(sidecar_name(side))

  defp ok(output, status \\ 0), do: {:ok, %{status: status, output: output}}

  defp docker_version,
    do:
      JSON.encode!(%{
        "Server" => %{
          "Version" => "28.0.4",
          "Arch" => "amd64",
          "Components" => [%{"Name" => "runc", "Version" => "1.3.3"}]
        }
      })

  defp docker_info,
    do:
      JSON.encode!(%{
        "SecurityOptions" => ["name=apparmor", "name=seccomp,profile=builtin", "name=cgroupns"],
        "CgroupVersion" => "2"
      })

  # git and cp run for real; Docker answers as a runner that admits sidecars,
  # whose sidecar starts healthy and stays up, and whose RED test fails and
  # GREEN test passes. `overrides` come first.
  defp sandbox(context, overrides \\ []) do
    real = fn {exe, args, opts} -> Exec.run(exe, args, opts) end
    ref = context.entry.image <> "@" <> context.entry.digests["amd64"]

    FakeExec.script(
      overrides ++
        [
          {fn {exe, _, _} -> exe in ["env", "cp"] end, real},
          {fn {"docker", ["version", "--format", "{{json .}}"], _} -> true end,
           ok(docker_version())},
          {fn {"docker", ["info", "--format", "{{json .}}"], _} -> true end, ok(docker_info())},
          {fn {"docker", ["image", "inspect" | _], _} -> true end, ok("amd64 [\"#{ref}\"]\n")},
          {fn {"du", _, _} -> true end, ok("4096\t/c\n4096\t/h\n8192\ttotal\n")},
          {fn {"df", _, _} -> true end, ok("   Used  IUsed\n1000000 5000\n")},
          {fn {"docker", ["inspect", "--type", "container" | _], _} -> true end,
           fn {"docker", args, _} ->
             ok("Error response from daemon: No such container: #{List.last(args)}\n", 1)
           end},
          {fn {"docker", ["inspect", "--format", "{{json .Mounts}}", _], _} -> true end,
           ok("[]\n")},
          {fn {"docker", ["inspect", "--format", @ns_format, _], _} -> true end,
           fn {_, [_, _, _, id], _} ->
             if id in [test_id("red"), test_id("green")],
               do: ok("|private|none\n"),
               else:
                 ok(
                   "|private|container:" <>
                     if(id == sidecar_id("red"), do: test_id("red"), else: test_id("green")) <>
                     "\n"
                 )
           end},
          {fn {"docker", ["inspect", "--format", "{{json .Config.Env}}", _], _} -> true end,
           ok(~s(["PATH=#{@path}","HOME=/opt/home"]\n))},
          {fn {"docker", ["inspect", "--format", "{{.Image}}", _], _} -> true end,
           ok(@image_id <> "\n")},
          {fn {"docker", ["inspect", "-f", @test_format, _], _} -> true end,
           ok("true false 0\n")},
          {fn {"docker", ["inspect", "-f", @sidecar_format, _], _} -> true end, ok("true 0 0\n")},
          {fn {"docker", ["inspect", "-f", "{{.State.Pid}}", _], _} -> true end,
           fn {_, [_, _, _, id], _} -> ok(@test_pids[side_of(id)] <> "\n") end},
          {fn {"docker", ["exec", _id, "psql" | _], _} -> true end, ok(@evidence_out)},
          {fn {"docker", ["inspect", "-f", t, _], _} -> t =~ "bridge" end, ok("172.17.0.5")},
          {fn {"docker", ["inspect" | _], _} -> true end, ok("172.18.0.2")},
          {fn {"docker", ["exec" | args], _} -> List.last(args) == "bootstrap" end,
           ok(~s({"ok":true,"ecosystems":["node"],"log_tail":""}))},
          {&(runs?(&1, "npx") and "jest" in elem(&1, 1) and in_test?(&1, "red")), ok("FAIL", 1)},
          {&(runs?(&1, "npx") and "jest" in elem(&1, 1) and in_test?(&1, "green")), ok("PASS")},
          {&(runs?(&1, "cat") and in_test?(&1, "red")), ok(report("failed"))},
          {&(runs?(&1, "cat") and in_test?(&1, "green")), ok(report("passed"))}
        ]
    )
  end

  defp deps(context, extra \\ []),
    do:
      Keyword.merge(
        [
          io: context.io,
          probe: fn _ip -> :ok end,
          stat: &File.stat!/1,
          meminfo: fn -> {:ok, @meminfo} end,
          cgroup_read: cgroup_read(fn _side -> @events end)
        ],
        extra
      )

  # The host's cgroup reads: each side's TEST PID in its own docker scope,
  # whose memory.events is `events.(side)`.
  defp cgroup_read(events) do
    files =
      for {side, pid} <- @test_pids,
          scope = "/system.slice/docker-#{test_id(side)}.scope",
          file <- [
            {"/proc/#{pid}/cgroup", fn -> {:ok, "0::#{scope}\n"} end},
            {"/sys/fs/cgroup#{scope}/memory.events", fn -> {:ok, events.(side)} end}
          ],
          into: %{},
          do: file

    fn path -> Map.get(files, path, fn -> {:error, :enoent} end).() end
  end

  defp run_verify(context, plan, env \\ %{}) do
    platform(context, plan)
    Verify.run(%{issue: 7}, Map.merge(context.env, env), deps(context))
  end

  # The platform copies this file; on a difference it is rewritten here and
  # the test fails, so the change is committed deliberately.
  defp assert_exported(path, term) do
    expected =
      [term |> JSON.encode!() |> :json.decode() |> :json.format(), "\n"]
      |> IO.iodata_to_binary()

    unless File.read(path) == {:ok, expected} do
      File.mkdir_p!(Path.dirname(path))
      File.write!(path, expected)
      flunk("#{path} was stale and has been rewritten; review and commit it")
    end
  end

  defp posted_body(name) do
    receive do
      {:request, ^name, body} -> body
    after
      0 -> flunk("nothing posted to #{name}")
    end
  end

  defp posted?(name) do
    receive do
      {:request, ^name, _body} -> true
    after
      0 -> false
    end
  end

  defp docker_calls, do: for({"docker", args, _} <- FakeExec.calls(), do: args)

  defp index(calls, fun), do: Enum.find_index(calls, fun)

  # Whether `side`'s TEST exec of `stage` (:test_prepare or :test) has already run.
  defp waited?(side),
    do:
      Enum.member?(
        FakeExec.calls() |> Enum.map(&Tuple.delete_at(&1, 2)),
        {"docker", ["wait", sidecar_id(side)]}
      )

  defp after_exec?(stage, side) do
    Enum.any?(FakeExec.calls(), fn call ->
      in_test?(call, side) and
        case stage do
          :test_prepare -> runs?(call, "rm")
          :test_exec -> runs?(call, "npx")
        end
    end)
  end

  # TEST's inspect answers OOMKilled once `side`'s `stage` exec has run.
  defp oom_after(context, stage, side) do
    sandbox(context, [
      {fn {"docker", ["inspect", "-f", @test_format, id], _} -> id == test_id(side) end,
       fn _call ->
         if after_exec?(stage, side), do: ok("true true 0\n"), else: ok("true false 0\n")
       end}
    ])

    run_verify(context, plan_v3())
  end

  # The sidecar's inspect answers it exited once `side`'s `stage` exec has run.
  defp sidecar_dies_after(context, stage, side) do
    sandbox(context, [
      {fn {"docker", ["inspect", "-f", @sidecar_format, id], _} -> id == sidecar_id(side) end,
       fn _call ->
         if after_exec?(stage, side), do: ok("false 137 0\n"), else: ok("true 0 0\n")
       end}
    ])

    run_verify(context, plan_v3())
  end

  describe "admission (§2.5) and the pull (§2.3)" do
    test "a sidecar plan on a self-hosted runner is refused before any sandbox, exit 2, nothing posted",
         context do
      sandbox(context)
      result = run_verify(context, plan_v3(), %{"RUNNER_ENVIRONMENT" => "self-hosted"})

      assert result == {:error, {:sidecar_host_unsupported, "runner_environment"}}
      assert Outcome.exit_code(result) == 2

      assert {"docker", ["info" | _], _} =
               Enum.find(FakeExec.calls(), &match?({"docker", ["info" | _], _}, &1))

      refute Enum.any?(docker_calls(), &match?([c | _] when c in ["run", "pull", "create"], &1))
      refute posted?("verification")
    end

    test "the sidecar image is pulled by digest and checked before RED BUILD's disk baseline",
         context do
      sandbox(context)
      run_verify(context, plan_v3())

      ref = context.entry.image <> "@" <> context.entry.digests["amd64"]
      calls = FakeExec.calls()
      pull = index(calls, &match?({"docker", ["pull", "--platform", "linux/amd64", ^ref], _}, &1))
      checked = index(calls, &match?({"docker", ["image", "inspect" | _], _}, &1))
      first_du = index(calls, &match?({"du", _, _}, &1))
      first_run = index(calls, &match?({"docker", ["run" | _], _}, &1))

      assert pull < checked and checked < first_du and checked < first_run
    end

    test "a failed pull posts a sandbox error and starts nothing", context do
      sandbox(context, [{fn {"docker", ["pull" | _], _} -> true end, ok("denied", 1)}])

      assert run_verify(context, plan_v3()) == {:error, {:sidecar, :pull}}
      assert posted_body("verification")["error"] == "sandbox"
      refute Enum.any?(docker_calls(), &match?(["run" | _], &1))
    end
  end

  describe "each side's sidecar (§2.4)" do
    test "each side gets a fresh sidecar: created after TEST starts, in TEST's namespace, torn down before the next side",
         context do
      sandbox(context)
      run_verify(context, plan_v3())
      calls = docker_calls()

      names = for ["create", "--name", n | _] <- calls, do: n
      assert names == [sidecar_name("red"), sidecar_name("green")]

      for side <- ["red", "green"] do
        test_run =
          index(
            calls,
            &match?(["run", "-d", "--name", n | _] when n == @side <> side <> "-test", &1)
          )

        name = sidecar_name(side)
        create = index(calls, &match?(["create", "--name", ^name | _], &1))

        assert test_run < create

        create_args = Enum.at(calls, create)
        assert ["--network", "container:" <> test_id(side)] in Enum.chunk_every(create_args, 2, 1)
      end

      red_rm =
        index(
          calls,
          &(match?(["rm", "-f", "-v" | _], &1) and sidecar_id("red") in &1 and
              test_id("red") in &1)
        )

      green_build = index(calls, &match?(["run", "-d", "--name", @side <> "green-build" | _], &1))
      assert red_rm < green_build

      # No exec into a sidecar after TEST's first exec (case H11).
      for side <- ["red", "green"] do
        first_test_exec = index(FakeExec.calls(), &in_test?(&1, side))
        id = sidecar_id(side)

        assert FakeExec.calls()
               |> Enum.drop(first_test_exec)
               |> Enum.filter(&match?({"docker", ["exec", ^id | _], _}, &1)) ==
                 []
      end
    end

    test "the sidecar carries the run's labels, rsolv.instance included (the label sweep's only hold on it)",
         context do
      sandbox(context)
      run_verify(context, plan_v3())
      calls = docker_calls()

      [test_run | _] = for ["run", "-d", "--name", @side <> "red-test" | _] = c <- calls, do: c
      [create | _] = for ["create" | _] = c <- calls, do: c

      labels = fn args ->
        for [flag, value] <- Enum.chunk_every(args, 2, 1, :discard), flag == "--label", do: value
      end

      assert [instance] =
               Enum.filter(labels.(create), &String.starts_with?(&1, "rsolv.instance="))

      assert instance =~ ~r/\Arsolv.instance=[0-9a-f]{16}\z/
      assert Enum.sort(labels.(create)) == Enum.sort(labels.(test_run))
    end

    test "every TEST exec gets the host-derived env; BUILD never does", context do
      sandbox(context)
      run_verify(context, plan_v3())

      test_envs =
        for call <- FakeExec.calls(),
            in_test?(call, "red") or in_test?(call, "green"),
            do: elem(exec_call(call), 1)

      assert length(test_envs) == 6

      for env <- test_envs do
        assert "DATABASE_URL=postgres://postgres@127.0.0.1:5432" in env
        refute Enum.any?(env, &String.starts_with?(&1, "PGCLUSTER="))
        assert ("PATH=/usr/lib/postgresql/17/bin:" <> @path) in env
        assert "RAILS_ENV=test" in env
      end

      build_envs = for call <- FakeExec.calls(), in_build?(call), do: elem(exec_call(call), 1)
      assert build_envs != []

      for env <- build_envs,
          do: refute(Enum.any?(env, &String.starts_with?(&1, ["DATABASE_URL=", "PG", "PATH="])))
    end

    test "the judged body carries sidecar_evidence for both sides", context do
      sandbox(context)
      run_verify(context, plan_v3())

      assert %{
               "red" => %{"exit_code" => 1},
               "green" => %{"exit_code" => 0},
               "sidecar_evidence" => %{
                 "red" => [%{"kind" => "postgres", "image_id" => @image_id} = red],
                 "green" => [%{"kind" => "postgres"} = green]
               }
             } = body = posted_body("verification")

      assert red == green
      assert red["digest"] == context.entry.digests["amd64"]
      # The platform's record/4 takes this exact body (its T27).
      assert_exported(@exported_rails_pg, body)
    end

    test "a v2 plan's body and docker calls are unchanged (no sidecar_evidence, no pull, no create)",
         context do
      sandbox(context)
      run_verify(context, plan_v2())

      refute Map.has_key?(posted_body("verification"), "sidecar_evidence")

      refute Enum.any?(
               docker_calls(),
               &match?([c | _] when c in ["pull", "create", "version", "info"], &1)
             )

      for call <- FakeExec.calls(),
          in_test?(call, "red"),
          do: assert(elem(exec_call(call), 1) == ["RAILS_ENV=test"])
    end
  end

  describe "deaths are never results (§6)" do
    test "a TEST OOM after the test exec posts sandbox_died_red, never a side result", context do
      assert oom_after(context, :test_exec, "red") == {:error, {:test, :oom_killed}}

      assert posted_body("verification") |> Map.take(["error", "red", "green"]) == %{
               "error" => "sandbox_died_red"
             }
    end

    test "a TEST OOM after a test_prepare step is a death, not prepare_failed", context do
      oom_after(context, :test_prepare, "red")
      assert posted_body("verification")["error"] == "sandbox_died_red"
    end

    test "a sidecar death after the report exec is a death, never the read report", context do
      sandbox(context, [
        {fn {"docker", ["inspect", "-f", @sidecar_format, id], _} -> id == sidecar_id("red") end,
         fn _call ->
           if Enum.any?(FakeExec.calls(), &(runs?(&1, "cat") and in_test?(&1, "red"))),
             do: ok("false 137 0\n"),
             else: ok("true 0 0\n")
         end}
      ])

      assert run_verify(context, plan_v3()) == {:error, {:sidecar, :died}}
      assert posted_body("verification")["error"] == "sandbox_died_red"
    end

    test "with no report exec, a death after the test exec is still a death", context do
      plan = Map.put(plan_v3(), "report", %{"format" => "exunit_trace", "argv" => nil})

      sandbox(context, [
        {fn {"docker", ["inspect", "-f", @test_format, id], _} -> id == test_id("red") end,
         fn _call ->
           if after_exec?(:test_exec, "red"),
             do: ok("false true 137\n"),
             else: ok("true false 0\n")
         end}
      ])

      assert run_verify(context, plan) == {:error, {:test, :oom_killed}}
      assert posted_body("verification")["error"] == "sandbox_died_red"
    end

    # H8a: `pg_ctl stop -m immediate` kills the backend, so the test fails at
    # once, while the postmaster (the sidecar's PID 1) is still exiting; on CI
    # its stop landed ~33 ms after the host's check had read it running.
    test "a sidecar still dying when a failing test's checks ran is a death, never RED",
         context do
      sandbox(context, [
        {fn {"docker", ["wait", id], _} -> id == sidecar_id("red") end, ok("0\n")},
        {fn {"docker", ["inspect", "-f", @sidecar_format, id], _} -> id == sidecar_id("red") end,
         fn _call -> if waited?("red"), do: ok("false 0 0\n"), else: ok("true 0 0\n") end}
      ])

      assert run_verify(context, plan_v3()) == {:error, {:sidecar, :died}}

      assert posted_body("verification") |> Map.take(["error", "red"]) == %{
               "error" => "sandbox_died_red"
             }
    end

    test "with no report exec, the same", context do
      plan = Map.put(plan_v3(), "report", %{"format" => "exunit_trace", "argv" => nil})

      sandbox(context, [
        {fn {"docker", ["wait", id], _} -> id == sidecar_id("red") end, ok("0\n")},
        {fn {"docker", ["inspect", "-f", @sidecar_format, id], _} -> id == sidecar_id("red") end,
         fn _call -> if waited?("red"), do: ok("false 0 0\n"), else: ok("true 0 0\n") end}
      ])

      assert run_verify(context, plan) == {:error, {:sidecar, :died}}
      assert posted_body("verification")["error"] == "sandbox_died_red"
    end

    test "a failing side's live sidecar: the bounded wait runs out, and the result stands; a passing side never waits",
         context do
      sandbox(context, [
        {fn {"docker", ["wait", _id], _} -> true end, {:error, :timeout}}
      ])

      # The stubbed platform answers every judged body with verify_error.
      assert run_verify(context, plan_v3()) == {:error, :verify_error}
      body = posted_body("verification")
      assert %{"exit_code" => 1, "timed_out" => false} = body["red"]

      waits = for {"docker", ["wait", id], opts} <- FakeExec.calls(), do: {id, opts[:timeout_ms]}
      assert [{id, ms}] = waits
      assert id == sidecar_id("red")
      # min(2 s, the side's deadline - now): far from RED's deadline, the 2 s.
      assert ms in 1_900..2_000
    end

    test "the wait is clamped to the side's deadline when less than 2 s is left", context do
      sandbox(context, [{fn {"docker", ["wait", _id], _} -> true end, {:error, :timeout}}])
      platform(context, plan_v3())
      # stages = budget - 5 min reserve; RED gets half: about 1.6 s from the start.
      budget = 300_000 + 3_200
      Verify.run(%{issue: 7}, context.env, deps(context, budget_ms: budget))

      assert [{_id, ms} | _] =
               for(
                 {"docker", ["wait", id], opts} <- FakeExec.calls(),
                 do: {id, opts[:timeout_ms]}
               )

      assert ms in 1..1_600
    end

    test "a wait Docker can't answer is unknown state: the sandbox's error, never RED", context do
      sandbox(context, [
        {fn {"docker", ["wait", _id], _} -> true end,
         ok("Error response from daemon: No such container\n", 1)}
      ])

      assert run_verify(context, plan_v3()) == {:error, {:sandbox, :inspect}}
      assert posted_body("verification") |> Map.take(["error", "red"]) == %{"error" => "sandbox"}
    end

    test "a child OOM kill only the cgroup shows by the re-check is a death, never RED",
         context do
      plan = Map.put(plan_v3(), "report", %{"format" => "exunit_trace", "argv" => nil})
      sandbox(context, [{fn {"docker", ["wait", _id], _} -> true end, {:error, :timeout}}])
      platform(context, plan)
      events = fn side -> if side == "red" and waited?("red"), do: @oom_events, else: @events end

      assert Verify.run(%{issue: 7}, context.env, deps(context, cgroup_read: cgroup_read(events))) ==
               {:error, {:test, :oom_killed}}

      assert posted_body("verification") |> Map.take(["error", "red"]) == %{
               "error" => "sandbox_died_red"
             }
    end

    test "with no report exec, a child OOM kill Docker hasn't flagged yet is still a death, never RED",
         context do
      plan = Map.put(plan_v3(), "report", %{"format" => "exunit_trace", "argv" => nil})
      sandbox(context)
      platform(context, plan)

      events = fn side ->
        if side == "red" and after_exec?(:test_exec, "red"), do: @oom_events, else: @events
      end

      result =
        Verify.run(%{issue: 7}, context.env, deps(context, cgroup_read: cgroup_read(events)))

      assert posted_body("verification") |> Map.take(["error", "red", "green"]) == %{
               "error" => "sandbox_died_red"
             }

      assert result == {:error, {:test, :oom_killed}}
    end

    test "a cgroup that hit its limit without an OOM kill is no death: RED is posted", context do
      plan = Map.put(plan_v3(), "report", %{"format" => "exunit_trace", "argv" => nil})
      sandbox(context)
      platform(context, plan)
      limited = "low 0\nhigh 7\nmax 4123\noom 1\noom_kill 0\noom_group_kill 0\n"

      Verify.run(
        %{issue: 7},
        context.env,
        deps(context, cgroup_read: cgroup_read(fn _ -> limited end))
      )

      assert %{"red" => %{"exit_code" => 1}} = posted_body("verification")
    end

    test "a test_prepare step killed by TEST's OOM is a death, never prepare_failed", context do
      sandbox(context, [
        {&(runs?(&1, "rm") and in_test?(&1, "red")), ok("Killed", 137)},
        {fn {"docker", ["inspect", "-f", @test_format, id], _} -> id == test_id("red") end,
         fn _call ->
           if after_exec?(:test_prepare, "red"),
             do: ok("true true 0\n"),
             else: ok("true false 0\n")
         end}
      ])

      assert run_verify(context, plan_v3()) == {:error, {:test, :oom_killed}}
      assert posted_body("verification")["error"] == "sandbox_died_red"
    end

    test "a sidecar death after a test_prepare step on GREEN posts sandbox_died_green", context do
      assert sidecar_dies_after(context, :test_prepare, "green") == {:error, {:sidecar, :died}}
      body = posted_body("verification")
      assert body["error"] == "sandbox_died_green"
      # The platform's record/4 takes this exact body (its T26, case H24c).
      assert_exported(@exported_green_death, body)
    end

    test "an after-exec inspect off its grammar is the sandbox's error, never a death or a result",
         context do
      sandbox(context, [
        {fn {"docker", ["inspect", "-f", @sidecar_format, _], _} -> true end, ok("true 0\n")}
      ])

      assert run_verify(context, plan_v3()) == {:error, {:sandbox, :inspect}}
      assert posted_body("verification") |> Map.take(["error", "red"]) == %{"error" => "sandbox"}
    end

    test "deaths and inspect failures exit 4" do
      for reason <- [{:test, :oom_killed}, {:test, :died}, {:sidecar, :died}, {:sidecar, :mounts}],
          do: assert(Outcome.exit_code({:error, reason}) == 4, inspect(reason))
    end
  end

  describe "a sidecar that fails to start" do
    test "a .Mounts failure tears down the sidecar by ID and TEST, and confirms each gone",
         context do
      sandbox(context, [
        {fn {"docker", ["inspect", "--format", "{{json .Mounts}}", _], _} -> true end,
         ok(~s([{"Type":"volume"}]\n))}
      ])

      assert run_verify(context, plan_v3()) == {:error, {:sidecar, :mounts}}
      assert posted_body("verification")["error"] == "sandbox"
      calls = docker_calls()

      rm = index(calls, &(&1 == ["rm", "-f", "-v", sidecar_id("red"), test_id("red")]))
      assert is_integer(rm)

      for id <- [sidecar_id("red"), test_id("red")] do
        inspect =
          index(
            calls,
            &match?(["inspect", "--type", "container", "--format", "{{.Id}}", ^id], &1)
          )

        assert inspect > rm
      end

      refute Enum.any?(calls, &match?(["run", "-d", "--name", @side <> "green-build" | _], &1))
    end

    for {step, matcher} <- [
          {"test_path",
           quote(
             do: fn {"docker", ["inspect", "--format", "{{json .Config.Env}}", _], _} -> true end
           )},
          {"Sidecar.start", quote(do: fn {"docker", ["create" | _], _} -> true end)}
        ] do
      test "a raise in #{step} still removes TEST and the named sidecar", context do
        sandbox(context, [{unquote(matcher), fn _call -> raise "boom" end}])

        assert_raise RuntimeError, "boom", fn -> run_verify(context, plan_v3()) end

        assert Enum.any?(
                 docker_calls(),
                 &(&1 == ["rm", "-f", "-v", sidecar_name("red"), test_id("red")])
               )
      end
    end

    test "TEST's PATH it can't read exactly is a sandbox error, torn down", context do
      sandbox(context, [
        {fn {"docker", ["inspect", "--format", "{{json .Config.Env}}", _], _} -> true end,
         ok(~s(["HOME=/opt/home"]\n))}
      ])

      assert run_verify(context, plan_v3()) == {:error, {:sandbox, :inspect}}
      assert posted_body("verification")["error"] == "sandbox"
      refute Enum.any?(docker_calls(), &match?(["create" | _], &1))

      assert Enum.any?(
               docker_calls(),
               &(&1 == ["rm", "-f", "-v", sidecar_name("red"), test_id("red")])
             )
    end
  end

  # T10b: test-build hooks, for the hostile cases that must observe or perturb
  # a side while it runs (H8c, H13, H17, H24).
  describe "test-build hooks (T10b)" do
    defp run_hooked(context, hooks, plan \\ plan_v3()) do
      platform(context, plan)
      Verify.run(%{issue: 7}, context.env, deps(context, hooks))
    end

    # Each message `tag` the hooks sent, oldest first.
    defp hooked(tag, acc \\ []) do
      receive do
        {^tag, arg, at} -> hooked(tag, [{arg, at} | acc])
      after
        0 -> Enum.reverse(acc)
      end
    end

    defp recorder(tag) do
      test = self()

      fn arg ->
        send(test, {tag, arg, length(FakeExec.calls())})
        :ok
      end
    end

    defp without_restart_after_crash(entry),
      do: %{
        entry
        | settings: Enum.reject(entry.settings, &match?({"restart_after_crash", _, _}, &1))
      }

    test ":before_test runs once per side, after the sidecar's evidence exec and before TEST's first exec",
         context do
      sandbox(context)
      run_hooked(context, before_test: recorder(:before_test))
      calls = FakeExec.calls()

      assert [{red, red_at}, {green, green_at}] = hooked(:before_test)

      for {side, arg, at} <- [{"red", red, red_at}, {"green", green, green_at}] do
        assert arg == %{side: side, test_id: test_id(side), sidecar_ids: [sidecar_id(side)]}
        id = sidecar_id(side)
        evidence = index(calls, &match?({"docker", ["exec", ^id, "psql" | _], _}, &1))
        first_test_exec = index(calls, &in_test?(&1, side))

        assert evidence < at and at <= first_test_exec
      end
    end

    test ":after_test_exec runs after every TEST exec's check, and is passed its result",
         context do
      sandbox(context)
      run_hooked(context, after_test_exec: recorder(:after_test_exec))
      calls = FakeExec.calls()
      seen = hooked(:after_test_exec)

      assert for({arg, _at} <- seen, do: {arg.side, arg.step, arg.check}) ==
               for(
                 side <- ["red", "green"],
                 step <- [{:test_prepare, 0}, :test, :report],
                 do: {side, step, :ok}
               )

      for {arg, at} <- seen do
        assert arg.test_id == test_id(arg.side) and arg.sidecar_ids == [sidecar_id(arg.side)]
        # Just before the hook (the disk watchdog's du/df aside): a TEST exec, then its check
        # (TEST's state, its PID for the cgroup read, the sidecar's state).
        assert [
                 exec,
                 {"docker", ["inspect", "-f", @test_format, _], _},
                 {"docker", ["inspect", "-f", "{{.State.Pid}}", _], _},
                 {"docker", ["inspect", "-f", @sidecar_format, _], _}
               ] =
                 calls
                 |> Enum.take(at)
                 |> Enum.filter(&match?({"docker", _, _}, &1))
                 |> Enum.take(-4)

        assert in_test?(exec, arg.side)
      end
    end

    test ":after_test_exec sees a death's check before the role ends the side", context do
      sandbox(context, [
        {fn {"docker", ["inspect", "-f", @sidecar_format, id], _} ->
           id == sidecar_id("green")
         end,
         fn _call ->
           if after_exec?(:test_prepare, "green"), do: ok("false 137 0\n"), else: ok("true 0 0\n")
         end}
      ])

      assert run_hooked(context, after_test_exec: recorder(:after_test_exec)) ==
               {:error, {:sidecar, :died}}

      assert {%{side: "green", step: {:test_prepare, 0}, check: {:died, {:sidecar, :died}}}, _at} =
               List.last(hooked(:after_test_exec))
    end

    test ":sidecar_entry replaces the pin table: an entry without restart_after_crash creates without it",
         context do
      sandbox(context)
      test = self()

      hook = fn kind, major ->
        send(test, {:sidecar_entry, {kind, major}, 0})
        {:ok, without_restart_after_crash(context.entry)}
      end

      run_hooked(context, sidecar_entry: hook)

      creates = for ["create" | args] <- docker_calls(), do: args
      assert length(creates) == 2
      for args <- creates, do: refute("restart_after_crash=off" in args)
      assert %{"red" => %{"exit_code" => 1}, "green" => %{}} = posted_body("verification")
      assert {{"postgres", 17}, 0} in hooked(:sidecar_entry)
    end

    test ":sidecar_entry never relaxes the kind/major match (T8): another major's entry is refused, nothing pulled or created",
         context do
      sandbox(context)
      other_major = fn _kind, _major -> {:ok, %{context.entry | major: 16}} end

      assert run_hooked(context, sidecar_entry: other_major) == {:error, {:sidecar, :image}}

      assert posted_body("verification")["error"] == "sandbox"
      refute Enum.any?(docker_calls(), &match?([c | _] when c in ["pull", "create"], &1))
    end

    test ":sidecar_entry answering :error fails closed: refused before any pull", context do
      sandbox(context)

      assert run_hooked(context, sidecar_entry: fn _kind, _major -> :error end) ==
               {:error, {:sidecar, :image}}

      refute Enum.any?(docker_calls(), &match?([c | _] when c in ["pull", "run", "create"], &1))
    end
  end

  describe "the real binary's peak RSS (G1(a))" do
    test "a sidecar plan writes it to the job log once", context do
      sandbox(context)
      run_verify(context, plan_v3())
      {_in, out} = StringIO.contents(context.io)

      assert [_once] = Regex.scan(~r/rsolv-host peak RSS: \d+ MiB/, out)
    end

    test "a v2 plan doesn't", context do
      sandbox(context)
      run_verify(context, plan_v2())
      {_in, out} = StringIO.contents(context.io)

      refute out =~ "peak RSS"
    end
  end

  describe "Outcome" do
    test "an unsupported host is configuration; a sidecar or TEST death is the sandbox's" do
      assert Outcome.classify({:sidecar_host_unsupported, "runc:1.2.0"}) == :configuration
      assert Outcome.classify({:sidecar, :not_ready}) == :sandbox
      assert Outcome.classify({:test, :oom_killed}) == :sandbox
    end

    test "name what happened, without echoing a fact's value" do
      for {reason, text} <- [
            {{:sidecar_host_unsupported, "runner_environment"}, "GitHub-hosted runner"},
            {{:sidecar_host_unsupported, "runc:1.2.0</x>"}, "runc"},
            {{:sidecar, :not_ready}, "database service"},
            {{:test, :oom_killed}, "out of memory"},
            {{:test, :died}, "stopped"}
          ] do
        out = capture_io(fn -> Outcome.annotate(reason, :stdio) end)
        assert out =~ text, inspect(reason)
        refute out =~ "</x>"
      end
    end
  end
end
