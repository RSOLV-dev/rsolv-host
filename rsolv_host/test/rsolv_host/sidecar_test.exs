defmodule RsolvHost.SidecarTest do
  use ExUnit.Case, async: true
  use ExUnitProperties
  alias RsolvHost.{FakeExec, Sidecar}

  @svc %{
    kind: "postgres",
    major: 17,
    user: "postgres",
    db: nil,
    port: 5433,
    aliases: ["postgres"]
  }
  @name "n-red-test-svc-postgres"
  @id FakeExec.docker_id(@name)
  @image_id "sha256:" <> String.duplicate("ab", 32)
  @settings_sha String.duplicate("1", 64)
  @extensions_sha String.duplicate("2", 64)
  @ns_format "{{.HostConfig.PidMode}}|{{.HostConfig.IpcMode}}|{{.HostConfig.NetworkMode}}"

  setup do
    {:ok, entry} = RsolvCore.Sidecars.fetch("postgres", 17)
    %{entry: entry}
  end

  defp contains?(list, sub),
    do: Enum.chunk_every(list, length(sub), 1, :discard) |> Enum.member?(sub)

  describe "create_args/2 (§2.2)" do
    test "TEST's namespace, private IPC, non-root, read-only, a tmpfs per VOLUME, bounded, -c settings last",
         %{entry: e} do
      args =
        Sidecar.create_args(@svc, %{
          entry: e,
          name: @name,
          test_id: "t",
          labels: %{"rsolv.run" => "1"},
          arch: "amd64"
        })

      ref = e.image <> "@" <> e.digests["amd64"]
      assert ["create", "--name", @name | _] = args

      for flag <- [
            ["--pull", "never"],
            ["--label", "rsolv.run=1"],
            ["--network", "container:t"],
            ["--ipc", "private"],
            ["--user", "999:999"],
            ["--cap-drop", "ALL"],
            ["--security-opt", "no-new-privileges"],
            ["--memory", "1g"],
            ["--memory-swap", "1g"],
            ["--cpus", "1"],
            ["--pids-limit", "256"],
            ["--oom-score-adj", "1000"],
            ["--log-driver", "none"],
            ["--shm-size", "128m"],
            ["--ulimit", "nofile=4096:4096"],
            ["--tmpfs", "/var/lib/postgresql/data:rw,nosuid,nodev,size=512m,mode=1777"],
            ["--tmpfs", "/var/run/postgresql:rw,nosuid,nodev,size=1m,mode=1777"],
            ["--tmpfs", "/tmp:rw,nosuid,nodev,size=64m"],
            ["-e", "PGDATA=/var/lib/postgresql/data/pgdata"],
            ["-e", "POSTGRES_HOST_AUTH_METHOD=trust"],
            ["-e", "POSTGRES_USER=postgres"]
          ],
          do: assert(contains?(args, flag), inspect(flag))

      assert "--read-only" in args

      refute Enum.any?(
               args,
               &(&1 in ~w(--pid --uts --userns --cgroupns --privileged -v --volume --mount -p --publish --restart))
             )

      refute Enum.any?(args, &String.starts_with?(&1, "POSTGRES_DB="))
      refute Enum.any?(args, &String.starts_with?(&1, "POSTGRES_PASSWORD"))

      settings = Enum.flat_map(e.settings, fn {k, v, _tier} -> ["-c", k <> "=" <> v] end)

      assert Enum.drop_while(args, &(&1 != ref)) == [
               ref,
               "postgres",
               "-c",
               "port=5433" | settings
             ]

      assert contains?(args, ["-c", "restart_after_crash=off"])
    end

    test "a tmpfs on exactly every VOLUME the pin table records (18: /var/lib/postgresql)" do
      {:ok, e} = RsolvCore.Sidecars.fetch("postgres", 18)
      svc = %{@svc | major: 18}

      args =
        Sidecar.create_args(svc, %{
          entry: e,
          name: @name,
          test_id: "t",
          labels: %{},
          arch: "arm64"
        })

      assert contains?(args, [
               "--tmpfs",
               "/var/lib/postgresql:rw,nosuid,nodev,size=512m,mode=1777"
             ])

      assert contains?(args, ["-e", "PGDATA=/var/lib/postgresql/18/docker"])
      assert (e.image <> "@" <> e.digests["arm64"]) in args
    end

    test "a plan db sets POSTGRES_DB; a non-default user sets POSTGRES_USER", %{entry: e} do
      svc = %{@svc | user: "app", db: "app_test"}

      args =
        Sidecar.create_args(svc, %{
          entry: e,
          name: @name,
          test_id: "t",
          labels: %{},
          arch: "amd64"
        })

      assert contains?(args, ["-e", "POSTGRES_USER=app"])
      assert contains?(args, ["-e", "POSTGRES_DB=app_test"])
    end
  end

  describe "image_ref/2" do
    test "is image@digest for the architecture", %{entry: e} do
      assert Sidecar.image_ref(e, "arm64") == {:ok, e.image <> "@" <> e.digests["arm64"]}
    end

    test "refuses an architecture without a digest, and a digest that isn't sha256:<64 hex>",
         %{entry: e} do
      assert Sidecar.image_ref(e, "s390x") == :error
      assert Sidecar.image_ref(%{e | digests: %{"amd64" => "sha256:ABC"}}, "amd64") == :error

      assert Sidecar.image_ref(%{e | digests: %{"amd64" => "latest"}}, "amd64") == :error
    end

    property "never raises, whatever the entry and arch" do
      check all(image <- term(), digests <- term(), arch <- term()) do
        result = Sidecar.image_ref(%{image: image, digests: digests}, arch)
        assert result == :error or match?({:ok, ref} when is_binary(ref), result)
      end
    end
  end

  test "test_env/2 derives the §3.3 env with no password, and prepends (never replaces) PATH" do
    assert Sidecar.test_env(@svc, "/opt/home/.local/share/mise/shims:/usr/bin") == %{
             "DATABASE_URL" => "postgres://postgres@127.0.0.1:5433",
             "PGHOST" => "127.0.0.1",
             "PGPORT" => "5433",
             "PGUSER" => "postgres",
             "PATH" => "/usr/lib/postgresql/17/bin:/opt/home/.local/share/mise/shims:/usr/bin"
           }
  end

  describe "pull/5 (§4.1)" do
    @inspect_format "{{.Architecture}} {{json .RepoDigests}}"

    defp pull(e, answers) do
      ref = e.image <> "@" <> e.digests["amd64"]

      FakeExec.script([
        {fn {"docker", ["pull" | _], _} -> true end, Map.get(answers, :pull, ok(""))},
        {fn {"docker", ["image", "inspect" | _], _} -> true end,
         Map.get(answers, :inspect, ok("amd64 [\"#{ref}\"]\n"))}
      ])

      Sidecar.pull(@svc, e, "amd64", FakeExec)
    end

    test "pulls by digest for the platform, then requires that arch and that digest", %{entry: e} do
      ref = e.image <> "@" <> e.digests["amd64"]
      assert pull(e, %{}) == :ok

      assert [
               {"docker", ["pull", "--platform", "linux/amd64", ^ref], _},
               {"docker", ["image", "inspect", "--format", @inspect_format, ^ref], _}
             ] = FakeExec.calls()
    end

    test "a failed or timed-out pull is {:sidecar, :pull}", %{entry: e} do
      assert pull(e, %{pull: ok("denied", 1)}) == {:error, {:sidecar, :pull}}
      assert {"docker", ["pull" | _], _} = List.last(FakeExec.calls())
    end

    test "a timed-out pull is {:sidecar, :pull}", %{entry: e} do
      assert pull(e, %{pull: {:error, :timeout}}) == {:error, {:sidecar, :pull}}
    end

    test "another architecture is {:sidecar, :image}", %{entry: e} do
      ref = e.image <> "@" <> e.digests["amd64"]
      assert pull(e, %{inspect: ok("arm64 [\"#{ref}\"]\n")}) == {:error, {:sidecar, :image}}
    end

    test "a digest other than the pin's is {:sidecar, :image}", %{entry: e} do
      other = e.image <> "@sha256:" <> String.duplicate("0", 64)
      assert pull(e, %{inspect: ok("amd64 [\"#{other}\"]\n")}) == {:error, {:sidecar, :image}}
    end

    test "the pin's digest under another repository is {:sidecar, :image}", %{entry: e} do
      other = "docker.io/library/postgres@" <> e.digests["amd64"]
      assert pull(e, %{inspect: ok("amd64 [\"#{other}\"]\n")}) == {:error, {:sidecar, :image}}
    end

    test "an answer that isn't exactly one line of arch and JSON list is {:sidecar, :image}",
         %{entry: e} do
      ref = e.image <> "@" <> e.digests["amd64"]

      for out <- [
            "amd64  [\"#{ref}\"]\n",
            " amd64 [\"#{ref}\"]\n",
            "amd64 [\"#{ref}\"]\n\n",
            "amd64 [\"#{ref}\"]\namd64 []\n",
            "amd64 \"#{ref}\"\n",
            "amd64 {\"#{ref}\": 1}\n",
            "amd64 [\"#{ref}\"",
            "amd64\n",
            "",
            "AMD64 [\"#{ref}\"]\n"
          ] do
        assert isolated(fn -> pull(e, %{inspect: ok(out)}) end) == {:error, {:sidecar, :image}},
               inspect(out)
      end
    end

    test "an image inspect that fails is {:sidecar, :image}", %{entry: e} do
      assert pull(e, %{inspect: ok("Error: No such image", 1)}) == {:error, {:sidecar, :image}}
    end

    test "an entry with no digest for the arch is refused before any docker call", %{entry: e} do
      FakeExec.script([])

      assert Sidecar.pull(@svc, %{e | digests: %{}}, "amd64", FakeExec) ==
               {:error, {:sidecar, :image}}

      assert FakeExec.calls() == []
    end

    property "never raises, whatever docker answers", %{entry: e} do
      check all(pull <- exec_result(), inspect <- exec_result(), max_runs: 200) do
        result = isolated(fn -> pull(e, %{pull: pull, inspect: inspect}) end)
        assert result in [:ok, {:error, {:sidecar, :pull}}, {:error, {:sidecar, :image}}]
      end
    end
  end

  describe "start/2 (§2.4 steps 2-4)" do
    defp ctx(e, overrides \\ %{}) do
      Map.merge(
        %{
          exec: FakeExec,
          entry: e,
          name: @name,
          test_id: "t",
          labels: %{"rsolv.run" => "1"},
          arch: "amd64",
          created: nil,
          deadline: System.monotonic_time(:millisecond) + 60_000
        },
        overrides
      )
    end

    @evidence_out "170012 #{@settings_sha} #{@extensions_sha}\n"

    # The rules a happy start needs; `overrides` come first, so they win.
    defp start(svc, ctx, overrides \\ []) do
      FakeExec.script(
        overrides ++
          [
            {fn {"docker", ["inspect", "--format", "{{json .Mounts}}", _], _} -> true end,
             ok("[]\n")},
            {fn {"docker", ["inspect", "--format", @ns_format, _], _} -> true end,
             fn
               {_, [_, _, _, "t"], _} -> ok("|private|none\n")
               {_, _, _} -> ok("|private|container:t\n")
             end},
            {fn {"docker", ["exec", _, "psql" | _], _} -> true end, ok(@evidence_out)},
            {fn {"docker", ["inspect", "--format", "{{.Image}}", _], _} -> true end,
             ok(@image_id <> "\n")}
          ]
      )

      Sidecar.start(svc, ctx)
    end

    defp docker_calls, do: for({"docker", args, _} <- FakeExec.calls(), do: args)

    test "creates, checks, starts, waits and captures evidence, in that order", %{entry: e} do
      assert {:ok, @id, evidence} = start(@svc, ctx(e))

      assert evidence == %{
               "kind" => "postgres",
               "major" => 17,
               "digest" => e.digests["amd64"],
               "image_id" => @image_id,
               "server_version_num" => "170012",
               "settings_sha256" => @settings_sha,
               "extensions_sha256" => @extensions_sha
             }

      assert [
               ["create", "--name", @name | _],
               ["inspect", "--format", "{{json .Mounts}}", @id],
               ["start", @id],
               ["inspect", "--format", @ns_format, "t"],
               ["inspect", "--format", @ns_format, @id],
               ["exec", @id, "pg_isready", "-h", "127.0.0.1", "-p", "5433", "-t", "1"],
               [
                 "exec",
                 @id,
                 "psql",
                 "-h",
                 "127.0.0.1",
                 "-p",
                 "5433",
                 "-U",
                 "postgres",
                 "-d",
                 "postgres" | _
               ],
               ["inspect", "--format", "{{.Image}}", @id]
             ] = docker_calls()
    end

    test "the evidence exec is bounded to 16 KiB", %{entry: e} do
      {:ok, _id, _evidence} = start(@svc, ctx(e))
      [{_, _, opts}] = for {"docker", ["exec", _, "psql" | _], _} = c <- FakeExec.calls(), do: c
      assert opts[:max_bytes] == 16 * 1024
    end

    test "a non-[] .Mounts is {:sidecar, :mounts} with the ID, and nothing is started or removed",
         %{entry: e} do
      mounts = ~s([{"Type":"volume","Name":"abc","Destination":"/extra"}]\n)

      assert start(@svc, ctx(e), [
               {fn {"docker", ["inspect", "--format", "{{json .Mounts}}", _], _} -> true end,
                ok(mounts)}
             ]) == {:error, {:sidecar, :mounts}, @id}

      refute Enum.any?(docker_calls(), &match?([c | _] when c in ["start", "rm"], &1))
    end

    test ".Mounts must be exactly [] on one line", %{entry: e} do
      for out <- ["[] \n", "[]\n[]\n", "null\n", " []", "[]\n\n"] do
        assert {:error, {:sidecar, :mounts}, @id} =
                 isolated(fn ->
                   start(@svc, ctx(e), [
                     {fn {"docker", ["inspect", "--format", "{{json .Mounts}}", _], _} ->
                        true
                      end, ok(out)}
                   ])
                 end),
               inspect(out)
      end
    end

    test "an unanswered .Mounts inspect is {:sandbox, :inspect}, and nothing is started",
         %{entry: e} do
      assert start(@svc, ctx(e), [
               {fn {"docker", ["inspect", "--format", "{{json .Mounts}}", _], _} -> true end,
                {:error, :timeout}}
             ]) == {:error, {:sandbox, :inspect}, @id}

      refute Enum.any?(docker_calls(), &match?(["start" | _], &1))
    end

    test "a failed docker start is {:sidecar, :create} with the ID", %{entry: e} do
      assert start(@svc, ctx(e), [{fn {"docker", ["start" | _], _} -> true end, ok("err", 1)}]) ==
               {:error, {:sidecar, :create}, @id}
    end

    for {who, id, out} <-
          for(
            out <- [
              "host|private|none\n",
              "|shareable|none\n",
              "|private|bridge\n",
              "|private|host\n",
              "|private|container:x\n",
              "|private|none|x\n",
              "|private|none \n",
              "|private\n",
              ""
            ],
            do: {"TEST", "t", out}
          ) ++
            for(
              out <- [
                "|private|container:t2\n",
                "|private|container:\n",
                "|private|container:t \n",
                "|private|bridge\n",
                "|private|host\n",
                "|private|none\n",
                "host|private|container:t\n",
                "|shareable|container:t\n",
                "|private\n",
                ""
              ],
              do: {"the sidecar", :sidecar, out}
            ) do
      @ns_id id
      @out out
      test "#{who} answering #{inspect(out)} is {:sidecar, :namespaces}", %{entry: e} do
        target = if @ns_id == :sidecar, do: @id, else: @ns_id

        assert start(@svc, ctx(e), [
                 {fn {"docker", ["inspect", "--format", @ns_format, ^target], _} -> true end,
                  ok(@out)}
               ]) == {:error, {:sidecar, :namespaces}, @id}

        refute Enum.any?(docker_calls(), &match?(["exec" | _], &1))
      end
    end

    test "pg_isready never answering 0 is {:sidecar, :not_ready} by the clamped deadline",
         %{entry: e} do
      started = System.monotonic_time(:millisecond)

      assert start(@svc, ctx(e, %{deadline: started + 1_200}), [
               {fn {"docker", ["exec", _, "pg_isready" | _], _} -> true end, ok("no response", 2)}
             ]) == {:error, {:sidecar, :not_ready}, @id}

      elapsed = System.monotonic_time(:millisecond) - started
      assert elapsed < 2_500, "took #{elapsed} ms"
      polls = Enum.count(docker_calls(), &match?(["exec", _, "pg_isready" | _], &1))
      assert polls in 2..4
      refute Enum.any?(docker_calls(), &match?(["exec", _, "psql" | _], &1))
    end

    test "a deadline already past still polls once, then is {:sidecar, :not_ready}", %{entry: e} do
      assert start(@svc, ctx(e, %{deadline: System.monotonic_time(:millisecond) - 1}), [
               {fn {"docker", ["exec", _, "pg_isready" | _], _} -> true end, ok("", 2)}
             ]) == {:error, {:sidecar, :not_ready}, @id}

      assert Enum.count(docker_calls(), &match?(["exec", _, "pg_isready" | _], &1)) == 1
    end

    test "with no session deadline, readiness is bounded by its own 60 s (a ready server is ok)",
         %{entry: e} do
      assert {:ok, @id, _evidence} = start(@svc, ctx(e, %{deadline: nil}))
    end

    test "readiness after a few polls is ok", %{entry: e} do
      {:ok, polls} = Agent.start_link(fn -> 0 end)

      answer = fn _call ->
        case Agent.get_and_update(polls, &{&1, &1 + 1}) do
          n when n < 2 -> ok("", 2)
          _ready -> ok("")
        end
      end

      assert {:ok, @id, _evidence} =
               start(@svc, ctx(e), [
                 {fn {"docker", ["exec", _, "pg_isready" | _], _} -> true end, answer}
               ])

      assert Enum.count(docker_calls(), &match?(["exec", _, "pg_isready" | _], &1)) == 3
    end

    for out <- [
          "17012 #{String.duplicate("1", 64)} #{String.duplicate("2", 64)}\n",
          "170012 #{String.duplicate("1", 63)} #{String.duplicate("2", 64)}\n",
          "170012 #{String.duplicate("A", 64)} #{String.duplicate("2", 64)}\n",
          "170012 #{String.duplicate("1", 64)} #{String.duplicate("2", 64)}\nextra\n",
          "170012  #{String.duplicate("1", 64)} #{String.duplicate("2", 64)}\n",
          "170012 #{String.duplicate("1", 64)} #{String.duplicate("2", 64)}\n\n",
          "",
          "psql: error: connection refused\n"
        ] do
      @out out
      test "evidence #{inspect(out)} is {:sidecar, :evidence}", %{entry: e} do
        assert start(@svc, ctx(e), [
                 {fn {"docker", ["exec", _, "psql" | _], _} -> true end, ok(@out)}
               ]) == {:error, {:sidecar, :evidence}, @id}
      end
    end

    test "a failed evidence exec is {:sidecar, :evidence}", %{entry: e} do
      assert start(@svc, ctx(e), [
               {fn {"docker", ["exec", _, "psql" | _], _} -> true end,
                {:error, :output_too_large}}
             ]) == {:error, {:sidecar, :evidence}, @id}
    end

    for out <- [
          "sha256:abc\n",
          "#{String.duplicate("a", 64)}\n",
          "sha256:#{String.duplicate("A", 64)}\n",
          ""
        ] do
      @out out
      test "an image ID #{inspect(out)} is {:sidecar, :evidence}", %{entry: e} do
        assert start(@svc, ctx(e), [
                 {fn {"docker", ["inspect", "--format", "{{.Image}}", _], _} -> true end,
                  ok(@out)}
               ]) == {:error, {:sidecar, :evidence}, @id}
      end
    end

    @by_name ["inspect", "--type", "container", "--format", "{{.Id}}", @name]

    defp create_fails(e, create, by_name) do
      {:ok, created} = Agent.start_link(fn -> [] end)
      test = self()

      by_name = fn _call ->
        send(test, {:registry_at_lookup, Agent.get(created, & &1)})
        by_name
      end

      result =
        start(@svc, ctx(e, %{created: created}), [
          {fn {"docker", ["create" | _], _} -> true end, create},
          {fn {"docker", @by_name, _} -> true end, by_name}
        ])

      {result, Agent.get(created, & &1)}
    end

    for {what, create} <- [
          {"times out", {:error, :timeout}},
          {"prints no ID", {:ok, %{status: 0, output: "WARNING: something\n"}}},
          {"prints an uppercase ID",
           {:ok, %{status: 0, output: String.duplicate("A", 64) <> "\n"}}},
          {"prints nothing", {:ok, %{status: 0, output: ""}}},
          {"exits non-zero", {:ok, %{status: 125, output: "Error: conflict"}}}
        ] do
      @create create
      test "a create that #{what} is recovered by its unique name: found, it's returned for teardown",
           %{entry: e} do
        assert {{:error, {:sidecar, :create}, @id}, [{:sidecar, @name}]} =
                 create_fails(e, @create, ok(@id <> "\n"))

        # The name is in the registry before the lookup can hang or fail.
        assert_received {:registry_at_lookup, [{:sidecar, @name}]}
        assert [["create" | _], @by_name] = docker_calls()
      end
    end

    test "a failed create whose name Docker doesn't know is {:sidecar, :create}, with no ID",
         %{entry: e} do
      assert {{:error, {:sidecar, :create}}, [{:sidecar, @name}]} =
               create_fails(e, {:error, :timeout}, ok("Error: No such container: #{@name}\n", 1))
    end

    for {what, lookup} <- [
          {"times out", {:error, :timeout}},
          {"answers another name",
           {:ok, %{status: 1, output: "Error: No such container: other\n"}}},
          {"answers garbage", {:ok, %{status: 0, output: "abc\n"}}},
          {"answers two IDs", {:ok, %{status: 0, output: @id <> "\n" <> @id <> "\n"}}}
        ] do
      @lookup lookup
      test "an unrecovered create whose lookup #{what} hands back the name for confirmed teardown",
           %{entry: e} do
        assert {{:error, {:sidecar, :create}, @name}, [{:sidecar, @name}]} =
                 create_fails(e, {:error, :timeout}, @lookup)
      end
    end

    test "an entry with no digest for the arch is refused before docker create", %{entry: e} do
      FakeExec.script([])

      assert Sidecar.start(@svc, ctx(%{e | digests: %{}})) == {:error, {:sidecar, :image}}
      assert FakeExec.calls() == []
    end

    test "the created ID is told to the registry before the next docker call (the trap_sigterm contract)",
         %{entry: e} do
      {:ok, created} = Agent.start_link(fn -> [] end)
      test = self()

      seen = fn _call ->
        send(test, {:registry_at_mounts, Agent.get(created, & &1)})
        {:error, :timeout}
      end

      assert {:error, {:sandbox, :inspect}, @id} =
               start(@svc, ctx(e, %{created: created}), [
                 {fn {"docker", ["inspect", "--format", "{{json .Mounts}}", _], _} -> true end,
                  seen}
               ])

      assert_received {:registry_at_mounts, [{:sidecar, @id}]}
    end

    property "never raises, whatever docker answers at any step", %{entry: e} do
      check all(
              mounts <- exec_result(),
              ns <- exec_result(),
              ready <- exec_result(),
              evidence <- exec_result(),
              image <- exec_result(),
              max_runs: 150
            ) do
        result =
          isolated(fn ->
            start(@svc, ctx(e, %{deadline: System.monotonic_time(:millisecond) - 1}), [
              {fn {"docker", ["inspect", "--format", "{{json .Mounts}}", _], _} -> true end,
               mounts},
              {fn {"docker", ["inspect", "--format", @ns_format, _], _} -> true end, ns},
              {fn {"docker", ["exec", _, "pg_isready" | _], _} -> true end, ready},
              {fn {"docker", ["exec", _, "psql" | _], _} -> true end, evidence},
              {fn {"docker", ["inspect", "--format", "{{.Image}}", _], _} -> true end, image}
            ])
          end)

        assert match?({:ok, @id, %{}}, result) or match?({:error, {_, _}, @id}, result)
      end
    end
  end

  describe "the pin table guards the sink (start/2, pull/5)" do
    @off_table "sha256:" <> String.duplicate("0", 64)

    defp off_table(e), do: %{e | digests: Map.put(e.digests, "amd64", @off_table)}
    defp unpinned_setting(e), do: %{e | settings: tl(e.settings)}

    test "start/2 refuses an off-table digest before any docker call", %{entry: e} do
      FakeExec.script([])
      assert Sidecar.start(@svc, ctx(off_table(e))) == {:error, {:sidecar, :image}}
      assert FakeExec.calls() == []
    end

    test "start/2 refuses an entry whose settings differ from the table", %{entry: e} do
      FakeExec.script([])
      assert Sidecar.start(@svc, ctx(unpinned_setting(e))) == {:error, {:sidecar, :image}}
      assert FakeExec.calls() == []
    end

    test "start/2 refuses a pinned entry for another major than the service's", %{entry: e} do
      FakeExec.script([])
      assert Sidecar.start(%{@svc | major: 16}, ctx(e)) == {:error, {:sidecar, :image}}
      assert FakeExec.calls() == []
    end

    test "start/2 refuses a pinned entry for another kind than the service's", %{entry: e} do
      FakeExec.script([])
      assert Sidecar.start(%{@svc | kind: "mysql"}, ctx(e)) == {:error, {:sidecar, :image}}
      assert FakeExec.calls() == []
    end

    test "start/2 refuses a kind/major mismatch even when the test build allows unpinned entries",
         %{entry: e} do
      FakeExec.script([])

      assert Sidecar.start(%{@svc | major: 16}, ctx(e, %{allow_unpinned: true})) ==
               {:error, {:sidecar, :image}}

      assert FakeExec.calls() == []
    end

    test "pull refuses another kind or major's entry, even when the test build allows unpinned entries",
         %{entry: e} do
      FakeExec.script([])

      for svc <- [%{@svc | major: 16}, %{@svc | kind: "mysql"}] do
        assert Sidecar.pull(svc, e, "amd64", FakeExec, allow_unpinned: true) ==
                 {:error, {:sidecar, :image}}
      end

      assert FakeExec.calls() == []
    end

    test "pull refuses an off-table digest before any docker call", %{entry: e} do
      FakeExec.script([])
      assert Sidecar.pull(@svc, off_table(e), "amd64", FakeExec) == {:error, {:sidecar, :image}}
      assert FakeExec.calls() == []
    end

    test "a test build may start an off-table entry only when asked (T10b's :sidecar_entry)",
         %{entry: e} do
      e = unpinned_setting(e)
      assert {:ok, @id, _evidence} = start(@svc, ctx(e, %{allow_unpinned: true}))
      [["create" | args] | _] = docker_calls()
      refute "restart_after_crash=off" in args
    end

    test "a test build may pull an off-table entry only when asked", %{entry: e} do
      e = off_table(e)
      ref = e.image <> "@" <> @off_table

      FakeExec.script([
        {fn {"docker", ["image", "inspect" | _], _} -> true end, ok("amd64 [\"#{ref}\"]\n")}
      ])

      assert Sidecar.pull(@svc, e, "amd64", FakeExec, allow_unpinned: true) == :ok
    end
  end

  # FakeExec.script/1 registers the test process once, so each test scripts exactly once.
  describe "await_exit/5 (a failing side's bounded wait for a dying sidecar)" do
    defp waits,
      do: for({"docker", ["wait", id], opts} <- FakeExec.calls(), do: {id, opts[:timeout_ms]})

    # A clock reading `times` in turn (ms), so every bound is exact.
    defp clock(times) do
      {:ok, agent} = Agent.start_link(fn -> times end)
      fn -> Agent.get_and_update(agent, fn [t | rest] -> {t, rest} end) end
    end

    test "each wait gets what's left of min(bound, deadline - now): the bound when the deadline is far" do
      FakeExec.script([
        {fn {"docker", ["wait", id], _} -> id == "s1" end, ok("0\n")},
        {fn {"docker", ["wait", id], _} -> id == "s2" end, {:error, :timeout}}
      ])

      assert Sidecar.await_exit(FakeExec, ["s1", "s2"], 2_000, 60_000, clock([1_000, 1_300])) ==
               :ok

      assert waits() == [{"s1", 2_000}, {"s2", 1_700}]
    end

    test "the deadline when it is nearer than the bound" do
      FakeExec.script([{fn {"docker", ["wait", _], _} -> true end, ok("0\n")}])
      assert Sidecar.await_exit(FakeExec, ["s1"], 2_000, 2_234, clock([1_000])) == :ok
      assert waits() == [{"s1", 1_234}]
    end

    test "a deadline already reached, or a bound used up, waits not at all" do
      FakeExec.script([{fn {"docker", ["wait", _], _} -> true end, ok("0\n")}])
      assert Sidecar.await_exit(FakeExec, ["s1"], 2_000, 1_000, clock([1_000])) == :ok
      assert Sidecar.await_exit(FakeExec, ["s1"], 2_000, 995, clock([1_000])) == :ok
      assert Sidecar.await_exit(FakeExec, ["s1", "s2"], 2_000, 60_000, clock([0, 2_000])) == :ok
      assert waits() == [{"s1", 2_000}]
    end

    test "a wait Docker can't answer is unknown state: the sandbox's error, and no further wait" do
      FakeExec.script([
        {fn {"docker", ["wait", id], _} -> id == "gone" end,
         ok("Error response from daemon: No such container: gone\n", 1)},
        {fn {"docker", ["wait", id], _} -> id == "noexec" end, {:error, :enoent}}
      ])

      for failed <- ["gone", "noexec"],
          do:
            assert(
              Sidecar.await_exit(FakeExec, [failed, "s2"], 2_000, 60_000, clock([0, 0])) ==
                {:error, {:sandbox, :inspect}}
            )

      assert waits() == [{"gone", 2_000}, {"noexec", 2_000}]
    end
  end

  describe "after_exec/1 (§2.4 step 6, after every TEST exec)" do
    @test_format "{{.State.Running}} {{.State.OOMKilled}} {{.State.ExitCode}}"
    @svc_format "{{.State.Running}} {{.State.ExitCode}} {{.RestartCount}}"

    @tid String.duplicate("7e", 32)
    @scope "/system.slice/docker-#{@tid}.scope"
    @events "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\n"

    # TEST's PID 1 is 4101, in its docker scope, whose memory.events is `events`.
    defp read(events, cgroup \\ {:ok, "0::#{@scope}\n"}) do
      fn
        "/proc/4101/cgroup" -> cgroup
        "/sys/fs/cgroup" <> @scope <> "/memory.events" -> events
        _other -> {:error, :enoent}
      end
    end

    defp states(test, svcs, read \\ read({:ok, @events}), pid \\ ok("4101\n")) do
      ids = for n <- 1..length(svcs), do: "s#{n}"

      FakeExec.script(
        [
          {fn {"docker", ["inspect", "-f", @test_format, @tid], _} -> true end, answer(test)},
          {fn {"docker", ["inspect", "-f", "{{.State.Pid}}", @tid], _} -> true end, pid}
        ] ++
          for {id, out} <- Enum.zip(ids, svcs) do
            {fn {"docker", ["inspect", "-f", @svc_format, ^id], _} -> true end, answer(out)}
          end
      )

      Sidecar.after_exec(%{exec: FakeExec, test_id: @tid, sidecar_ids: ids, read: read})
    end

    defp backstop(read, pid \\ ok("4101\n")),
      do: states("true false 0\n", ["true 0 0\n"], read, pid)

    defp state(test, svc), do: states(test, [svc])

    defp answer(out) when is_binary(out), do: ok(out)
    defp answer(result), do: result

    test "alive and un-killed is :ok", do: assert(state("true false 0\n", "true 0 0\n") == :ok)

    test "TEST OOMKilled while PID 1 still runs is oom_killed (P0's running=true oomkilled=true exit=0)",
      do: assert(state("true true 0\n", "true 0 0\n") == {:died, {:test, :oom_killed}})

    test "a TEST child the memcg killed before Docker flagged OOMKilled is oom_killed (the host's memory.events)" do
      oom = "low 0\nhigh 0\nmax 4123\noom 1\noom_kill 1\noom_group_kill 0\n"
      assert backstop(read({:ok, oom})) == {:died, {:test, :oom_killed}}
    end

    test "TEST's cgroup at its limit without an OOM kill is no death" do
      limited = "low 0\nhigh 7\nmax 4123\noom 1\noom_kill 0\noom_group_kill 3\n"
      assert backstop(read({:ok, limited})) == :ok
    end

    # A cgroup answering `events`, whatever its path, so only the path check refuses it.
    defp at(path, events \\ @events) do
      fn
        "/proc/4101/cgroup" -> {:ok, "0::#{path}\n"}
        "/sys/fs/cgroup" <> ^path <> "/memory.events" -> {:ok, events}
      end
    end

    test "TEST's cgroupfs-driver path (/docker/<id>) is read like systemd's" do
      oom = "oom 1\noom_kill 1\n"
      assert backstop(at("/docker/#{@tid}", oom)) == {:died, {:test, :oom_killed}}
    end

    for {name, path} <- [
          {"another container's cgroup (a reused PID)",
           "/system.slice/docker-#{String.duplicate("ab", 32)}.scope"},
          {"a cgroup nested under TEST's", "/system.slice/docker-#{@tid}.scope/escape"},
          {"a nested cgroupfs path", "/docker/#{@tid}/escape"},
          {"a path holding TEST's ID as a substring", "/system.slice/x-#{@tid}-y.scope"},
          {"TEST's scope under another parent", "/user.slice/system.slice/docker-#{@tid}.scope"},
          {"TEST's ID with a suffix", "/docker/#{@tid}0"},
          {"TEST's ID alone", "/#{@tid}"}
        ] do
      @path path
      test "#{name} is {:sandbox, :inspect}, never :ok",
        do: assert(backstop(at(@path)) == {:error, {:sandbox, :inspect}})
    end

    for {name, cgroup, events, pid} <- [
          {"an unreadable cgroup", {:error, :enoent}, {:ok, @events}, "4101\n"},
          {"a cgroup v1 line", {:ok, "12:memory:#{@scope}\n"}, {:ok, @events}, "4101\n"},
          {"unreadable memory.events", {:ok, "0::#{@scope}\n"}, {:error, :eacces}, "4101\n"},
          {"no oom_kill line", {:ok, "0::#{@scope}\n"}, {:ok, "oom 0\n"}, "4101\n"},
          {"two oom_kill lines", {:ok, "0::#{@scope}\n"}, {:ok, "oom_kill 0\noom_kill 0\n"},
           "4101\n"},
          {"a non-numeric oom_kill", {:ok, "0::#{@scope}\n"}, {:ok, "oom_kill x\n"}, "4101\n"},
          {"PID 0", {:ok, "0::#{@scope}\n"}, {:ok, @events}, "0\n"},
          {"a PID off its grammar", {:ok, "0::#{@scope}\n"}, {:ok, @events}, "../1\n"}
        ] do
      @cgroup cgroup
      @ev events
      @pid pid
      test "#{name} is {:sandbox, :inspect}, never :ok",
        do: assert(backstop(read(@ev, @cgroup), ok(@pid)) == {:error, {:sandbox, :inspect}})
    end

    test "TEST stopped without OOMKilled is died",
      do: assert(state("false false 137\n", "true 0 0\n") == {:died, {:test, :died}})

    test "TEST stopped by an OOM kill is oom_killed, whether or not it still runs (§2.4)",
      do: assert(state("false true 137\n", "true 0 0\n") == {:died, {:test, :oom_killed}})

    test "sidecar exit 137 with OOMKilled unread is died (arm64 P0)",
      do: assert(state("true false 0\n", "false 137 0\n") == {:died, {:sidecar, :died}})

    test "sidecar stopped with exit 0 is died",
      do: assert(state("true false 0\n", "false 0 0\n") == {:died, {:sidecar, :died}})

    test "sidecar restarted is died",
      do: assert(state("true false 0\n", "true 0 1\n") == {:died, {:sidecar, :died}})

    test "the second of two sidecars dead is died",
      do:
        assert(
          states("true false 0\n", ["true 0 0\n", "false 1 0\n"]) == {:died, {:sidecar, :died}}
        )

    test "a TEST death is reported without asking about sidecars" do
      assert state("false false 1\n", "true 0 0\n") == {:died, {:test, :died}}
      assert [{"docker", ["inspect", "-f", @test_format, @tid], _}] = FakeExec.calls()
    end

    test "an unanswered inspect is a sandbox error, not a death" do
      FakeExec.script([{fn {"docker", ["inspect" | _], _} -> true end, ok("Error", 1)}])

      assert Sidecar.after_exec(%{exec: FakeExec, test_id: @tid, sidecar_ids: ["s"]}) ==
               {:error, {:sandbox, :inspect}}
    end

    test "an unanswered sidecar inspect is a sandbox error, not a death",
      do: assert(state("true false 0\n", {:error, :timeout}) == {:error, {:sandbox, :inspect}})

    for out <- [
          "true false 0 extra\n",
          "true  false 0\n",
          "true false\n",
          "yes false 0\n",
          "true no 0\n",
          "true false x\n",
          "true false 0\ntrue false 0\n",
          "True false 0\n",
          ""
        ] do
      @out out
      test "TEST answering #{inspect(out)} is {:sandbox, :inspect}",
        do: assert(state(@out, "true 0 0\n") == {:error, {:sandbox, :inspect}})
    end

    for out <- [
          "true 0 0 0\n",
          "true  0 0\n",
          "true 0\n",
          "maybe 0 0\n",
          "true x 0\n",
          "true 0 -1\n",
          "true 0 0\nfalse 1 0\n",
          ""
        ] do
      @out out
      test "a sidecar answering #{inspect(out)} is {:sandbox, :inspect}, not a death",
        do: assert(state("true false 0\n", @out) == {:error, {:sandbox, :inspect}})
    end

    property "never raises; an answer off the grammar is always {:sandbox, :inspect}" do
      check all(test <- exec_result(), svc <- exec_result(), max_runs: 300) do
        result = isolated(fn -> state(test, svc) end)

        assert result in [
                 :ok,
                 {:died, {:test, :oom_killed}},
                 {:died, {:test, :died}},
                 {:died, {:sidecar, :died}},
                 {:error, {:sandbox, :inspect}}
               ]

        unless on_grammar?(test, ~r/\A(true|false) (true|false) -?\d{1,10}\n?\z/),
          do: assert(result == {:error, {:sandbox, :inspect}})
      end
    end

    property "on the grammar, the classification is §2.4's table" do
      check all(
              running <- member_of(~w(true false)),
              oom <- member_of(~w(true false)),
              code <- integer(0..255),
              s_running <- member_of(~w(true false)),
              s_code <- integer(0..255),
              restarts <- integer(0..3),
              max_runs: 300
            ) do
        result =
          isolated(fn ->
            state("#{running} #{oom} #{code}\n", "#{s_running} #{s_code} #{restarts}\n")
          end)

        expected =
          cond do
            oom == "true" -> {:died, {:test, :oom_killed}}
            running == "false" -> {:died, {:test, :died}}
            {s_running, s_code, restarts} == {"true", 0, 0} -> :ok
            true -> {:died, {:sidecar, :died}}
          end

        assert result == expected
      end
    end
  end

  describe "test_path/2 (TEST's PATH, for test_env/2)" do
    @env_format "{{json .Config.Env}}"

    defp test_path(answer) do
      FakeExec.script([{fn {"docker", ["inspect" | _], _} -> true end, answer}])
      Sidecar.test_path(FakeExec, "t")
    end

    test "reads exactly one PATH from the daemon's Config.Env" do
      assert test_path(ok(~s(["HOME=/h","PATH=/usr/bin:/bin"]\n))) == {:ok, "/usr/bin:/bin"}

      assert [{"docker", ["inspect", "--format", @env_format, "t"], _}] = FakeExec.calls()
    end

    test "anything else is {:sandbox, :inspect}" do
      for out <- [
            ~s(["HOME=/h"]\n),
            ~s(["PATH=/a","PATH=/b"]\n),
            ~s(["PATH="]\n),
            ~s(["PATH=/a\\n/b"]\n),
            ~s(["PATH=/a"]\n["PATH=/b"]\n),
            ~s(["PATH=/a"]\n\n),
            ~s({"PATH":"/a"}\n),
            ~s(["PATH=/a",1]\n),
            ~s(null\n),
            ""
          ] do
        assert isolated(fn -> test_path(ok(out)) end) == {:error, {:sandbox, :inspect}},
               inspect(out)
      end

      assert isolated(fn -> test_path(ok(~s(["PATH=/a"]\n), 1)) end) ==
               {:error, {:sandbox, :inspect}}

      assert isolated(fn -> test_path({:error, :timeout}) end) == {:error, {:sandbox, :inspect}}
    end

    property "never raises, whatever docker answers" do
      check all(answer <- exec_result(), max_runs: 300) do
        result = isolated(fn -> test_path(answer) end)

        assert match?({:ok, path} when is_binary(path), result) or
                 result == {:error, {:sandbox, :inspect}}
      end
    end
  end

  defp on_grammar?({:ok, %{status: 0, output: out}}, grammar) when is_binary(out),
    do: out =~ grammar

  defp on_grammar?(_result, _grammar), do: false

  # FakeExec.script/1 registers its caller once, so a test that scripts more than
  # once (a loop, a property) runs each script in its own process.
  defp isolated(fun), do: fun |> Task.async() |> Task.await()

  defp ok(output, status \\ 0), do: {:ok, %{status: status, output: output}}

  # What an Exec may answer, and some things it never should.
  defp exec_result do
    line =
      one_of([
        binary(),
        string(:printable),
        map(
          list_of(member_of(~w(true false 0 1 137 [] |private sha256: -1 x)), max_length: 4),
          &Enum.join(&1, " ")
        ),
        constant("[]\n")
      ])

    one_of([
      map({line, integer(0..2)}, fn {out, status} -> ok(out, status) end),
      member_of([{:error, :timeout}, {:error, :enoent}, {:error, :output_too_large}]),
      map(term(), &{:ok, %{status: 0, output: &1}}),
      term()
    ])
  end
end
