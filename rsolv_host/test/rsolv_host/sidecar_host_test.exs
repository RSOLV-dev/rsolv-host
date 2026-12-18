defmodule RsolvHost.SidecarHostTest do
  use ExUnit.Case, async: true
  use ExUnitProperties
  alias RsolvHost.{FakeExec, SidecarHost}

  describe "runc_admitted?/1 (RFC-151 §2.5 table)" do
    @table [
      {"1.2.7", false},
      {"1.2.8", true},
      {"1.3.0-rc.1", false},
      {"1.3.2", false},
      {"1.3.3", true},
      {"1.4.0-rc.2", false},
      {"1.4.0-rc.3", false},
      {"1.4.0", true},
      {"1.5.3", true},
      {"1.1.12", false},
      {"2.0.0", true},
      {"1.5.3+dirty", false},
      {"1.5.3-dev", false},
      {"v1.5.3", false},
      {"1.5", false},
      {"01.5.3", false},
      {"1.5.3\n", false},
      {"", false},
      {"garbage", false},
      {nil, false}
    ]

    for {version, admitted} <- @table do
      @version version
      @admitted admitted
      test "runc #{inspect(version)} is #{if admitted, do: "admitted", else: "refused"}" do
        assert SidecarHost.runc_admitted?(@version) == @admitted
      end
    end

    test "every version inside a GHSA affected range is refused" do
      %{"advisories" => advisories} =
        "test/fixtures/runc_ghsa.json" |> File.read!() |> JSON.decode!()

      candidates =
        ~w(1.0.0-rc3 1.0.0 1.0.3) ++
          for(p <- 0..12, do: "1.1.#{p}") ++
          for(p <- 0..7, do: "1.2.#{p}") ++
          ~w(1.3.0-rc.1 1.3.0-rc.2 1.3.0 1.3.1 1.3.2 1.4.0-rc.1 1.4.0-rc.2)

      vulnerable =
        for %{"ranges" => ranges} <- advisories,
            range <- ranges,
            v <- candidates,
            Version.match?(v, String.replace(range, ", ", " and "), allow_pre: true),
            do: v

      # Guards the guard: a range string that stopped matching would pass vacuously.
      assert MapSet.new(vulnerable) == MapSet.new(candidates)
      for v <- vulnerable, do: refute(SidecarHost.runc_admitted?(v), "#{v} is affected")
    end
  end

  describe "the memory floor (RFC-151 §2.3, D5)" do
    test "is derived from the named limits: 3584 + 1024 + 1536 + 1229 = 7373 MiB" do
      assert RsolvHost.Sandbox.sidecar_test_memory_mib() == 3584
      assert SidecarHost.memory_floor_mib() == 7373
    end

    test "MemTotal is read from /proc/meminfo's kB" do
      assert SidecarHost.mem_total_mib("MemTotal:        8115164 kB\nMemFree: 1 kB\n") ==
               {:ok, 7924}

      assert SidecarHost.mem_total_mib("MemFree: 1 kB\nMemTotal: 1048576 kB\n") == {:ok, 1024}
      assert SidecarHost.mem_total_mib("nope") == :error
      assert SidecarHost.mem_total_mib("MemTotal: 8 MB\n") == :error
    end
  end

  describe "verdict/1 (refuse, don't degrade)" do
    # The P0-measured hosted arm64 runner (RFC-151 §2.5 "Measured").
    @ok %{
      runner_environment: "github-hosted",
      engine: "28.0.4",
      runc: "1.5.3",
      seccomp: "builtin",
      cgroup: "2",
      mem_total_mib: 7905,
      arch: "arm64"
    }

    test "admits the measured hosted runners, and MemTotal exactly at the floor" do
      assert SidecarHost.verdict(@ok) == :ok
      assert SidecarHost.verdict(%{@ok | arch: "amd64", mem_total_mib: 7931}) == :ok
      assert SidecarHost.verdict(%{@ok | mem_total_mib: 7373}) == :ok
      assert SidecarHost.verdict(%{@ok | engine: "26.0.0"}) == :ok
    end

    for {key, value, why} <- [
          {:runner_environment, "self-hosted", "runner_environment"},
          {:runner_environment, nil, "runner_environment"},
          {:arch, nil, "arch:"},
          {:arch, "s390x", "arch:s390x"},
          {:engine, "25.0.5", "engine:25.0.5"},
          {:engine, "29.0.0-rc.1", "engine:29.0.0-rc.1"},
          {:engine, nil, "engine:"},
          {:runc, "1.4.0-rc.3", "runc:1.4.0-rc.3"},
          {:runc, nil, "runc:"},
          {:seccomp, nil, "seccomp"},
          {:seccomp, "unconfined", "seccomp:unconfined"},
          {:seccomp, "", "seccomp:"},
          {:seccomp, "default", "seccomp:default"},
          {:seccomp, "/etc/docker/seccomp.json", "seccomp:/etc/docker/seccomp.json"},
          {:cgroup, "1", "cgroup:1"},
          {:cgroup, nil, "cgroup:"},
          {:mem_total_mib, 7372, "memory:7372:7373"}
        ] do
      @key key
      @value value
      @why why
      test "#{key}=#{inspect(value)} is refused as #{why}" do
        assert SidecarHost.verdict(Map.put(@ok, @key, @value)) ==
                 {:error, {:sidecar_host_unsupported, @why}}
      end
    end

    test "checks in §2.5 order: the first failing precondition names the refusal" do
      assert SidecarHost.verdict(%{@ok | runner_environment: "self-hosted", runc: "1.2.7"}) ==
               {:error, {:sidecar_host_unsupported, "runner_environment"}}

      assert SidecarHost.verdict(%{@ok | runc: "1.2.7", mem_total_mib: 1}) ==
               {:error, {:sidecar_host_unsupported, "runc:1.2.7"}}
    end
  end

  describe "check/3 reads the facts, then judges them" do
    @env %{"RUNNER_ENVIRONMENT" => "github-hosted"}
    # arm64's P0 MemTotal, so the test needn't run on a 7 GB host.
    @meminfo "MemTotal:        8094720 kB\nMemFree:  1 kB\n"

    # P0's hosted-runner shapes (RFC-151 §2.5 "Measured").
    defp docker_version(components \\ [%{"Name" => "runc", "Version" => "1.5.3"}]) do
      JSON.encode!(%{
        "Client" => %{"Version" => "28.0.4", "Arch" => "arm64"},
        "Server" => %{
          "Version" => "28.0.4",
          "Arch" => "arm64",
          "Components" =>
            [
              %{"Name" => "Engine", "Version" => "28.0.4"},
              %{"Name" => "containerd", "Version" => "v2.4.2"}
            ] ++
              components
        }
      })
    end

    defp docker_info(overrides \\ %{}) do
      %{
        "SecurityOptions" => ["name=apparmor", "name=seccomp,profile=builtin", "name=cgroupns"],
        "CgroupVersion" => "2",
        "Architecture" => "aarch64"
      }
      |> Map.merge(overrides)
      |> JSON.encode!()
    end

    defp script(version, info) do
      FakeExec.script([
        {fn {"docker", ["version", "--format", "{{json .}}"], _} -> true end, version},
        {fn {"docker", ["info", "--format", "{{json .}}"], _} -> true end, info}
      ])
    end

    defp ok(output), do: {:ok, %{status: 0, output: output}}

    defp run_check(env \\ @env, meminfo \\ {:ok, @meminfo}),
      do: SidecarHost.check(env, FakeExec, meminfo: fn -> meminfo end)

    test "admits the measured hosted runner and returns the daemon's architecture" do
      script(ok(docker_version()), ok(docker_info()))
      assert run_check() == {:ok, "arm64"}

      assert [{"docker", ["version" | _], v_opts}, {"docker", ["info" | _], i_opts}] =
               FakeExec.calls()

      assert v_opts[:timeout_ms] && i_opts[:timeout_ms]
    end

    test "refuses a runner that isn't GitHub-hosted, from the env it is given" do
      script(ok(docker_version()), ok(docker_info()))
      assert run_check(%{}) == {:error, {:sidecar_host_unsupported, "runner_environment"}}
    end

    test "refuses an engine that reports no runc component" do
      script(ok(docker_version([])), ok(docker_info()))
      assert run_check() == {:error, {:sidecar_host_unsupported, "runc:"}}
    end

    # moby (v26.0.0, v28.0.4) daemon/info.go reports "name=seccomp,profile=" <>
    # seccompProfilePath, which setupSeccompProfile sets to "builtin" (the
    # default), "unconfined", or a custom profile's file path.
    for {options, result} <- [
          {["name=apparmor,profile=default", "name=seccomp,profile=builtin", "name=cgroupns"],
           {:ok, "arm64"}},
          {["name=seccomp,profile=unconfined"],
           {:error, {:sidecar_host_unsupported, "seccomp:unconfined"}}},
          {["name=seccomp"], {:error, {:sidecar_host_unsupported, "seccomp:"}}},
          {["name=seccomp,profile="], {:error, {:sidecar_host_unsupported, "seccomp:"}}},
          {["name=seccomp,profile=default"],
           {:error, {:sidecar_host_unsupported, "seccomp:default"}}},
          {["name=seccomp,profile=/etc/docker/sc.json"],
           {:error, {:sidecar_host_unsupported, "seccomp:/etc/docker/sc.json"}}},
          {["name=apparmor,profile=builtin"], {:error, {:sidecar_host_unsupported, "seccomp"}}},
          {["xname=seccomp,profile=builtin"], {:error, {:sidecar_host_unsupported, "seccomp"}}},
          {["name=seccompx,profile=builtin"], {:error, {:sidecar_host_unsupported, "seccomp"}}},
          {["name=seccomp,profile=unconfined,profile=builtin"],
           {:error, {:sidecar_host_unsupported, "engine:unreadable"}}},
          {["name=seccomp,profile=builtin,profile=builtin"],
           {:error, {:sidecar_host_unsupported, "engine:unreadable"}}},
          {["name=apparmor,name=seccomp,profile=builtin"],
           {:error, {:sidecar_host_unsupported, "engine:unreadable"}}},
          {["name=seccomp,profile=builtin", "name=apparmor,profile=a,profile=b"],
           {:error, {:sidecar_host_unsupported, "engine:unreadable"}}}
        ] do
      @options options
      @result result
      test "SecurityOptions #{inspect(options)} is #{inspect(result)}" do
        script(ok(docker_version()), ok(docker_info(%{"SecurityOptions" => @options})))
        assert run_check() == @result
      end
    end

    test "refuses an engine without seccomp" do
      script(ok(docker_version()), ok(docker_info(%{"SecurityOptions" => ["name=apparmor"]})))
      assert run_check() == {:error, {:sidecar_host_unsupported, "seccomp"}}
    end

    test "refuses cgroup v1" do
      script(ok(docker_version()), ok(docker_info(%{"CgroupVersion" => "1"})))
      assert run_check() == {:error, {:sidecar_host_unsupported, "cgroup:1"}}
    end

    test "refuses MemTotal one MiB under the floor" do
      script(ok(docker_version()), ok(docker_info()))

      assert run_check(@env, {:ok, "MemTotal: #{7372 * 1024} kB\n"}) ==
               {:error, {:sidecar_host_unsupported, "memory:7372:7373"}}
    end

    for {name, version, info, meminfo} <- [
          {"docker is missing", {:error, :enoent}, {:error, :enoent},
           {:ok, "MemTotal: 9999999 kB"}},
          {"the daemon is unreachable", {:ok, %{status: 1, output: "Cannot connect"}},
           {:ok, %{status: 0, output: "{}"}}, {:ok, "MemTotal: 9999999 kB"}},
          {"docker info fails", {:ok, %{status: 0, output: "{}"}},
           {:ok, %{status: 1, output: ""}}, {:ok, "MemTotal: 9999999 kB"}},
          {"the output isn't JSON", {:ok, %{status: 0, output: "WARNING: x"}},
           {:ok, %{status: 0, output: "{}"}}, {:ok, "MemTotal: 9999999 kB"}},
          {"/proc/meminfo is unreadable", {:ok, %{status: 0, output: "{}"}},
           {:ok, %{status: 0, output: "{}"}}, {:error, :enoent}},
          {"/proc/meminfo has no MemTotal", {:ok, %{status: 0, output: "{}"}},
           {:ok, %{status: 0, output: "{}"}}, {:ok, "MemFree: 1 kB"}}
        ] do
      @version version
      @info info
      @meminfo_answer meminfo
      test "refuses when #{name}" do
        script(@version, @info)

        assert run_check(@env, @meminfo_answer) ==
                 {:error, {:sidecar_host_unsupported, "engine:unreadable"}}
      end
    end
  end

  describe "malformed facts are refused, never a crash (review #27)" do
    @admitted %{
      runner_environment: "github-hosted",
      engine: "28.0.4",
      runc: "1.5.3",
      seccomp: "builtin",
      cgroup: "2",
      mem_total_mib: 7905,
      arch: "amd64"
    }

    defp json do
      tree(
        one_of([
          constant(nil),
          boolean(),
          integer(),
          float(),
          string(:printable, max_length: 12)
        ]),
        fn child ->
          one_of([
            list_of(child, max_length: 3),
            map_of(string(:alphanumeric, max_length: 6), child, max_length: 3)
          ])
        end
      )
    end

    # What JSON can't produce, too: verdict/1 is public.
    defp any_term, do: one_of([json(), term()])

    defp refusal?({:error, {:sidecar_host_unsupported, why}}) when is_binary(why), do: true
    defp refusal?(_other), do: false

    property "verdict/1 refuses a non-string fact as engine:unreadable, whatever its shape" do
      check all(
              key <- member_of([:arch, :engine, :runc, :seccomp, :cgroup]),
              value <- filter(any_term(), &(not is_binary(&1) and not is_nil(&1)))
            ) do
        assert SidecarHost.verdict(Map.put(@admitted, key, value)) ==
                 {:error, {:sidecar_host_unsupported, "engine:unreadable"}}
      end
    end

    property "verdict/1 refuses a non-integer MemTotal as engine:unreadable" do
      check all(value <- filter(any_term(), &(not is_integer(&1)))) do
        assert SidecarHost.verdict(%{@admitted | mem_total_mib: value}) ==
                 {:error, {:sidecar_host_unsupported, "engine:unreadable"}}
      end
    end

    property "verdict/1 answers :ok or a refusal for any value of any fact" do
      check all(
              key <- member_of(Map.keys(@admitted)),
              value <- one_of([any_term(), string(:printable)])
            ) do
        result = SidecarHost.verdict(Map.put(@admitted, key, value))
        assert result == :ok or refusal?(result), inspect(result)
      end
    end

    test "check/3 skips malformed Components entries and still finds runc" do
      junk = ["runc", 42, nil, true, ["Name"], %{"Name" => "runc"}, %{"Name" => 1}]

      script(
        ok(docker_version(junk ++ [%{"Name" => "runc", "Version" => "1.5.3"}])),
        ok(docker_info())
      )

      assert run_check() == {:ok, "arm64"}
    end

    for components <- ["runc", 42, true, %{"runc" => "1.5.3"}] do
      @components components
      test "check/3 refuses Components #{inspect(components)} as runc:" do
        FakeExec.script([
          {fn {"docker", ["version" | _], _} -> true end,
           ok(
             JSON.encode!(%{
               "Server" => %{
                 "Version" => "28.0.4",
                 "Arch" => "arm64",
                 "Components" => @components
               }
             })
           )},
          {fn {"docker", ["info" | _], _} -> true end, ok(docker_info())}
        ])

        assert run_check() == {:error, {:sidecar_host_unsupported, "runc:"}}
      end
    end

    property "check/3 never raises on any docker version JSON, with a sound docker info and MemTotal" do
      FakeExec.script([
        {fn {"docker", ["version" | _], _} -> true end,
         fn _call -> Process.get(:docker_version) end},
        {fn {"docker", ["info" | _], _} -> true end, ok(docker_info())}
      ])

      check all(
              components <- list_of(json(), max_length: 4),
              server <- one_of([json(), constant(%{"Version" => "28.0.4", "Arch" => "arm64"})])
            ) do
        version = %{
          "Server" =>
            if(is_map(server), do: Map.put(server, "Components", components), else: server)
        }

        Process.put(:docker_version, ok(JSON.encode!(version)))
        result = run_check()
        assert result == {:ok, "arm64"} or refusal?(result), inspect(result)
      end
    end

    property "check/3 answers {:ok, arch} or a refusal for any docker JSON, never raising" do
      component =
        one_of([
          json(),
          fixed_map(%{"Name" => one_of([constant("runc"), json()]), "Version" => json()})
        ])

      server =
        one_of([
          json(),
          fixed_map(%{
            "Version" => one_of([constant("28.0.4"), json()]),
            "Arch" => one_of([constant("amd64"), json()]),
            "Components" => one_of([json(), list_of(component, max_length: 4)])
          })
        ])

      options =
        one_of([
          json(),
          list_of(one_of([string(:printable, max_length: 30), json()]), max_length: 4)
        ])

      FakeExec.script([
        {fn {"docker", ["version" | _], _} -> true end,
         fn _call -> Process.get(:docker_version) end},
        {fn {"docker", ["info" | _], _} -> true end, fn _call -> Process.get(:docker_info) end}
      ])

      check all(
              version <- one_of([json(), fixed_map(%{"Server" => server})]),
              info <-
                one_of([
                  json(),
                  fixed_map(%{
                    "SecurityOptions" => options,
                    "CgroupVersion" => one_of([constant("2"), json()])
                  })
                ]),
              meminfo <- one_of([constant({:ok, @meminfo}), constant({:ok, 42}), constant(:what)])
            ) do
        Process.put(:docker_version, ok(JSON.encode!(version)))
        Process.put(:docker_info, ok(JSON.encode!(info)))
        result = SidecarHost.check(@env, FakeExec, meminfo: fn -> meminfo end)
        assert result in [{:ok, "amd64"}, {:ok, "arm64"}] or refusal?(result), inspect(result)
      end
    end
  end
end
