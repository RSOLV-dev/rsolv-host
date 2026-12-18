defmodule RsolvHost.SidecarHostTest do
  use ExUnit.Case, async: true
  alias RsolvHost.SidecarHost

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
      seccomp: true,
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
          {:seccomp, false, "seccomp"},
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
end
