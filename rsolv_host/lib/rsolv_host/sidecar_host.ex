defmodule RsolvHost.SidecarHost do
  @moduledoc """
  RFC-151 §2.5: before a sidecar plan, the runner and engine must be ones the
  design was measured on, or the plan is refused as configuration (exit 2,
  `{:sidecar_host_unsupported, why}`), never degraded. Guards against
  misconfiguration, not the runner's operator.

  The memory floor is `T + S + H + B` (§2.3, D5): TEST's limit, the sidecar's,
  the host budget (provisional until G1) and the measured non-container baseline.
  """

  @sidecar_mib 1024
  # ponytail: H and B are G1's to confirm or raise (RFC-151 §2.3); a raise is a host release.
  @host_mib 1536
  @baseline_mib 1229
  # Defence in depth for CVE-2024-29018, should a later phase use a bridge.
  @min_engine Version.parse!("26.0.0")

  @typedoc "What the host read about the runner and the engine."
  @type facts :: %{
          runner_environment: String.t() | nil,
          arch: String.t() | nil,
          engine: String.t() | nil,
          runc: String.t() | nil,
          seccomp: String.t() | nil,
          cgroup: String.t() | nil,
          mem_total_mib: non_neg_integer()
        }

  @type refusal :: {:error, {:sidecar_host_unsupported, String.t()}}

  @doc "The admission floor in MiB: MemTotal below it is refused (D5)."
  @spec memory_floor_mib() :: pos_integer()
  def memory_floor_mib,
    do: RsolvHost.Sandbox.sidecar_test_memory_mib() + @sidecar_mib + @host_mib + @baseline_mib

  @doc "MemTotal in MiB from /proc/meminfo's text."
  @spec mem_total_mib(String.t()) :: {:ok, non_neg_integer()} | :error
  def mem_total_mib(meminfo) when is_binary(meminfo) do
    case Regex.run(~r/^MemTotal:\s+(\d+) kB$/m, meminfo, capture: :all_but_first) do
      [kb] -> {:ok, div(String.to_integer(kb), 1024)}
      nil -> :error
    end
  end

  def mem_total_mib(_meminfo), do: :error

  @doc """
  Whether runc `version` is admitted: strict SemVer with no suffix, past every
  GHSA range (§2.5 table). Every prerelease is refused, so no prerelease
  ordering is needed.
  """
  @spec runc_admitted?(term()) :: boolean()
  def runc_admitted?(version) when is_binary(version) do
    case Regex.run(~r/\A(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)\z/, version,
           capture: :all_but_first
         ) do
      [major, minor, patch] ->
        admitted?(String.to_integer(major), String.to_integer(minor), String.to_integer(patch))

      nil ->
        false
    end
  end

  def runc_admitted?(_version), do: false

  defp admitted?(1, 2, patch), do: patch >= 8
  defp admitted?(1, 3, patch), do: patch >= 3
  defp admitted?(1, minor, _patch) when minor >= 4, do: true
  defp admitted?(major, _minor, _patch) when major >= 2, do: true
  defp admitted?(_major, _minor, _patch), do: false

  @doc """
  Reads the facts (`docker version`, `docker info`, /proc/meminfo, and
  `RUNNER_ENVIRONMENT` from `env`) and judges them. `{:ok, arch}` is the
  daemon's architecture (`amd64` or `arm64`, as the pin table names it), which
  the sidecar's pull and create use. Facts that can't be read are refused as
  `engine:unreadable`. Option `:meminfo` replaces the /proc/meminfo read.
  """
  @spec check(map(), module(), keyword()) :: {:ok, String.t()} | refusal()
  def check(env, exec, opts \\ []) do
    meminfo = Keyword.get(opts, :meminfo, fn -> File.read("/proc/meminfo") end)

    with {:ok, facts} <- facts(env, exec, meminfo),
         :ok <- verdict(facts),
         do: {:ok, facts.arch}
  end

  @json_format "{{json .}}"
  @docker_timeout_ms 30_000

  defp facts(env, exec, meminfo) do
    with {:ok, %{"Server" => %{} = server}} <- docker_json(exec, "version"),
         {:ok, info} <- docker_json(exec, "info"),
         {:ok, seccomp} <- seccomp_profile(info["SecurityOptions"]),
         {:ok, text} <- meminfo.(),
         {:ok, mib} <- mem_total_mib(text) do
      {:ok,
       %{
         runner_environment: env["RUNNER_ENVIRONMENT"],
         arch: server["Arch"],
         engine: server["Version"],
         runc: component(server["Components"], "runc"),
         seccomp: seccomp,
         cgroup: info["CgroupVersion"],
         mem_total_mib: mib
       }}
    else
      _unreadable -> refuse("engine:unreadable")
    end
  end

  defp docker_json(exec, command) do
    with {:ok, %{status: 0, output: output}} <-
           exec.run("docker", [command, "--format", @json_format], timeout_ms: @docker_timeout_ms),
         {:ok, %{} = json} <- JSON.decode(output) do
      {:ok, json}
    else
      _failed_or_not_an_object -> :error
    end
  end

  # moby reports "name=seccomp,profile=<seccompProfilePath>": "builtin" (the
  # default), "unconfined", or a custom profile's path. nil: no seccomp entry.
  defp seccomp_profile(nil), do: {:ok, nil}

  # An entry that repeats a key is unreadable: no value of it can be trusted.
  defp seccomp_profile(options) when is_list(options) do
    with true <- Enum.all?(options, &is_binary/1),
         entries = Enum.map(options, &pairs/1),
         true <- Enum.all?(entries, &unique_keys?/1) do
      {:ok, Enum.find_value(entries, &seccomp_entry/1)}
    else
      false -> :error
    end
  end

  defp seccomp_profile(_malformed), do: :error

  defp pairs(option), do: option |> String.split(",") |> Enum.map(&pair/1)

  defp unique_keys?(pairs), do: length(Enum.uniq_by(pairs, &elem(&1, 0))) == length(pairs)

  defp seccomp_entry(pairs) do
    pairs = Map.new(pairs)
    if pairs["name"] == "seccomp", do: pairs["profile"] || ""
  end

  defp pair(option) do
    case String.split(option, "=", parts: 2) do
      [key, value] -> {key, value}
      [key] -> {key, nil}
    end
  end

  defp component(components, name) do
    components
    |> List.wrap()
    |> Enum.find_value(fn
      %{"Name" => ^name, "Version" => version} -> version
      _other -> nil
    end)
  end

  @doc """
  Judges facts already read, in §2.5's order: the first failing precondition
  names the refusal.
  """
  @spec verdict(facts()) :: :ok | refusal()
  def verdict(facts) do
    with :ok <- runner_environment(facts.runner_environment),
         :ok <- arch(facts.arch),
         :ok <- engine(facts.engine),
         :ok <- runc(facts.runc),
         :ok <- seccomp(facts.seccomp),
         :ok <- cgroup(facts.cgroup),
         do: memory(facts.mem_total_mib, memory_floor_mib())
  end

  defp runner_environment("github-hosted"), do: :ok
  defp runner_environment(_other), do: refuse("runner_environment")

  defp arch(arch) when arch in ["amd64", "arm64"], do: :ok
  defp arch(arch), do: refuse("arch", arch)

  defp engine(version), do: admit(engine_admitted?(version), "engine", version)

  defp engine_admitted?(version) when is_binary(version) do
    case Version.parse(version) do
      {:ok, %Version{pre: []} = parsed} -> Version.compare(parsed, @min_engine) != :lt
      _prerelease_or_unparseable -> false
    end
  end

  defp engine_admitted?(_version), do: false

  defp runc(version), do: admit(runc_admitted?(version), "runc", version)

  defp seccomp("builtin"), do: :ok
  defp seccomp(nil), do: refuse("seccomp")
  defp seccomp(profile), do: refuse("seccomp", profile)

  defp cgroup("2"), do: :ok
  defp cgroup(version), do: refuse("cgroup", version)

  defp memory(mib, floor) when is_integer(mib) and mib >= floor, do: :ok
  defp memory(mib, floor) when is_integer(mib), do: refuse("memory:#{mib}:#{floor}")
  defp memory(_malformed, _floor), do: refuse("engine:unreadable")

  defp admit(true, _fact, _value), do: :ok
  defp admit(false, fact, value), do: refuse(fact, value)

  # Only a string (or nil, for an absent fact) is ever interpolated.
  defp refuse(fact, value) when is_binary(value) or is_nil(value), do: refuse("#{fact}:#{value}")
  defp refuse(_fact, _malformed), do: refuse("engine:unreadable")

  defp refuse(why), do: {:error, {:sidecar_host_unsupported, why}}
end
