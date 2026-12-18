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

  @doc "The admission floor in MiB: MemTotal below it is refused (D5)."
  @spec memory_floor_mib() :: pos_integer()
  def memory_floor_mib,
    do: RsolvHost.Sandbox.sidecar_test_memory_mib() + @sidecar_mib + @host_mib + @baseline_mib

  @doc "MemTotal in MiB from /proc/meminfo's text."
  @spec mem_total_mib(String.t()) :: {:ok, non_neg_integer()} | :error
  def mem_total_mib(meminfo) do
    case Regex.run(~r/^MemTotal:\s+(\d+) kB$/m, meminfo, capture: :all_but_first) do
      [kb] -> {:ok, div(String.to_integer(kb), 1024)}
      nil -> :error
    end
  end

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
end
