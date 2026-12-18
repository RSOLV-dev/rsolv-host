defmodule RsolvHost.SidecarHost do
  @moduledoc """
  RFC-151 §2.5: before a sidecar plan, the runner and engine must be ones the
  design was measured on, or the plan is refused as configuration (exit 2,
  `{:sidecar_host_unsupported, why}`), never degraded. Guards against
  misconfiguration, not the runner's operator.
  """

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
