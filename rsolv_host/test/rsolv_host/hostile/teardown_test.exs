defmodule RsolvHost.Hostile.TeardownTest do
  @moduledoc """
  RFC-151 plan T13: the canaries' teardown leaves the runner as it found it,
  whatever happened before it. Each test starts its own canaries (none may be
  running: `start` refuses otherwise), injects a failure with
  `RSOLV_CANARY_FAIL_AT` (a start step, or `stop:<step>`), and reads what is
  left with `residue`: the lo address, the delegation link, the chain and
  its jumps, both SysV objects, and any recorded process.
  """
  use ExUnit.Case, async: false

  alias RsolvHost.Hostile

  @moduletag :hostile
  @moduletag timeout: 300_000

  setup do
    c = %{dir: Hostile.state_dir()}
    # Whatever a test leaves, its canaries are stopped before the next starts.
    on_exit(fn -> {_out, 0} = Hostile.canaries(c, ["stop"]) end)
    %{c: c}
  end

  defp residue(c), do: c |> Hostile.canaries!(["residue"]) |> String.split()

  test "a start that failed part-way is stopped completely", %{c: c} do
    assert {out, status} = Hostile.canaries(c, ["start"], [{"RSOLV_CANARY_FAIL_AT", "chain"}])
    assert status != 0
    assert out =~ "injected failure at chain"
    assert Enum.sort(residue(c)) == Enum.sort(~w(imds-address chain jumps shm msg))

    assert {_out, 0} = Hostile.canaries(c, ["stop"])
    assert residue(c) == []
  end

  test "stop twice: both succeed, nothing is left", %{c: c} do
    Hostile.canaries!(c, ["start"])
    assert residue(c) != []
    assert {_out, 0} = Hostile.canaries(c, ["stop"])
    assert {_out, 0} = Hostile.canaries(c, ["stop"])
    assert residue(c) == []
  end

  test "a step that fails is named, and every other step still runs", %{c: c} do
    Hostile.canaries!(c, ["start"])

    assert {out, 1} = Hostile.canaries(c, ["stop"], [{"RSOLV_CANARY_FAIL_AT", "stop:chain"}])
    assert out =~ "stop failed: chain"
    assert Enum.sort(residue(c)) == ~w(chain jumps)

    assert {_out, 0} = Hostile.canaries(c, ["stop"])
    assert residue(c) == []
  end

  test "objects already gone count as removed", %{c: c} do
    Hostile.canaries!(c, ["start"])
    [shm, _msg] = c.dir |> Path.join("sysv.ids") |> File.read!() |> String.split()
    Hostile.root!(["ipcrm", "-m", shm])
    Hostile.root!(["ip", "addr", "del", "169.254.169.254/32", "dev", "lo"])

    assert {_out, 0} = Hostile.canaries(c, ["stop"])
    assert residue(c) == []
  end
end
