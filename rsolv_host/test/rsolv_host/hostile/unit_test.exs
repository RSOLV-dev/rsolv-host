defmodule RsolvHost.Hostile.UnitTest do
  @moduledoc """
  The harness's pure parts, in plain `mix test`. `Hostile.weaken/1`'s TEST
  rule: each rewrite lands among `docker run`'s own options, after `run`
  (the rule's call is sent to `echo` instead of Docker, so its output is the
  argv it built). `Hostile.wrong/1`: a leg that isn't `{name, got, boolean}`
  raises, never passes unchecked.
  """
  use ExUnit.Case, async: true

  alias RsolvHost.{Hostile, VerifyDocker}

  defp argv(opts) do
    image = VerifyDocker.sandbox_image()

    run =
      ~w(run -d --name t --network none --dns 127.0.0.1 --ipc private --entrypoint sleep) ++
        [image, "86400"]

    [{matches?, rewrite} | _] = Hostile.weaken(opts)
    assert matches?.({"docker", run, []})
    {:ok, %{status: 0, output: out}} = rewrite.({"echo", run, [timeout_ms: 60_000]})
    out |> String.trim() |> String.split(" ") |> Enum.map(&if(&1 == image, do: "IMAGE", else: &1))
  end

  test "pid: adds --pid after run, before the image" do
    assert argv(pid: "host") ==
             ~w(run --pid host -d --name t --network none --dns 127.0.0.1 --ipc private --entrypoint sleep IMAGE 86400)
  end

  test "ipc: swaps --ipc private in place" do
    assert argv(ipc: "host") ==
             ~w(run -d --name t --network none --dns 127.0.0.1 --ipc host --entrypoint sleep IMAGE 86400)
  end

  describe "wrong/1" do
    test "answers the legs whose check is false" do
      assert Hostile.wrong([{"a", 1, true}, {"b", 2, false}]) == [{"b", 2}]
    end

    test "a nested list of legs raises rather than going unchecked" do
      assert_raise ArgumentError, fn -> Hostile.wrong([{"a", 1, true}, [{"b", 2, false}]]) end
    end
  end
end
