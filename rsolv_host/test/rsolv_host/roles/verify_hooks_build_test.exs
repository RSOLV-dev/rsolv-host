defmodule RsolvHost.Roles.VerifyHooksBuildTest do
  # RFC-151 T10b: the verify role's hooks exist only in a test build. This
  # compiles the real sources under `Mix.env() == :prod`, as `mix release`
  # does, into renamed probe modules, and inspects what a release would get.
  # Mix.env is global, so this module runs alone.
  use ExUnit.Case, async: false

  alias RsolvHost.FakeExec

  @hooks [:sidecar_entry, :before_test, :after_test_exec, :allow_unpinned]

  # Compiles `path` as `probe` under `env`; the probe is unloaded on exit.
  defp compile_as(path, module, probe, env) do
    source =
      path
      |> File.read!()
      |> String.replace("defmodule #{inspect(module)} do", "defmodule #{inspect(probe)} do")

    previous = Mix.env()
    Mix.env(env)

    try do
      [{^probe, beam}] = Code.compile_string(source, path)

      on_exit(fn ->
        :code.purge(probe)
        :code.delete(probe)
      end)

      beam
    after
      Mix.env(previous)
    end
  end

  defp atoms(beam) do
    {:ok, {_module, [atoms: atoms]}} = :beam_lib.chunks(beam, [:atoms])
    for {_index, atom} <- atoms, do: atom
  end

  defp verify_source, do: :code.which(RsolvHost.Roles.Verify) |> source()
  defp sidecar_source, do: :code.which(RsolvHost.Sidecar) |> source()

  defp source(beam_path) do
    {:ok, {_module, [compile_info: info]}} = :beam_lib.chunks(beam_path, [:compile_info])
    info |> Keyword.fetch!(:source) |> List.to_string()
  end

  test "a prod build of the verify role holds no hook: not one hook name is in its BEAM" do
    test_atoms =
      atoms(compile_as(verify_source(), RsolvHost.Roles.Verify, VerifyTestProbe, :test))

    prod_atoms =
      atoms(compile_as(verify_source(), RsolvHost.Roles.Verify, VerifyProdProbe, :prod))

    # The control: the same source, built for test, reads every hook.
    for hook <- @hooks, do: assert(hook in test_atoms, inspect(hook))
    for hook <- @hooks, do: refute(hook in prod_atoms, inspect(hook))
  end

  test "a prod build of Sidecar ignores allow_unpinned: an off-table entry is refused before any docker call" do
    compile_as(sidecar_source(), RsolvHost.Sidecar, SidecarProdProbe, :prod)
    compile_as(sidecar_source(), RsolvHost.Sidecar, SidecarTestProbe, :test)
    args = fn entry -> [entry, "amd64", FakeExec, [allow_unpinned: true]] end
    {:ok, entry} = RsolvCore.Sidecars.fetch("postgres", 17)
    off_table = %{entry | digests: %{"amd64" => "sha256:" <> String.duplicate("0", 64)}}

    FakeExec.script([])

    assert apply(SidecarProdProbe, :pull, args.(off_table)) == {:error, {:sidecar, :image}}

    assert FakeExec.calls() == []

    # The control: a test build lets the same call reach Docker.
    apply(SidecarTestProbe, :pull, args.(off_table))
    assert [{"docker", ["pull" | _], _} | _] = FakeExec.calls()
  end
end
