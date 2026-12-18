defmodule RsolvHost.Roles.VerifyHooksBuildTest do
  # RFC-151 T10b: the verify role's hooks exist only in a test build. This
  # compiles the real sources under `Mix.env() == :prod`, as `mix release`
  # does, into renamed probe modules, and inspects what a release would get.
  # Mix.env is global, so this module runs alone.
  use ExUnit.Case, async: false

  alias RsolvHost.FakeExec

  # Every key the role may read from its `deps`. A new key fails the
  # allowlist test below until it is classified here: a hook (test-only) or
  # a general dep.
  @hook_only [:observe, :sidecar_entry, :before_test, :after_test_exec]
  @general [:io, :probe, :stat, :budget_ms, :disk_poll_ms, :disk_allowance_bytes, :meminfo]
  @hooks @hook_only ++ [:allow_unpinned]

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

  # Every atom the module's code can name: its atom table, and every atom
  # inside its literals (a map's keys, a keyword list), from the disassembly.
  defp atoms(beam) do
    {:ok, {_module, [atoms: table]}} = :beam_lib.chunks(beam, [:atoms])
    {:beam_file, _module, _exports, _attrs, _info, code} = :beam_disasm.file(beam)
    MapSet.new(for({_index, atom} <- table, do: atom) ++ deep_atoms(code, []))
  end

  defp deep_atoms(term, acc) when is_atom(term), do: [term | acc]
  defp deep_atoms(term, acc) when is_tuple(term), do: deep_atoms(Tuple.to_list(term), acc)
  defp deep_atoms(term, acc) when is_map(term), do: deep_atoms(Map.to_list(term), acc)
  defp deep_atoms([head | tail], acc), do: deep_atoms(tail, deep_atoms(head, acc))
  defp deep_atoms(_other, acc), do: acc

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

  # Every `deps` read in the role's source: `Keyword.get/take/has_key?/fetch`
  # or `[]` on `ctx.deps` (or `run/3`'s `deps`). A read by a non-literal key
  # is recorded with the function it is in; `hook/3`'s callers name their
  # keys as literals. Any other use of `ctx.deps` is a stray.
  defp deps_reads(source) do
    acc = %{keys: [], dynamic: [], stray: [], fun: nil}
    {_ast, acc} = source |> Code.string_to_quoted!() |> Macro.prewalk(acc, &read/2)
    acc
  end

  defp read({def, _, [head | _]} = node, acc) when def in [:def, :defp],
    do: {node, %{acc | fun: fun_name(head)}}

  defp read({{:., _, [{:__aliases__, _, [:Keyword]}, f]}, meta, [deps, key | rest]} = node, acc)
       when f in [:get, :take, :has_key?, :fetch] do
    if deps?(deps), do: {{:read, meta, rest}, key(key, acc)}, else: {node, acc}
  end

  defp read({{:., _, [Access, :get]}, meta, [deps, key]} = node, acc) do
    if deps?(deps), do: {{:read, meta, []}, key(key, acc)}, else: {node, acc}
  end

  defp read({:hook, _, [_ctx, key, _arg]} = node, acc) when is_atom(key),
    do: {node, %{acc | keys: [key | acc.keys]}}

  defp read({{:., _, [{:ctx, _, _}, :deps]}, _, _} = node, acc),
    do: {node, %{acc | stray: [{acc.fun, Macro.to_string(node)} | acc.stray]}}

  defp read({:deps, _, ctx} = node, acc) when is_atom(ctx) and acc.fun != :run,
    do: {node, %{acc | stray: [{acc.fun, :deps} | acc.stray]}}

  defp read(node, acc), do: {node, acc}

  defp deps?({{:., _, [{:ctx, _, _}, :deps]}, _, _}), do: true
  defp deps?({:deps, _, ctx}) when is_atom(ctx), do: true
  defp deps?(_other), do: false

  defp key(key, acc) when is_atom(key), do: %{acc | keys: [key | acc.keys]}

  defp key(keys, acc) when is_list(keys) do
    if Enum.all?(keys, &is_atom/1),
      do: %{acc | keys: keys ++ acc.keys},
      else: %{acc | dynamic: [acc.fun | acc.dynamic]}
  end

  defp key(_dynamic, acc), do: %{acc | dynamic: [acc.fun | acc.dynamic]}

  defp fun_name({:when, _, [head | _]}), do: fun_name(head)
  defp fun_name({name, _, _}), do: name

  test "every deps key the role reads is classified, and a prod build holds none of the hook-only ones" do
    reads = deps_reads(File.read!(verify_source()))

    assert reads.stray == []
    # Only `hook/3` reads by a key it was passed.
    assert Enum.uniq(reads.dynamic) == [:hook]
    assert Enum.uniq(reads.keys) -- (@hook_only ++ @general) == []
    # The control: the list isn't stale.
    assert @hook_only -- reads.keys == []

    prod_atoms =
      atoms(compile_as(verify_source(), RsolvHost.Roles.Verify, VerifyProdKeysProbe, :prod))

    for hook <- @hook_only, do: refute(hook in prod_atoms, inspect(hook))
  end

  test "a prod build of Sidecar ignores allow_unpinned: an off-table entry is refused before any docker call" do
    compile_as(sidecar_source(), RsolvHost.Sidecar, SidecarProdProbe, :prod)
    compile_as(sidecar_source(), RsolvHost.Sidecar, SidecarTestProbe, :test)
    svc = %{kind: "postgres", major: 17, user: "postgres", db: nil, port: 5432, aliases: []}
    args = fn entry -> [svc, entry, "amd64", FakeExec, [allow_unpinned: true]] end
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
