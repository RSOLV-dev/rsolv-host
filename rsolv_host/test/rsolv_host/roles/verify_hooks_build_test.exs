defmodule RsolvHost.Roles.VerifyHooksBuildTest do
  # RFC-151 T10b: the verify role's hooks exist only in a test build. This
  # compiles the real sources under `Mix.env() == :prod`, as `mix release`
  # does, into renamed probe modules, and inspects what a release would get.
  # The guard is a release's `known_deps/1`, which keeps only the general
  # deps; the source checks below are a lint on top of it, which code can get
  # past (e.g. `apply/3`, `Map.values/1`). Mix.env is global, so this module
  # runs alone.
  use ExUnit.Case, async: false

  alias RsolvHost.FakeExec

  # Every key the role may read from its `deps`. A new key fails the
  # allowlist test below until it is classified here: a hook (test-only) or
  # a general dep.
  @hook_only [:observe, :sidecar_entry, :before_test, :after_test_exec, :cgroup_read]
  @general [:io, :probe, :stat, :budget_ms, :disk_poll_ms, :disk_allowance_bytes, :meminfo]
  @hooks @hook_only ++ [:allow_unpinned]

  # Compiles `path` as `probe` under `env`, its source passed through
  # `rewrite` first; the probe is unloaded on exit.
  defp compile_as(path, module, probe, env, rewrite \\ & &1) do
    source =
      path
      |> File.read!()
      |> String.replace("defmodule #{inspect(module)} do", "defmodule #{inspect(probe)} do")
      |> rewrite.()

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

  # A lint, not the guard (that is `known_deps/1`, tested below): the role's
  # `deps` are confined: the `:deps` atom and a `deps` variable
  # appear only in `run/3` (its parameter, once into `known_deps/1`, and the
  # one `deps:` key of the context) and in `dep/3`, the one function that reads
  # them, which must be exactly `Keyword.get(ctx.deps, key, default)`. Every
  # other read is `dep(ctx, <literal key>, default)`, except `hook/3`'s, whose
  # callers name their keys as literals. Any other shape (`Map.get(ctx,
  # :deps)`, `ctx[:deps]`, `%{deps: d} = ctx`, an alias in `run/3`) puts the
  # atom or the variable somewhere else; an atom built at runtime is banned.
  defp confinement(source) do
    acc = %{fun: nil, uses: [], keys: [], dynamic: [], dep_defs: [], atom_builders: []}
    {_ast, acc} = source |> Code.string_to_quoted!() |> Macro.prewalk(acc, &walk/2)
    acc
  end

  defp walk({def, _, [head | _]} = node, acc) when def in [:def, :defp] do
    acc = %{acc | fun: fun_name(head)}

    if acc.fun == :dep,
      do: {node, %{acc | dep_defs: [strip(node) | acc.dep_defs]}},
      else: {node, acc}
  end

  defp walk({:deps, _, ctx} = node, acc) when is_atom(ctx),
    do: {node, %{acc | uses: [{acc.fun, :var} | acc.uses]}}

  defp walk(:deps = node, acc), do: {node, %{acc | uses: [{acc.fun, :atom} | acc.uses]}}

  defp walk({name, _, [_ctx, key | _]} = node, acc) when name in [:dep, :hook] do
    if is_atom(key),
      do: {node, %{acc | keys: [key | acc.keys]}},
      else: {node, %{acc | dynamic: [acc.fun | acc.dynamic]}}
  end

  defp walk({{:., _, [mod, f]}, _, _} = node, acc)
       when (mod in [:erlang] and
               f in [
                 :binary_to_atom,
                 :list_to_atom,
                 :binary_to_existing_atom,
                 :list_to_existing_atom
               ]) or
              (is_tuple(mod) and f in [:to_atom, :to_existing_atom]),
       do: {node, %{acc | atom_builders: [{acc.fun, f} | acc.atom_builders]}}

  defp walk(node, acc), do: {node, acc}

  defp strip(ast), do: Macro.prewalk(ast, &Macro.update_meta(&1, fn _ -> [] end))

  defp fun_name({:when, _, [head | _]}), do: fun_name(head)
  defp fun_name({name, _, _}), do: name

  test "lint: the role's deps are read only through run/3 and dep/3, every key is classified, and a prod build names no hook-only one" do
    found = confinement(File.read!(verify_source()))

    assert found.uses |> Enum.reject(&match?({:dep, _}, &1)) |> Enum.frequencies() ==
             %{{:run, :var} => 2, {:run, :atom} => 1}

    dep = "defp dep(ctx, key, default), do: Keyword.get(ctx.deps, key, default)"
    assert found.dep_defs == [strip(Code.string_to_quoted!(dep))]

    assert found.atom_builders == []
    # Only `hook/3` reads by a key it was passed.
    assert found.dynamic |> Enum.reject(&(&1 == :dep)) |> Enum.uniq() == [:hook]
    assert Enum.uniq(found.keys) -- (@hook_only ++ @general) == []
    # The control: the list isn't stale.
    assert @hook_only -- found.keys == []

    prod_atoms =
      atoms(compile_as(verify_source(), RsolvHost.Roles.Verify, VerifyProdKeysProbe, :prod))

    for hook <- @hook_only, do: refute(hook in prod_atoms, inspect(hook))
  end

  test "the guard: a prod build's known_deps/1 keeps exactly the general deps, whatever it is given" do
    # `known_deps/1` is private; the probe alone makes it public to call it.
    public = &String.replace(&1, "defp known_deps(given)", "def known_deps(given)")
    probe = Module.concat(["VerifyProdGuardProbe"])
    compile_as(verify_source(), RsolvHost.Roles.Verify, probe, :prod, public)
    given = for key <- @general ++ @hook_only ++ [:allow_unpinned, :evil], do: {key, key}

    kept = probe.known_deps(given)

    assert Enum.sort(Keyword.keys(kept)) == Enum.sort(@general)
    assert kept == Keyword.take(given, @general)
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
