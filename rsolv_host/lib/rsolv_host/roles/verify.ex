defmodule RsolvHost.Roles.Verify do
  @moduledoc """
  The `verify` role (RFC-150 §5): proves RED→GREEN for one issue on a fresh
  checkout of `base_sha`, with the plan the platform built.

  Before any sandbox starts it reads, in order: the touched paths; base facts
  for them, from git objects in the untouched checkout
  (`RsolvHost.BaseFactsReader`), and the platform's policy verdict; the plan,
  run only once `RsolvCore.VerifyPlan.decode/1` accepts it and it names the
  change set policy accepted; and the post-images, checked against its
  change set (`RsolvHost.PostImages`).

  Then RED, and only after it GREEN, each run two phases (design spec §3,
  B1-B10), every directory under `$RUNNER_TEMP/rsolv`, named by the run
  attempt, issue, side and phase:

  1. **BUILD**, on base code only: a pristine copy of the checkout and a new
     HOME, with a read-only root. Bootstrap and `install` run behind the
     proxy, then the sandbox is disconnected and `prepare` runs. Every `install` and `prepare` step's
     output is kept as that side's build evidence, which the host never
     interprets. Docker must then confirm the sandbox gone
     (`RsolvHost.Sandbox.stop_confirmed/3`) before anything reads what it
     wrote; if it can't, the side is a sandbox error and its directories stay.
  2. The copy and HOME are copied (`cp -a`) into new TEST directories no
     sandbox has mounted, the BUILD ones are removed, and the side's change
     set is written in (`RsolvHost.Copies`: RED gets its snapshot, GREEN the
     whole change set): a path BUILD linked or rewrote is refused.
  3. **TEST**, the one hostile phase: no network, a read-only root, and only
     `test_prepare` (each step its own exec), `test` and the report, every
     one with the plan's `env`. Docker must confirm it gone before its
     directories are removed and before anything later starts.

  Sidecars (RFC-151 §2.4). A plan with `services` runs only on a runner
  `RsolvHost.SidecarHost` admits (else exit 2, nothing posted), and each
  service's pinned image is pulled and checked before RED's BUILD. In each
  side, once TEST has started, a fresh sidecar is made in TEST's network
  namespace (`RsolvHost.Sidecar`), checked, waited for and its evidence
  captured, all before TEST's first exec; every TEST exec then also gets the
  host-derived env (`RsolvHost.Sidecar.test_env/2`), and is followed by a
  daemon-side check that TEST and its sidecars still run. A death there is
  `sandbox_died_<side>`, never the side's result. TEST's teardown removes and
  confirms the sidecars with it; the judged body carries each side's
  `sidecar_evidence`.

  The host never builds a command, never runs git in a tree a sandbox has
  mounted, and never walks one: it copies BUILD's tree for TEST without
  looking inside, opens only the overlay's own targets, each no-follow and
  read no further than the base's size, and the disk watchdog's `du` follows
  no symlink and reads no content (`RsolvHost.Sandbox.watched/4`).

  Disk. Both phases have a read-only root, so a sandbox can write only its
  copy and HOME (bind mounts on the runner's disk), a 1 GiB `/tmp` and a
  64 MiB `/dev/shm` (both tmpfs, in its 4 GiB of memory). The copy and HOME
  have no hard quota: Docker's `--storage-opt size` needs overlay2 on xfs
  with `pquota`, which GitHub-hosted runners (ext4) don't have, and a
  size-limited loop filesystem needs root. So a watchdog polls them, from
  before bootstrap until each phase ends: their size (`du`), and the used
  bytes and inodes of the filesystem they're on (`df`, which also sees a file
  unlinked while still open). A phase past its budget is a sandbox error
  (exit 4), never a verdict; between polls it can overshoot by what it
  writes in 5 s. Docker keeps no container log (`--log-driver none`).

  Assumption: that overshoot is acceptable because the runner is disposable
  and runs this one job (GitHub-hosted runners, ephemeral ARC runners), so
  filling its disk can only fail this job. Persistent or shared self-hosted
  runners aren't supported for verify.

  The verdicts are outcomes (exit 0): `verified`, `verify_failed` and
  `rejected` (by policy, or for want of a plan). What the code under test
  decides is never a verify error: a test past its time limit or its output
  cap is that side's result (`timed_out`, or an empty report). A BUILD
  `install` or `prepare` step that fails, times out or floods its output, or
  an overlay refused, is the side's install failure; a `test_prepare` step
  that does is its `prepare_failed`. A test that timed out is that side's
  result, which the platform fails; only the sandbox's own `timeout` counts,
  not the docker CLI the host stopped. When both sides ran and the platform
  still judges a verify error, its reasons name why: build evidence it
  couldn't check is `build_evidence_refused` and a framework it has no
  evidence rule for `build_evidence_unsupported` (both exit 2), two builds that
  installed different packages `build_env_drift` (exit 3), anything else a
  `verify_error` (exit 4). The sandbox failing (Docker, the image,
  bootstrap, a docker CLI past its grace, a side's deadline before a step
  could start, a teardown Docker can't confirm, a phase past its disk
  budget) is a verify error a new attempt may retry (exit 4).
  """

  alias RsolvCore.{BaseFacts, Sidecars, VerifyPlan}

  alias RsolvHost.{
    ActionsLog,
    BaseFactsReader,
    Copies,
    Http,
    Outcome,
    Platform,
    PostImages,
    Relay,
    Runtimes,
    Sandbox,
    Sidecar,
    SidecarHost,
    TokenKeeper,
    Workspace
  }

  alias RsolvHost.Roles.Scan

  @bootstrap_timeout_ms 900_000
  @bootstrap_max_bytes 1024 * 1024
  @prepare_timeout_ms 300_000
  @report_timeout_ms 60_000
  # How long a failing side waits for a sidecar to finish dying (`settled/4`).
  @settle_ms 2_000
  # ponytail: a step whose output passes its cap is killed (8 MiB of install
  # log, 16 MiB of test output). Raise with evidence.
  @step_max_bytes 8 * 1024 * 1024
  @test_max_bytes 16 * 1024 * 1024
  # Rsolv.Runners.VerifyReport's cap: a bigger report is refused there, so it goes up empty.
  @report_max_bytes 4 * 1024 * 1024
  @log_tail_bytes 64 * 1024
  # Build evidence (spec §3.1): each step's output up to 256 KiB, 1 MiB a side.
  @evidence_step_bytes 256 * 1024
  @evidence_max_bytes 1024 * 1024
  # `timeout`'s status when it stopped a step: TERM, then KILL.
  @timeout_statuses [124, 137]
  # A test the host killed for its output or its disk: KILL's status.
  @killed_status 137
  # ponytail: the project's steps may grow the copy and HOME by 5 GiB past
  # what they use after bootstrap, measured every 5 s (`Sandbox.watched/4`
  # names the overshoot). A GitHub-hosted runner has about 14 GB free.
  @disk_allowance_bytes 5 * 1024 * 1024 * 1024
  @disk_poll_ms 5_000
  # ponytail: a million new inodes a phase, well past a large node_modules;
  # raise with evidence.
  @inode_allowance 1_000_000
  # The role's time (RFC-150 §5), under `rsolv-verify.yml`'s
  # `timeout-minutes: 120`, in minutes:
  #
  #     job setup before the role (checkout, host download and check)  10
  #   + the role's budget: every platform request ends by it           100
  #   + margin                                                          10
  #   = 120
  #
  # Before any sandbox, nothing needs clamping: the token exchange and four
  # platform calls (each at most 4 attempts of 30 s connect and 120 s
  # receive, and 3 waits of at most 60 s: 13) and the base-facts read (5)
  # take at most 70; on a sidecar plan, the host check (two docker calls of
  # at most 30 s: 1) and the image pull (15) and its inspect (1, both
  # `Sidecar.pull/5`) make it 87, before the sandboxes' deadline at 95 (`@reserve_ms` before
  # the budget). RED gets half of what's left when it starts and
  # GREEN the rest. Within a side every stage's own limit is clamped to the
  # side's deadline: BUILD's copy of the checkout (10), its setup and image
  # pulls, bootstrap (15), install (up to 60) and prepare (5); the two
  # copies for TEST (10 each); TEST's setup, test_prepare (5), test (up to
  # 60) and report (1). Unclamped, one side could take over 3 hours.
  # Confirming a sandbox gone is clamped to the role's deadline instead, so
  # a side that used its time is still torn down: at most 4 minutes for
  # BUILD (rm, two inspects, network rm) and 2 for TEST.
  #
  # Past the sandboxes' deadline, a step ends within timeout's 10 s KILL
  # grace and the host's 30 s, a report within 41 s more, the disk
  # baseline's du at most 30 s, the watchdog's last measure at most 35 s,
  # and TEST's teardown at most 2 minutes: 4.5, inside the 5-minute reserve
  # before the verification is posted. A BUILD the deadline cuts short
  # skips TEST, but its teardown may take 4: then the post can outrun the
  # reserve and end `session_timeout` (exit 3), never a verdict.
  #
  # Measured (plan H7, the pinned sandbox image on a workstation, H0's
  # trees): a side's time is bootstrap's (the pytest demo about 25 s,
  # railsgoat at #324's base about 150 s, nearly all Ruby and its gems).
  # BUILD's teardown took about 0.6 s, TEST's 0.2 s, the copies for TEST at
  # most 1 s, and the whole role 60 s (pytest) and 328 s (railsgoat).
  @budget_ms 100 * 60 * 1_000
  @reserve_ms 5 * 60 * 1_000
  @bound ~w(change_set_digest red_digest policy_version)
  @rejections ["issue_rejected", "not_eligible"]

  @doc """
  Runs the role. `deps`: `:io`, `:probe` and `:stat` (passed to
  `RsolvHost.Sandbox.start/1`), `:budget_ms`, the role's deadline: every
  platform request, retries and their waits included, ends by it
  (`RsolvHost.Http.deadline/3`), or the role ends `session_timeout`;
  `:disk_poll_ms` and `:disk_allowance_bytes`, the disk watchdog's interval
  and allowance; and `:meminfo` (passed to `RsolvHost.SidecarHost.check/3`).
  These are general: a release honours them, though the CLI passes no
  `deps`, so it runs on the defaults.

  For tests, and ignored outside a test build (none of their code is
  compiled into a release), the hooks: `:observe`, called with a side's
  directories once its BUILD is copied for TEST and before the BUILD's are
  removed; and the hostile suite's (RFC-151 T10b):
  `:sidecar_entry`, `fn kind, major -> {:ok, entry} | :error end`, resolves
  each service's entry in place of the pin table (`RsolvHost.Sidecar` still
  requires the entry's kind and major to be the service's); `:before_test`,
  called with `%{side:, test_id:, sidecar_ids:}` once per side, after its
  sidecars' evidence and before TEST's first exec; and `:after_test_exec`,
  called with `%{side:, step:, test_id:, sidecar_ids:, check:}` after every
  TEST exec of a sidecar plan and its `RsolvHost.Sidecar.after_exec/1`
  check, whose result is `check`, before the role acts on it. `step` is
  `{:test_prepare, index}`, `:test` or `:report`.
  """
  @spec run(map(), map(), keyword()) :: Outcome.result()
  def run(%{issue: issue}, env, deps \\ []) do
    base = %{issue: issue, env: env, deps: known_deps(deps)}
    io = dep(base, :io, :stdio)

    with {:ok, labels} <- Sandbox.labels(env, issue),
         {:ok, workspace} <- env_value(env, "GITHUB_WORKSPACE", ~r/\A\//),
         {:ok, root} <- copies_root(env, workspace),
         deadline = now() + dep(base, :budget_ms, @budget_ms),
         {:ok, keeper} <- TokenKeeper.start(role: :verify, issue: issue, env: env, io: io) do
      ctx =
        Map.merge(base, %{
          io: io,
          keeper: keeper,
          workspace: workspace,
          root: root,
          deadline: deadline,
          stages: deadline - @reserve_ms,
          labels: labels,
          names: "rsolv-#{labels["rsolv.run"]}-#{labels["rsolv.attempt"]}-#{issue}-verify"
        })

      try do
        verify(ctx)
      after
        TokenKeeper.stop(keeper)
      end
    end
  end

  defp env_value(env, name, format) do
    case env[name] do
      value when is_binary(value) ->
        if value =~ format, do: {:ok, value}, else: {:error, {:missing_env, name}}

      nil ->
        {:error, {:missing_env, name}}
    end
  end

  # The copies must never land in the checkout base facts come from.
  defp copies_root(env, workspace) do
    with {:ok, temp} <- env_value(env, "RUNNER_TEMP", ~r/\A\//) do
      root = Path.expand(Path.join(temp, "rsolv"))
      workspace = Path.expand(workspace)

      if root == workspace or String.starts_with?(root, workspace <> "/"),
        do: {:error, {:missing_env, "RUNNER_TEMP"}},
        else: {:ok, root}
    end
  end

  defp verify(ctx) do
    with {:ok, ctx} <- bound(ctx),
         {:ok, answer} <- touched_paths(ctx),
         {:ok, facts} <-
           BaseFactsReader.read(ctx.workspace, ctx.base, answer.paths, optional: answer.optional),
         ctx = Map.put(ctx, :base_bytes, base_bytes(facts)),
         {:ok, verdict} <- call(ctx, :base_facts, [BaseFacts.to_json(facts)]),
         :ok <- accepted(verdict),
         {:ok, plan} <- plan(ctx, verdict),
         :ok <- touched(plan, answer.touched),
         {:ok, %{"files" => files}} <- call(ctx, :post_images, []),
         {:ok, images} <- PostImages.checked(files, plan.change_set) do
      prove(ctx, plan, images)
    else
      {:outcome, _outcome, _has_patch} = rejected -> rejected
      {:error, {:platform, 409, code}} when code in @rejections -> {:outcome, :rejected, false}
      {:error, :digest_mismatch} -> {:error, :invalid_plan}
      {:ok, _malformed} -> {:error, :malformed_response}
      error -> error
    end
  end

  defp bound(ctx) do
    case TokenKeeper.token(ctx.keeper) do
      {:ok, %{binding: %{"pipeline_run_id" => run, "base_sha" => base}}} ->
        {:ok, Map.merge(ctx, %{run: run, base: base})}

      {:ok, _unbound} ->
        {:error, :run_unbound}

      error ->
        error
    end
  end

  defp call(ctx, fun, args) do
    with {:ok, %{req: req, raw: raw}} <- TokenKeeper.token(ctx.keeper) do
      req = Http.deadline(req, ctx.deadline, :session_timeout)
      apply(Platform, fun, [req, raw, ctx.run, ctx.issue | args])
    end
  end

  defp touched_paths(ctx) do
    with {:ok, answer} <- call(ctx, :touched_paths, []), do: touched_answer(answer)
  end

  @doc """
  The platform's touched-paths answer, checked (RFC-151 T10c): `paths`, the
  ones the patches touch (`touched`, every path when an answer from before
  RFC-151 lacks it) and the workflow probes the base-facts reader may drop
  (`optional`, none when absent). Both must be within `paths`, and no
  `optional` path may be touched or anything but a workflow file, so a
  touched path is always read. No list may repeat a path or hold more than
  `BaseFactsReader.max_paths/0` (`too_many_touched_paths`, checked first).
  """
  @spec touched_answer(term()) ::
          {:ok, %{paths: list(), touched: list(), optional: list()}}
          | {:error, :invalid_touched_paths | :too_many_touched_paths | :malformed_response}
  def touched_answer(%{"paths" => paths} = answer) when is_list(paths) do
    case {Map.get(answer, "touched", paths), Map.get(answer, "optional", [])} do
      {touched, optional} when is_list(touched) and is_list(optional) ->
        with :ok <- BaseFactsReader.counted([paths, touched, optional]),
             do: answer_sets(paths, touched, optional)

      _malformed ->
        {:error, :malformed_response}
    end
  end

  def touched_answer(_malformed), do: {:error, :malformed_response}

  # Counted first, so the sets are built from at most 4,096 paths each.
  defp answer_sets(paths, touched, optional) do
    [all, hit, opt] = sets = Enum.map([paths, touched, optional], &MapSet.new/1)
    unique? = Enum.map(sets, &MapSet.size/1) == Enum.map([paths, touched, optional], &length/1)

    if unique? and MapSet.subset?(hit, all) and MapSet.subset?(opt, all) and
         MapSet.disjoint?(opt, hit) and Enum.all?(optional, &Scan.workflow_path?/1),
       do: {:ok, %{paths: paths, touched: touched, optional: optional}},
       else: {:error, :invalid_touched_paths}
  end

  # The platform can neither leave a changed path out of `touched` nor pass
  # it off as optional: either way its base wasn't required.
  defp touched(plan, touched) do
    touched = MapSet.new(touched)
    if Enum.all?(plan.change_set, &(&1.path in touched)), do: :ok, else: {:error, :invalid_plan}
  end

  # Every touched regular base blob's bytes, read from git before any sandbox:
  # what `Copies` checks an overlay target against.
  defp base_bytes(facts),
    do:
      for(
        {path, %{type: :blob, content: bytes}} <- facts.paths,
        is_binary(bytes),
        into: %{},
        do: {path, bytes}
      )

  defp accepted(%{"status" => "accepted"}), do: :ok
  defp accepted(%{"status" => "rejected"}), do: {:outcome, :rejected, false}
  defp accepted(_malformed), do: {:error, :malformed_response}

  defp plan(ctx, verdict) do
    with {:ok, json} <- call(ctx, :verify_plan, []),
         {:ok, plan} <- VerifyPlan.decode(json) do
      if Map.take(json, @bound) == Map.take(verdict, @bound),
        do: {:ok, plan},
        else: {:error, :invalid_plan}
    end
  end

  defp prove(ctx, plan, images) do
    with {:ok, ctx} <- sidecar_images(ctx, plan) do
      trap = Sandbox.trap_sigterm(ctx.labels)

      try do
        Sandbox.remove_stale(ctx.labels)
        ctx |> Map.put(:created, created(trap)) |> sides(plan, images)
      after
        Sandbox.untrap_sigterm(trap)
        peak_rss(ctx, plan)
      end
    end
  end

  # §2.5, then §2.3: the runner must admit sidecars, and each image is pulled
  # and checked before RED's BUILD, so its disk lands before any baseline. A
  # refused runner is configuration, posted nowhere; a failed pull the sandbox's.
  defp sidecar_images(ctx, %{services: []}), do: {:ok, ctx}

  defp sidecar_images(ctx, plan) do
    exec = RsolvHost.exec()

    with {:ok, arch} <- SidecarHost.check(ctx.env, exec, given(meminfo: dep(ctx, :meminfo, nil))),
         :ok <- pull(ctx, plan.services, arch, exec) do
      {:ok, Map.put(ctx, :arch, arch)}
    else
      {:error, {:sidecar_host_unsupported, _why}} = refused -> refused
      {:error, reason} -> report(ctx, plan, %{"error" => "sandbox"}, reason)
    end
  end

  defp pull(ctx, services, arch, exec) do
    Enum.reduce_while(services, :ok, fn svc, :ok ->
      case Sidecar.pull(svc, entry(ctx, svc), arch, exec, Map.to_list(unpinned(ctx))) do
        :ok -> {:cont, :ok}
        error -> {:halt, error}
      end
    end)
  end

  # The one reader of the role's `deps`; `VerifyHooksBuildTest` lints every
  # other function into calling it with a literal key. The guard for a release
  # is `known_deps/1`: what it drops, nothing can read.
  defp dep(ctx, key, default), do: Keyword.get(ctx.deps, key, default)

  # The ones set, for a callee that defaults what isn't passed.
  defp given(opts), do: Enum.reject(opts, fn {_key, value} -> is_nil(value) end)

  # The pin table's entry; `VerifyPlan.decode/1` admitted only pinned services,
  # and `Sidecar` refuses anything else (`:error` included) as `{:sidecar, :image}`.
  # A test build's `:sidecar_entry` may replace it (and only then lifts
  # `Sidecar`'s pin check, never its kind and major match); its other hooks
  # run in the live side. A release compiles none of it.
  if Mix.env() == :test do
    defp known_deps(given), do: given

    defp entry(ctx, %{kind: kind, major: major}) do
      fetch = dep(ctx, :sidecar_entry, &Sidecars.fetch/2)
      with {:ok, entry} <- fetch.(kind, major), do: entry
    end

    # With the hook set, every service's entry is the hook's (it replaces the
    # pin table outright), so lifting the pin check for all of them lifts it
    # only for entries the hook supplied; a pinned one passes it anyway.
    # `Sidecar` still requires each entry's kind and major to be its service's.
    defp unpinned(ctx),
      do: if(dep(ctx, :sidecar_entry, nil), do: %{allow_unpinned: true}, else: %{})

    defp before_test_hook(ctx, sbx, side),
      do: hook(ctx, :before_test, %{side: side} |> Map.merge(ids(sbx)))

    defp after_test_exec_hook(ctx, sbx, step, check),
      do:
        hook(
          ctx,
          :after_test_exec,
          %{side: ctx.test_side, step: step, check: check} |> Map.merge(ids(sbx))
        )

    defp observe_hook(ctx, dirs), do: hook(ctx, :observe, dirs)

    # The host's reads of TEST's cgroup (`Sidecar.after_exec/1`); a release
    # always reads the files.
    defp host_read(ctx), do: dep(ctx, :cgroup_read, &File.read/1)

    defp ids(sbx), do: %{test_id: sbx.ids.sandbox, sidecar_ids: Sandbox.sidecar_ids(sbx)}

    defp hook(ctx, name, arg) do
      case dep(ctx, name, nil) do
        nil -> :ok
        fun -> fun.(arg)
      end
    end
  else
    # The guard: a release keeps only the general deps, so no hook's key
    # reaches its context, however the code reads it.
    defp known_deps(given),
      do:
        Keyword.take(given, [
          :io,
          :probe,
          :stat,
          :budget_ms,
          :disk_poll_ms,
          :disk_allowance_bytes,
          :meminfo
        ])

    defp entry(_ctx, %{kind: kind, major: major}) do
      with {:ok, entry} <- Sidecars.fetch(kind, major), do: entry
    end

    defp unpinned(_ctx), do: %{}
    defp observe_hook(_ctx, _dirs), do: :ok
    defp host_read(_ctx), do: &File.read/1
    defp before_test_hook(_ctx, _sbx, _side), do: :ok
    defp after_test_exec_hook(_ctx, _sbx, _step, _check), do: :ok
  end

  # G1(a): the released binary's peak memory, for the job log only.
  defp peak_rss(_ctx, %{services: []}), do: :ok

  defp peak_rss(ctx, _plan) do
    with {:ok, status} <- File.read("/proc/self/status"),
         [kb] <- Regex.run(~r/^VmHWM:\s+(\d+) kB$/m, status, capture: :all_but_first) do
      mib = div(String.to_integer(kb), 1024)
      ActionsLog.notice("RSOLV", "rsolv-host peak RSS: #{mib} MiB", ctx.io)
    end
  end

  defp sides(ctx, plan, images) do
    {:ok, red_entries} = VerifyPlan.red(plan.change_set, plan.red_paths)
    red_deadline = now() + div(ctx.stages - now(), 2)

    with {:ok, red, red_built, red_sidecars} <-
           side(ctx, plan, {red_entries, images}, "red", red_deadline),
         {:ok, green, green_built, green_sidecars} <-
           side(ctx, plan, {plan.change_set, images}, "green", ctx.stages) do
      body = %{
        "red" => red,
        "green" => green,
        "build_evidence" => %{"red" => red_built, "green" => green_built}
      }

      body =
        if plan.services == [],
          do: body,
          else:
            Map.put(body, "sidecar_evidence", %{"red" => red_sidecars, "green" => green_sidecars})

      report(ctx, plan, body, :judged)
    else
      {:verify_error, kind, reason} -> report(ctx, plan, %{"error" => kind}, reason)
    end
  end

  defp created({:ok, %{created: created}}), do: created
  defp created({:error, _not_trapped}), do: nil

  # One side: BUILD on the base, then TEST on a copy of it with `overlay`
  # written in.
  defp side(ctx, plan, overlay, side, deadline) do
    name = "#{ctx.names}-#{side}"

    dirs = %{
      name: name,
      build: Path.join(ctx.root, name <> "-build"),
      build_home: Path.join(ctx.root, "home-" <> name <> "-build"),
      test: Path.join(ctx.root, name <> "-test"),
      test_home: Path.join(ctx.root, name <> "-test-home")
    }

    with {:ok, evidence} <- build(ctx, plan, side, dirs, deadline),
         {:ok, result, sidecars} <- test(ctx, plan, overlay, side, dirs, deadline),
         do: {:ok, result, evidence, sidecars}
  end

  # BUILD (B1): a pristine copy of the checkout and a new HOME, online for
  # bootstrap and `install`, then offline for `prepare`. Once Docker has
  # confirmed it gone (B2), its copy and HOME are copied for TEST (B3) and
  # removed.
  defp build(ctx, plan, side, dirs, deadline) do
    with :ok <- home(ctx, dirs.name <> "-build"),
         :ok <- copy(ctx.workspace, dirs.build, deadline) |> or_remove(ctx, dirs) do
      ctx
      |> start(dirs.name <> "-build", dirs.build, dirs.build_home, deadline, read_only: true)
      |> contained(ctx, &build_steps(ctx, &1, plan, side, deadline))
      |> built(ctx, side, dirs, deadline)
    end
  end

  # No sandbox has mounted them yet.
  defp or_remove(:ok, _ctx, _dirs), do: :ok

  defp or_remove(failed, ctx, dirs) do
    remove(ctx, [dirs.build, dirs.build_home])
    failed
  end

  defp home(ctx, name) do
    case Sandbox.make_home(ctx.env["RUNNER_TEMP"], name) do
      {:ok, _home} -> :ok
      {:error, :exists} -> {:verify_error, "sandbox", {:sandbox_setup, :home}}
    end
  end

  # A copy gets what's left of its side's time. Only the checkout's is
  # sanitized: the host walks nothing in a tree BUILD wrote.
  defp copy(src, dest, deadline, opts \\ []) do
    with left when left > 0 <- deadline - now(),
         :ok <- Workspace.copy(src, dest, [timeout_ms: left] ++ opts) do
      :ok
    else
      left when is_integer(left) -> {:verify_error, "sandbox", {:sandbox, :deadline}}
      {:error, :exists} -> {:verify_error, "sandbox", {:sandbox_setup, :copy}}
      {:error, reason} -> {:verify_error, "sandbox", reason}
    end
  end

  defp built({{:ok, evidence}, :ok}, ctx, side, dirs, deadline) do
    result =
      with :ok <- copy(dirs.build, dirs.test, deadline, sanitize: false),
           :ok <- copy(dirs.build_home, dirs.test_home, deadline, sanitize: false) do
        observe_hook(ctx, Map.put(dirs, :side, side))
        {:ok, evidence}
      end

    remove(ctx, [dirs.build, dirs.build_home])
    if result != {:ok, evidence}, do: remove(ctx, [dirs.test, dirs.test_home])
    result
  end

  defp built({failed, :ok}, ctx, _side, dirs, _deadline) do
    remove(ctx, [dirs.build, dirs.build_home])
    failed
  end

  defp built({_result, :error}, ctx, side, dirs, _deadline),
    do: unconfirmed(ctx, side <> " BUILD", [dirs.build, dirs.build_home])

  defp built({failed, :not_started}, ctx, _side, dirs, _deadline) do
    remove(ctx, [dirs.build, dirs.build_home])
    failed
  end

  # TEST (B4-B7): the overlay, then an offline sandbox with a read-only root,
  # and its sidecars (§2.4), running only `test_prepare`, `test` and the
  # report, with the plan's env and the sidecars'. With sidecars, every TEST
  # exec is followed by `Sidecar.after_exec/1` (`checked/3`).
  defp test(ctx, plan, {entries, images}, side, dirs, deadline) do
    case Copies.write_images(dirs.test, entries, images, ctx.base_bytes) do
      :ok ->
        ctx
        |> start(dirs.name <> "-test", dirs.test, dirs.test_home, deadline,
          egress: :none,
          read_only: true,
          services: plan.services
        )
        |> with_sidecars(ctx, plan, deadline)
        |> contained(ctx, &test_steps(ctx, &1, &2, plan, side, deadline))
        |> tested(ctx, side, dirs)

      {:error, {:unsafe_path, _path}} ->
        remove(ctx, [dirs.test, dirs.test_home])
        {:verify_error, "install_failed_" <> side, :overlay_refused}
    end
  end

  defp tested({result, :ok}, ctx, _side, dirs) do
    remove(ctx, [dirs.test, dirs.test_home])
    result
  end

  defp tested({_result, :error}, ctx, side, dirs),
    do: unconfirmed(ctx, side <> " TEST", [dirs.test, dirs.test_home])

  defp tested({failed, :not_started}, ctx, _side, dirs) do
    remove(ctx, [dirs.test, dirs.test_home])
    failed
  end

  # Each service's sidecar, in TEST's namespace, named as `Sandbox.start/1`
  # recorded it, so its ID (or, with none, its name) reaches teardown.
  # It runs before `contained/3`'s catch, so it has its own: on a raise,
  # TEST and every sidecar (by its name, the IDs not yet recorded) are removed.
  defp with_sidecars({:ok, sbx}, ctx, plan, deadline) do
    sidecars(sbx, ctx, plan, deadline)
  catch
    kind, reason ->
      Sandbox.stop(sbx, ctx.io)
      :erlang.raise(kind, reason, __STACKTRACE__)
  end

  defp with_sidecars(not_started, _ctx, _plan, _deadline), do: not_started

  defp sidecars(sbx, ctx, plan, deadline) do
    Enum.reduce_while(plan.services, {:ok, sbx, %{env: %{}, evidence: []}}, fn svc,
                                                                               {:ok, sbx, acc} ->
      case sidecar(ctx, sbx, svc, deadline) do
        {:ok, sbx, env, evidence} ->
          {:cont,
           {:ok, sbx, %{env: Map.merge(acc.env, env), evidence: acc.evidence ++ [evidence]}}}

        {:error, sbx, reason} ->
          {:halt, {:sidecar_failed, sbx, reason}}
      end
    end)
  end

  defp sidecar(ctx, sbx, svc, deadline) do
    name = Sandbox.sidecar_name(sbx, svc)

    with {:ok, path} <- Sidecar.test_path(sbx.exec, sbx.ids.sandbox),
         {:ok, id, evidence} <-
           Sidecar.start(
             svc,
             Map.merge(unpinned(ctx), %{
               exec: sbx.exec,
               entry: entry(ctx, svc),
               name: name,
               test_id: sbx.ids.sandbox,
               labels: ctx.labels,
               arch: ctx.arch,
               created: ctx.created,
               deadline: deadline
             })
           ) do
      {:ok, Sandbox.record_sidecar(sbx, name, id), Sidecar.test_env(svc, path), evidence}
    else
      {:error, reason, id_or_name} ->
        {:error, Sandbox.record_sidecar(sbx, name, id_or_name), reason}

      {:error, reason} ->
        {:error, sbx, reason}
    end
  end

  defp start(ctx, name, copy, home, deadline, opts) do
    [name: name, network: name <> "-net", copy_dir: copy, home_dir: home]
    |> Keyword.merge(runner_temp: ctx.env["RUNNER_TEMP"], labels: ctx.labels)
    |> Keyword.merge(created: ctx.created, deadline: deadline, confirm: true)
    |> Keyword.merge(given(probe: dep(ctx, :probe, nil), stat: dep(ctx, :stat, nil)))
    |> Keyword.merge(opts)
    |> Sandbox.start()
  end

  # Runs `fun` in the sandbox, then has Docker confirm it gone (B2, B7):
  # `{result, :ok | :error}`, or `:not_started`. Teardown is clamped to the
  # role's deadline, not the side's, so a side that used all its time is
  # still torn down.
  defp contained({:ok, sbx}, ctx, fun) do
    result =
      try do
        fun.(sbx)
      catch
        kind, reason ->
          Sandbox.stop(sbx, ctx.io)
          :erlang.raise(kind, reason, __STACKTRACE__)
      end

    {result, Sandbox.stop_confirmed(sbx, ctx.io, ctx.deadline)}
  end

  defp contained({:ok, sbx, sidecars}, ctx, fun),
    do: contained({:ok, sbx}, ctx, &fun.(&1, sidecars))

  # TEST and whatever of its sidecar was made are removed, and must be confirmed gone.
  defp contained({:sidecar_failed, sbx, reason}, ctx, _fun),
    do: {{:verify_error, "sandbox", reason}, Sandbox.stop_confirmed(sbx, ctx.io, ctx.deadline)}

  # A sandbox that didn't start: `:not_started` once Docker confirmed nothing
  # it made is left (`confirm: true`), else unconfirmed.
  defp contained({:error, {:sandbox, :teardown}}, _ctx, _fun),
    do: {{:verify_error, "sandbox", {:sandbox, :teardown}}, :error}

  defp contained({:error, reason}, _ctx, _fun),
    do: {{:verify_error, "sandbox", sandbox_reason(reason)}, :not_started}

  # Something may still run in what it mounted: it stays, and nothing later
  # starts.
  defp unconfirmed(ctx, which, dirs) do
    ActionsLog.warning(
      "RSOLV",
      "Docker didn't confirm the #{which} sandbox removed; left #{Enum.join(dirs, ", ")}.",
      ctx.io
    )

    {:verify_error, "sandbox", {:sandbox, :teardown}}
  end

  defp remove(ctx, dirs), do: Enum.each(dirs, &Sandbox.remove_dir(&1, ctx.io))

  # A Docker step its side's deadline stopped is the sandbox's failure, as a
  # bootstrap it stopped is: a side's deadline isn't the role's budget.
  defp sandbox_reason(:session_timeout), do: {:sandbox, :deadline}
  defp sandbox_reason(reason), do: reason

  # Bootstrap and the project's steps run under the disk watchdog, from what
  # the copy and HOME use before bootstrap.
  defp build_steps(ctx, sbx, plan, side, deadline) do
    failed = {:verify_error, "install_failed_" <> side, :verify_error}

    sbx
    |> Sandbox.disk_used()
    |> watched(ctx, sbx, fn ->
      with :ok <- bootstrap(ctx, sbx, deadline), do: project(ctx, sbx, plan, failed, deadline)
    end)
    |> within_disk(ctx, side)
  end

  defp project(ctx, sbx, plan, failed, deadline) do
    install = min(now() + plan.install_timeout_s * 1_000, deadline)

    with {:ok, installed} <- run_steps(ctx, sbx, {:install, plan.install}, install, failed),
         :ok <- offline(sbx),
         {:ok, prepared} <-
           run_steps(
             ctx,
             sbx,
             {:prepare, plan.prepare},
             min(now() + @prepare_timeout_ms, deadline),
             failed
           ) do
      {install, prepare} = (installed ++ prepared) |> evidence() |> Enum.split(length(installed))
      {:ok, %{"install" => install, "prepare" => prepare}}
    end
  end

  # Build evidence (spec §3.1): each step's output, base64, or truncated past
  # its own cap or the side's total. Base code wrote it, before any fix byte
  # existed (B1).
  defp evidence(outputs) do
    outputs
    |> Enum.map_reduce(0, fn
      output, total
      when is_binary(output) and total + byte_size(output) <= @evidence_max_bytes ->
        {Base.encode64(output), total + byte_size(output)}

      _over, total ->
        {%{"truncated" => true}, total}
    end)
    |> elem(0)
  end

  # The phase may grow its copy and HOME (du), and their filesystem's used
  # bytes and inodes (df), by the allowances, from `used` when it started.
  defp watched({:ok, used}, ctx, sbx, fun) do
    poll_ms = dep(ctx, :disk_poll_ms, @disk_poll_ms)
    allowance = dep(ctx, :disk_allowance_bytes, @disk_allowance_bytes)

    limits = %{
      du: used.du + allowance,
      fs: used.fs + allowance,
      inodes: used.inodes + @inode_allowance
    }

    Sandbox.watched(sbx, limits, poll_ms, fun)
  end

  defp watched(:error, _ctx, _sbx, _fun), do: {:error, :disk_limit}

  # Past the budget is the sandbox's failure (exit 4), never a side's result:
  # the watchdog polls, so how far past depends on timing, not on the code.
  defp within_disk({:error, :disk_limit}, ctx, side) do
    ActionsLog.warning(
      "RSOLV",
      "The #{side} sandbox wrote past its disk budget and was stopped (disk_limit).",
      ctx.io
    )

    {:verify_error, "sandbox", {:sandbox, :disk_limit}}
  end

  defp within_disk(result, _ctx, _side), do: result

  # A new disk baseline for TEST, then `test_prepare` (each step its own
  # exec; its output is only logged) and the test, each under the watchdog.
  defp test_steps(ctx, sbx, sidecars, plan, side, deadline) do
    plan = %{plan | env: Map.merge(plan.env, sidecars.env)}
    ctx = if plan.services == [], do: ctx, else: Map.put(ctx, :test_side, side)
    before_test_hook(ctx, sbx, side)

    with {:ok, result} <- test_steps(ctx, sbx, plan, side, deadline),
         do: {:ok, result, sidecars.evidence}
  end

  defp test_steps(ctx, sbx, plan, side, deadline) do
    failed = {:verify_error, "prepare_failed_" <> side, :verify_error}
    used = Sandbox.disk_used(sbx)

    case ctx |> test_prepare(sbx, plan, used, failed, deadline) |> within_disk(ctx, side) do
      {:ok, _outputs} ->
        used
        |> watched(ctx, sbx, fn -> run_test(ctx, sbx, plan, deadline) end)
        |> within_disk(ctx, side)

      failed_or_error ->
        failed_or_error
    end
  end

  defp test_prepare(_ctx, _sbx, %{test_prepare: []}, _used, _failed, _deadline), do: {:ok, []}

  defp test_prepare(ctx, sbx, plan, used, failed, deadline) do
    prepare = min(now() + @prepare_timeout_ms, deadline)

    watched(used, ctx, sbx, fn ->
      run_steps(ctx, sbx, {:test_prepare, plan.test_prepare}, prepare, failed, plan.env)
    end)
  end

  # Bootstrap sets up the sandbox's own toolchains, so its failure is the
  # sandbox's (retryable), never the project's install failing.
  defp bootstrap(ctx, sbx, deadline) do
    with {:ok, %{status: 0, output: output}} <-
           Sandbox.exec(sbx, ["rsolv-sandbox", "bootstrap"],
             input: Sandbox.bootstrap_input(ctx.env["RSOLV_EXACT_RUNTIME_VERSIONS"]),
             timeout_ms: min(@bootstrap_timeout_ms, deadline - now()),
             max_bytes: @bootstrap_max_bytes
           ),
         %{"ok" => true, "log_tail" => tail} = result when is_binary(tail) <-
           Relay.last_object(output) do
      ActionsLog.untrusted(tail, ctx.io)
      Runtimes.annotate(result["runtimes"], ctx.io)
    else
      _failed -> {:verify_error, "sandbox", {:sandbox, :bootstrap}}
    end
  end

  # One deadline for all of a stage's steps. Each step's output is logged;
  # `{:ok, outputs}` keeps it, or `:over` past the evidence step cap. Any
  # step that fails, times out or floods its output is `failed`.
  defp run_steps(ctx, sbx, {stage, argvs}, deadline, failed, env \\ %{}) do
    argvs
    |> Enum.with_index()
    |> Enum.reduce_while({:ok, []}, fn {argv, i}, {:ok, outputs} ->
      case sbx |> timed(argv, deadline, @step_max_bytes, env) |> checked(ctx, sbx, {stage, i}) do
        {:verify_error, _kind, _reason} = died_or_unchecked ->
          {:halt, died_or_unchecked}

        {:ok, 0, output} ->
          log(ctx, output)
          {:cont, {:ok, [kept(output) | outputs]}}

        {:ok, _status, output} ->
          log(ctx, output)
          {:halt, failed}

        {:timed_out, _status} ->
          {:halt, failed}

        {:error, :output_too_large} ->
          {:halt, failed}

        {:error, reason} ->
          {:halt, {:verify_error, "sandbox", {:sandbox, reason}}}
      end
    end)
    |> case do
      {:ok, outputs} -> {:ok, Enum.reverse(outputs)}
      halted -> halted
    end
  end

  defp kept(output) when byte_size(output) <= @evidence_step_bytes, do: output
  defp kept(_output), do: :over

  defp offline(sbx) do
    case Sandbox.disconnect(sbx) do
      :ok -> :ok
      {:error, reason} -> {:verify_error, "sandbox", sandbox_reason(reason)}
    end
  end

  defp run_test(ctx, sbx, plan, deadline) do
    sbx
    |> timed(
      plan.test,
      min(now() + plan.test_timeout_s * 1_000, deadline),
      @test_max_bytes,
      plan.env
    )
    |> checked(ctx, sbx, :test)
    |> case do
      {:verify_error, _kind, _reason} = died_or_unchecked ->
        died_or_unchecked

      {:ok, status, output} ->
        log(ctx, output)

        with {:ok, report} <- report_bytes(ctx, sbx, plan, output, deadline),
             do: {:ok, side_result(status, false, report)}

      {:timed_out, status} ->
        {:ok, side_result(status, true, "")}

      {:error, :output_too_large} ->
        {:ok, side_result(@killed_status, false, "")}

      {:error, reason} ->
        {:verify_error, "sandbox", {:sandbox, reason}}
    end
    |> settled(ctx, sbx, deadline)
  end

  # Accidental sidecar deaths, not an adversarial guarantee. A test can stop
  # its database and fail before Docker reports the stop: `pg_ctl stop -m
  # immediate` kills the test's backend at once while the postmaster (PID 1)
  # is still exiting (H8a: on CI, ~33 ms after the host's check read it
  # running). So a failing side with sidecars waits, by `docker wait` and at
  # most `@settle_ms` (clamped to its deadline), then checks once more. Test
  # code that wants a RED needs no dead sidecar, and can delay a kill past
  # any window: that DB-mediated forgery is RFC-151's accepted residual (D10),
  # left to the behavioural gates. A passing side doesn't wait.
  defp settled({:ok, %{"exit_code" => 0, "timed_out" => false}} = passed, _ctx, _sbx, _deadline),
    do: passed

  defp settled({:ok, _failed} = result, %{test_side: side} = ctx, sbx, deadline) do
    ids = Sandbox.sidecar_ids(sbx)

    with :ok <- Sidecar.await_exit(sbx.exec, ids, min(now() + @settle_ms, deadline)) do
      Sidecar.after_exec(%{
        exec: sbx.exec,
        test_id: sbx.ids.sandbox,
        sidecar_ids: ids,
        read: host_read(ctx)
      })
    end
    |> acted_on(result, side)
  end

  defp settled(result, _ctx, _sbx, _deadline), do: result

  defp side_result(status, timed_out, report),
    do: %{"exit_code" => status, "timed_out" => timed_out, "report" => Base.encode64(report)}

  # Runs `argv` with what's left before `deadline`, in whole seconds (the
  # sandbox's `timeout` takes seconds). A step stopped by `timeout` once its
  # time was up is `{:timed_out, status}`; the same status any earlier is the
  # step's own. Only that is the code under test timing out: the docker CLI
  # the host stopped past its grace is `{:error, :timeout}`, the sandbox's
  # failure. So is a step its side's deadline left no whole second to start:
  # it never ran, so nothing of the project's timed out (`{:error, :deadline}`).
  defp timed(sbx, argv, deadline, max_bytes, env) do
    start = now()
    limit_ms = div(deadline - start, 1_000) * 1_000

    if limit_ms < 1_000 do
      {:error, :deadline}
    else
      result = Sandbox.exec(sbx, argv, timeout_ms: limit_ms, max_bytes: max_bytes, env: env)
      timed_out(result, now() - start >= limit_ms)
    end
  end

  # §2.4 step 6, after every exec in a TEST with sidecars and before its
  # result means anything: a TEST or sidecar that died is the sandbox's,
  # never the side's result; an inspect Docker can't answer exactly, too.
  # A step the deadline never started ran nothing to check. A test build's
  # `:after_test_exec` sees the check before it is acted on.
  defp checked({:error, :deadline} = never_ran, _ctx, _sbx, _step), do: never_ran

  defp checked(result, %{test_side: side} = ctx, sbx, step) do
    check =
      Sidecar.after_exec(%{
        exec: sbx.exec,
        test_id: sbx.ids.sandbox,
        sidecar_ids: Sandbox.sidecar_ids(sbx),
        read: host_read(ctx)
      })

    after_test_exec_hook(ctx, sbx, step, check)
    acted_on(check, result, side)
  end

  defp checked(result, _ctx, _sbx, _step), do: result

  defp acted_on(:ok, result, _side), do: result
  defp acted_on({:died, why}, _result, side), do: {:verify_error, "sandbox_died_" <> side, why}
  defp acted_on({:error, reason}, _result, _side), do: {:verify_error, "sandbox", reason}

  defp timed_out({:ok, %{status: status}}, true) when status in @timeout_statuses,
    do: {:timed_out, status}

  defp timed_out({:ok, %{status: status, output: output}}, _late), do: {:ok, status, output}
  defp timed_out(error, _late), do: error

  defp report_bytes(_ctx, _sbx, %{report: %{argv: nil}}, output, _deadline)
       when byte_size(output) <= @report_max_bytes,
       do: {:ok, output}

  defp report_bytes(_ctx, _sbx, %{report: %{argv: nil}}, _output, _deadline), do: {:ok, ""}

  # A report that's missing, late or too large goes up empty; Docker failing
  # to read it is the sandbox's failure.
  defp report_bytes(ctx, sbx, %{report: %{argv: argv}} = plan, _output, deadline) do
    sbx
    |> timed(argv, min(now() + @report_timeout_ms, deadline), @report_max_bytes, plan.env)
    |> checked(ctx, sbx, :report)
    |> case do
      {:verify_error, _kind, _reason} = died_or_unchecked ->
        died_or_unchecked

      {:ok, 0, bytes} ->
        {:ok, bytes}

      # The test ran: no time left to read its report is a late report.
      {:error, :deadline} ->
        {:ok, ""}

      {:error, reason} when reason != :output_too_large ->
        {:verify_error, "sandbox", {:sandbox, reason}}

      _missing_late_or_too_large ->
        {:ok, ""}
    end
  end

  defp log(ctx, output) when byte_size(output) > @log_tail_bytes,
    do: log(ctx, binary_part(output, byte_size(output) - @log_tail_bytes, @log_tail_bytes))

  defp log(ctx, output), do: ActionsLog.untrusted(output, ctx.io)

  defp report(ctx, plan, body, reason) do
    body =
      Map.merge(body, %{
        "change_set_digest" => plan.change_set_digest,
        "red_digest" => plan.red_digest,
        "policy_version" => plan.policy_version
      })

    case call(ctx, :verification, [body]) do
      {:ok, %{"verification" => "green"}} -> {:outcome, :verified, false}
      {:ok, %{"verification" => "failed"}} -> {:outcome, :verify_failed, false}
      {:ok, %{"verification" => "verify_error"} = verdict} -> {:error, unjudged(reason, verdict)}
      {:ok, _malformed} -> {:error, :malformed_response}
      error -> error
    end
  end

  # Both sides ran, so the platform's reasons say why it judged nothing: its
  # build evidence rule, or (a report it couldn't parse in time) a verify
  # error a new attempt may retry. Wire strings never become atoms.
  defp unjudged(:judged, %{"reasons" => reasons}) when is_list(reasons),
    do: Enum.find_value(reasons, :verify_error, &build_reason/1)

  defp unjudged(:judged, _verdict), do: :verify_error
  defp unjudged(reason, _verdict), do: reason

  defp build_reason("build_env_drift"), do: :build_env_drift
  defp build_reason("build_evidence_unsupported:" <> _framework), do: :build_evidence_unsupported
  defp build_reason("build_evidence_" <> _why), do: :build_evidence_refused
  defp build_reason(_other), do: nil

  defp now, do: System.monotonic_time(:millisecond)
end
