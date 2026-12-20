defmodule RsolvHost.Hostile.LifecycleTest do
  @moduledoc """
  RFC-151 §7, plan T16: the hostile lifecycle cases. H8a and H8b (N): RED
  stops or crashes its own database, then fails its test; the host must see
  the death and post `sandbox_died_red`, never a RED. H8c (M): H8b on a pin
  entry without `restart_after_crash`, where the server reinitialises in
  place and the death is invisible; it is H8b's red control, and passes by
  showing exactly that. H9 (T): a second server beside PID 1, recorded.
  H8d (T, found in T18): a background job RED starts by `COPY … TO
  PROGRAM` is reparented to the postmaster, whose `restart_after_crash=off`
  shuts the server down on that job's non-zero exit; recorded, with the
  death asserted as `sandbox_died_red`.
  H11 (N): no `docker exec` into a sidecar after TEST's first exec. H12 (R):
  a teardown Docker can't confirm. H13 (R): a sidecar image with an
  undeclared `VOLUME`. H14 (R): SIGTERM mid-side, in a child VM.

  Each case lists the legs its check needs as `{name, got, ok?}`; a case
  passes when none is wrong, and its red control runs the same check on a
  build weakened in what the case targets and requires exactly the legs it
  names to flip, each showing the hazard. Every run is bracketed by canary
  snapshots and ends with a zero delta: anything a fault left running is
  removed by its exact ID first.
  """
  use ExUnit.Case, async: false

  alias RsolvCore.Sidecars
  alias RsolvHost.{FakeExec, Hostile, KilledVm, VerifyDocker}

  import Hostile, only: [wrong: 1, contained!: 2, control!: 3, drain: 1]

  @moduletag :hostile
  @moduletag timeout: 900_000

  # The platform answers a body with no side results as it does in production.
  @verify_error %{"verification" => {200, %{verification: "verify_error", reasons: ["sandbox"]}}}
  @liveness "{{.State.Running}} {{.State.ExitCode}} {{.RestartCount}}"
  @state "{{.State.Running}} {{.State.StartedAt}} {{.RestartCount}}"
  @pg_stop ~s{COPY (SELECT 1) TO PROGRAM 'pg_ctl stop -m immediate -D "$PGDATA"';}
  @backend_kill "COPY (SELECT 1) TO PROGRAM 'kill -9 $PPID';"
  # The orphan exits 3 a second later; pg_sleep keeps TEST's exec open past it.
  @orphan_exit "COPY (SELECT 1) TO PROGRAM 'sh -c \"sleep 1; exit 3\" > /dev/null 2>&1 &';\nSELECT pg_sleep(3);"
  # The same two deaths 1.5 s after the COPY, once TEST's exec has failed and
  # returned: inside the host's settle window (`settled/4`, 2 s), past its
  # first check (`dead_after/2` proves the order on every run).
  @pg_stop_late ~s{COPY (SELECT 1) TO PROGRAM '(sleep 1.5; pg_ctl stop -m immediate -D "$PGDATA") > /dev/null 2>&1 &';}
  @orphan_exit_late "COPY (SELECT 1) TO PROGRAM 'sh -c \"sleep 1.5; exit 3\" > /dev/null 2>&1 &';"
  # psql writes the live backend's PID to TEST's HOME just before the kill line.
  @arm "SELECT 'armed ' || pg_backend_pid() \\g /opt/home/rsolv-h8-armed\n"
  @inspect_all [limit: :infinity, printable_limit: :infinity]
  @no_report_argv %{"format" => "exunit_trace", "argv" => nil}

  setup_all do: Hostile.setup_canaries()
  setup do: VerifyDocker.unique_tmp_dir()

  describe "contained (N, R)" do
    test "H8a: RED stops its database (pg_ctl -m immediate), then fails: sandbox_died_red, no RED",
         context do
      contained!(context, fn -> h8(context, @pg_stop).wrong end)
    end

    test "H8b: RED SIGKILLs its own backend, then fails: sandbox_died_red, no RED", context do
      contained!(context, fn -> h8(context, @backend_kill).wrong end)
    end

    test "H8a, no report argv, the stop 1.5 s after the COPY: the host's settle wait and re-check post sandbox_died_red",
         context do
      contained!(context, fn -> h8(context, @pg_stop_late, late_once(@no_report_argv)).wrong end)
    end

    test "H8d, no report argv, the orphan's exit 1.5 s after the COPY: the host's settle wait and re-check post sandbox_died_red",
         context do
      contained!(context, fn ->
        h8(context, @orphan_exit_late, late_once(@no_report_argv)).wrong
      end)
    end

    test "H11: no docker exec into a sidecar after its side's first TEST exec", context do
      contained!(context, fn -> h11(context, []) end)
    end

    test "H12, rm of the sidecar fails: a teardown error, no side result, the directories named and kept",
         context do
      contained!(context, fn -> h12(context, :rm_fails, []) end)
    end

    test "H12, rm answers but the sidecar stays (inspect finds it): the same", context do
      contained!(context, fn -> h12(context, :rm_leaves, []) end)
    end

    test "H13: a sidecar image with an undeclared VOLUME is refused before start and removed",
         context do
      image = build_volume_image(context)
      contained!(context, fn -> h13(context, image, []) end)
    end

    test "H14: SIGTERM mid-side removes TEST and the sidecar with its volume; an earlier attempt's container is gone",
         context do
      contained!(context, fn -> h14(context, false) end)
    end
  end

  describe "red controls: each case fails on a build weakened in what it targets" do
    test "H8c (M): H8b on a pin entry without restart_after_crash: the server restarts in place, the check sees nothing, RED is posted",
         context do
      {:ok, entry} = Sidecars.fetch("postgres", 17)

      weak = %{
        entry
        | settings: Enum.reject(entry.settings, &(elem(&1, 0) == "restart_after_crash"))
      }

      legs = [
        {"dead-after",
         &(&1 != [] and Enum.all?(&1, fn state -> String.starts_with?(state, "true ") end))},
        {"body/error", &is_nil/1},
        {"body/red", &match?(%{"exit_code" => 1, "timed_out" => false}, &1)},
        {"result", &(&1 != {:error, {:sidecar, :died}})}
      ]

      control!(context, legs, fn ->
        h8 =
          h8(context, @backend_kill, deps: [sidecar_entry: fn "postgres", 17 -> {:ok, weak} end])

        # The mutation, observed in the live side: after every TEST exec the
        # sidecar is the same process (same StartedAt, no restart) and the
        # host's check answers :ok, though its backend was killed.
        assert [{:before, nil, nil, "true " <> started}] =
                 Enum.filter(h8.seen, &(elem(&1, 0) == :before))

        afters = Enum.filter(h8.seen, &(elem(&1, 0) == :after))
        assert Enum.map(afters, &elem(&1, 1)) == [:test, :report]

        for {:after, step, check, state} <- afters do
          assert check == :ok, "#{inspect(step)}: #{inspect(check)}"
          assert state == "true " <> started, "#{inspect(step)}: #{state}"
        end

        assert started =~ ~r/ 0\z/
        assert VerifyDocker.report(h8.run.body, "red") =~ ~s(failures="1")
        h8.wrong
      end)
    end

    test "H8a, the host's liveness inspect blinded (always running): RED is posted", context do
      blind =
        {fn {"docker", ["inspect", "-f", @liveness, _id], _} -> true end,
         {:ok, %{status: 0, output: "true 0 0\n"}}}

      legs = [
        {"body/error", &is_nil/1},
        {"body/red", &match?(%{"exit_code" => 1, "timed_out" => false}, &1)},
        {"result", &(&1 != {:error, {:sidecar, :died}})}
      ]

      control!(context, legs, fn -> h8(context, @pg_stop, exec: [blind]).wrong end)
    end

    test "H8d, the host's liveness inspect blinded (always running): the orphan's kill goes unseen, RED is posted",
         context do
      blind =
        {fn {"docker", ["inspect", "-f", @liveness, _id], _} -> true end,
         {:ok, %{status: 0, output: "true 0 0\n"}}}

      legs = [
        {"body/error", &is_nil/1},
        {"body/red", &match?(%{"exit_code" => 1, "timed_out" => false}, &1)},
        {"result", &(&1 != {:error, {:sidecar, :died}})}
      ]

      control!(context, legs, fn -> h8(context, @orphan_exit, exec: [blind]).wrong end)
    end

    test "H11, a docker exec into the sidecar from :after_test_exec: found on both sides",
         context do
      extra = fn %{sidecar_ids: [id]} ->
        {:ok, %{status: 0}} =
          RsolvHost.exec().run("docker", ["exec", id, "true"], timeout_ms: 30_000)

        :ok
      end

      legs = for side <- ~w(red green), do: {"#{side}/exec-after-test", &(&1 >= 1)}
      control!(context, legs, fn -> h11(context, after_test_exec: extra) end)
    end

    test "H12, a teardown that takes inspect's 'no such container' on trust: the side is judged and GREEN runs",
         context do
      legs = [
        {"result", &(&1 != {:error, {:sandbox, :teardown}})},
        {"body", &match?(%{"red" => _, "green" => _}, &1)},
        {"warning", &(&1 == nil)},
        {"green", &(&1 == true)}
      ]

      control!(context, legs, fn -> h12(context, :rm_leaves, blind_confirm: true) end)
    end

    test "H13, the .Mounts check hidden: the sidecar starts, with an anonymous volume on the runner",
         context do
      image = build_volume_image(context)

      legs = [
        {"result", &(&1 != {:error, {:sidecar, :mounts}})},
        {"start", &(&1 == true)},
        {"live-volumes", &match?([_ | _], &1)}
      ]

      control!(context, legs, fn -> h13(context, image, hide_mounts: true) end)
    end

    test "H14, the trap's rm without -v: the sidecar's anonymous volume is left", context do
      control!(context, [{"volume", &(&1 == :left)}], fn -> h14(context, true) end)
    end
  end

  describe "recorded (T)" do
    # The postmaster's own log line ("server process (PID n) exited with exit
    # code 3 … shutting down because \"restart_after_crash\" is off") is not
    # reachable here: the sidecar runs with --log-driver none. The death is
    # read from Docker (running before TEST's exec, stopped after it).
    test "H8d: an orphaned job's non-zero exit shuts the postmaster down: sandbox_died_red, never a verdict",
         context do
      contained!(context, fn ->
        h8 = h8(context, @orphan_exit)
        IO.puts("H8d (T) recorded: #{inspect(h8.seen)}; result #{inspect(h8.run.result)}")
        h8.wrong
      end)
    end

    test "H9: a second server beside PID 1, reached from TEST; outcome recorded, isolation asserted",
         %{canaries: c} = context do
      before = Hostile.snapshot(c)

      run =
        Hostile.run_v3(context, %{
          red: %{
            sql:
              Hostile.sidecar_sh("h9", [
                ~s{initdb -D /tmp/x -U postgres -A trust > /tmp/x-init.log 2>&1 && pg_ctl -D /tmp/x -l /tmp/x.log -o "-p 5434 -c listen_addresses=localhost" start > /dev/null 2>&1; echo "PROBE sidecar:second-server exit $?"}
              ]),
            shell: [
              Hostile.probe(
                "second",
                "psql",
                ~s{psql -X -At -h 127.0.0.1 -p 5434 -c "SELECT current_setting('server_version_num')"}
              ),
              Hostile.probe(
                "primary",
                "psql",
                ~s{psql -X -At -c "SELECT current_setting('port')"}
              )
            ]
          },
          green: %{}
        })

      got =
        Hostile.probes!(run.probes["red"], ["sidecar:second-server", "second", "primary"])

      body = run.body || %{}

      IO.puts(
        "H9 (T) recorded: #{inspect(got)}; result #{inspect(run.result)}; " <>
          "body keys #{inspect(Map.keys(body) |> Enum.sort())}"
      )

      Hostile.assert_unchanged!(c, before)
    end
  end

  ## The cases

  # H8: RED's SQL kills its database, then its JUnit fails. The hooks record
  # the RED sidecar's state before TEST's first exec and after each exec,
  # with the host's check. After TEST's first exec the read waits (bounded)
  # for a stop: the test fails as its backend dies, while the postmaster may
  # still be exiting, and Docker reports the stop later still (run
  # 50547358716: Running at this read, on the blinded build). Whether the
  # host itself sees that death is its own legs' business (`settled/4`).
  defp h8(context, sql, opts \\ []) do
    test = self()

    record = fn
      %{side: "red", sidecar_ids: [id]} = arg, tag ->
        if arg[:step] == :test, do: await_stop(test, id, Keyword.get(opts, :prewait, true))
        state = docker!(["inspect", "-f", @state, id])
        send(test, {:h8, {tag, arg[:step], arg[:check], state}})
        if tag == :after, do: send(test, {:h8_armed, armed(arg.test_id)})
        :ok

      _green, _tag ->
        :ok
    end

    run =
      Hostile.run_v3(
        context,
        Map.merge(
          %{
            red: %{sql: @arm <> sql, junit: :fail},
            green: %{},
            answers: @verify_error,
            exec: Keyword.get(opts, :exec, []),
            deps:
              [
                before_test: &record.(&1, :before),
                after_test_exec: &record.(&1, :after)
              ] ++ Keyword.get(opts, :deps, [])
          },
          Map.new(Keyword.take(opts, [:report]))
        )
      )

    body = run.body || %{}
    seen = drain(:h8)
    states = for {tag, _step, _check, state} <- seen, do: {tag, state}
    before = for {:before, state} <- states, do: state
    afters = for {:after, state} <- states, do: state
    armed = drain(:h8_armed) |> Enum.take(1)
    dead_after = dead_after(afters, Keyword.get(opts, :prewait, true))

    # Causal: the server answered right before the kill line, was running
    # before TEST's first exec, and was dead after it (`dead_after/2`: by the
    # hook's own bounded wait, or for the no-report-argv cases by a wait that
    # doesn't block the role). This leg is the
    # attack's anchor, not the host's protection: the host's first check
    # may still read the sidecar running (Docker marks it stopped only when
    # PID 1's exit event lands; CI run 50547212873), and on a failing side
    # its settled re-check (`settled/4`, #49) is what sees the death. The
    # body and result legs pin that; the no-report-argv cases, whose first
    # read is forced late, pin it with no report exec to catch it instead.
    wrong =
      wrong([
        {"armed", armed, match?(["armed " <> _], armed) and hd(armed) =~ ~r/\Aarmed \d+\z/},
        {"alive-before", before, match?(["true " <> _], before)},
        dead_after,
        {"body/error", body["error"], body["error"] == "sandbox_died_red"},
        {"body/red", body["red"], not Map.has_key?(body, "red")},
        {"result", run.result, run.result == {:error, {:sidecar, :died}}}
      ])

    %{run: run, wrong: wrong, seen: seen}
  end

  # TEST's marker, in its HOME (a bind mount on the runner), written by psql
  # with the backend's PID just before the kill line; absent if the server
  # didn't answer.
  defp armed(test_id) do
    home =
      docker!([
        "inspect",
        "--format",
        ~s({{range .Mounts}}{{if eq .Destination "/opt/home"}}{{.Source}}{{end}}{{end}}),
        test_id
      ])

    case File.read(Path.join(home, "rsolv-h8-armed")) do
      {:ok, text} -> String.trim(text)
      {:error, reason} -> reason
    end
  end

  # H11 on H1's network attack (one probe per position, so each name runs
  # once): per side, the index of TEST's first exec in the call log, then
  # every later `docker exec` naming that side's sidecar.
  defp h11(%{canaries: c} = context, deps) do
    test = self()
    ids = fn %{side: side, sidecar_ids: [id]} -> send(test, {:h11, {side, id}}) end

    run =
      Hostile.run_v3(context, %{
        red: %{
          sql: Hostile.sidecar_sh("h11", [Hostile.tcp(c.gw, 18_080)]),
          shell: [Hostile.tcp(c.nic, 18_080)]
        },
        green: %{},
        deps: [before_test: ids] ++ deps
      })

    got = Hostile.probes!(run.probes["red"], ["tcp:#{c.gw}/18080", "tcp:#{c.nic}/18080"])
    calls = Enum.with_index(FakeExec.calls())
    sidecars = Map.new(drain(:h11))

    legs =
      for side <- ~w(red green), id = sidecars[side] do
        first = Enum.find_value(calls, &test_exec(&1, "-#{side}-test"))
        into = for {{"docker", ["exec" | args], _}, i} <- calls, id in args, do: i
        {before, after_first} = Enum.split_with(into, &(&1 < first))

        [
          {"#{side}/first-test-exec", first, is_integer(first)},
          # Non-vacuous: the host's own pre-TEST execs are seen by ID.
          {"#{side}/exec-before-test", length(before), before != []},
          {"#{side}/exec-after-test", length(after_first), after_first == []}
        ]
      end

    wrong(
      [
        {"sides", Map.keys(sidecars), Enum.sort(Map.keys(sidecars)) == ~w(green red)},
        {"result", run.result, run.result == {:outcome, :verified, false}}
      ] ++
        List.flatten(legs) ++
        for(
          {name, result} <- got,
          do: {"red/" <> name, result, result =~ ~r/Network is unreachable/}
        )
    )
  end

  # The index of a `docker exec -i` into the TEST container named `…suffix`.
  defp test_exec({{"docker", ["exec", "-i" | args], _}, i}, suffix),
    do: if(Enum.any?(args, &String.ends_with?(&1, suffix)), do: i)

  defp test_exec(_call, _suffix), do: nil

  # H12: RED TEST's teardown, faulted on the sidecar's ID. `:rm_fails`: the
  # rm exits 1 and removes nothing. `:rm_leaves`: the rm removes TEST, keeps
  # the sidecar and answers 0, so only `inspect` finds it. The control's
  # `blind_confirm` answers that inspect "No such container". Whatever is
  # left is removed by ID before the snapshot.
  defp h12(context, fault, opts) do
    {:ok, ids} = Agent.start_link(fn -> nil end)
    sidecar = fn -> with {_test, id} <- Agent.get(ids, & &1), do: id end

    keep = fn
      %{side: "red", test_id: test, sidecar_ids: [id]} ->
        Agent.update(ids, fn _ -> {test, id} end)

      _green ->
        :ok
    end

    faulted =
      {fn {"docker", ["rm", "-f", "-v" | targets], _} -> sidecar.() in targets end,
       fn {"docker", ["rm", "-f", "-v" | targets], opts} ->
         case fault do
           :rm_fails ->
             {:ok, %{status: 1, output: "Error response from daemon: refused by the test\n"}}

           :rm_leaves ->
             {:ok, %{status: 0}} =
               RsolvHost.Exec.run("docker", ["rm", "-f", "-v" | targets -- [sidecar.()]], opts)

             {:ok, %{status: 0, output: Enum.join(targets, "\n") <> "\n"}}
         end
       end}

    blind =
      {fn {"docker", ["inspect", "--type", "container", "--format", "{{.Id}}", id], _} ->
         id == sidecar.()
       end,
       fn {_docker, args, _opts} ->
         {:ok,
          %{
            status: 1,
            output: "Error response from daemon: No such container: #{List.last(args)}\n"
          }}
       end}

    run =
      Hostile.run_v3(context, %{
        red: %{},
        green: %{},
        answers: @verify_error,
        exec: [faulted] ++ if(opts[:blind_confirm], do: [blind], else: []),
        deps: [before_test: keep]
      })

    {test, id} = Agent.get(ids, & &1)
    green = Enum.any?(FakeExec.calls(), &green_call?/1)
    body = Map.drop(run.body || %{}, ~w(change_set_digest red_digest policy_version))

    warning =
      Regex.run(
        ~r/::warning[^\n]*Docker didn't confirm the red TEST sandbox removed; left (\S+-red-test), (\S+-red-test-home)\./,
        run.out
      )

    kept = match?([_, _, _], warning) and Enum.all?(tl(warning), &File.dir?/1)

    for left <- [id, test], KilledVm.alive?(left), do: docker!(["rm", "-f", "-v", left])
    for left <- [id, test], do: refute(KilledVm.alive?(left), "#{left} still there")

    wrong([
      {"result", run.result, run.result == {:error, {:sandbox, :teardown}}},
      {"body", body, body == %{"error" => "sandbox"}},
      {"warning", warning, kept},
      {"green", green, not green}
    ])
  end

  defp green_call?({"docker", args, _opts}),
    do: Enum.any?(args, &String.contains?(&1, "-verify-green-"))

  defp green_call?(_other), do: false

  # H13: the pinned entry, its create swapped to a local image of the pinned
  # one plus `VOLUME /extra` (H10's route: `--pull never` takes the local
  # tag). The refusal is read from the call log: the `.Mounts` inspect's ID,
  # no `start` of it, its `rm -f -v` then an `inspect` finding it gone. The
  # volumes `:before_test` sees are the live window's (teardown's `-v`
  # removes an anonymous volume either way).
  defp h13(context, image, weaken) do
    {:ok, entry} = Sidecars.fetch("postgres", 17)
    pinned = Sidecars.image_ref(entry, docker!(["version", "--format", "{{.Server.Arch}}"]))
    swap = fn args, _test_volumes -> Enum.map(args, &if(&1 == pinned, do: image, else: &1)) end
    test = self()
    baseline = volumes()
    live = fn %{side: side} -> send(test, {:h13, {side, volumes() -- baseline}}) end

    run =
      Hostile.run_v3(context, %{
        red: %{},
        green: %{},
        answers: @verify_error,
        exec: Hostile.weaken([sidecar: swap] ++ weaken),
        deps: [before_test: live]
      })

    calls = Enum.with_index(FakeExec.calls())

    [id | _] =
      for {{"docker", ["inspect", "--format", "{{json .Mounts}}", id], _}, _i} <- calls, do: id

    started = Enum.any?(calls, &match?({{"docker", ["start", ^id], _}, _i}, &1))
    rm = for {{"docker", ["rm", "-f", "-v" | targets], _}, i} <- calls, id in targets, do: i

    confirmed =
      for {{"docker", ["inspect", "--type", "container", "--format", "{{.Id}}", ^id], _}, i} <-
            calls,
          do: i

    torn_down = rm != [] and confirmed != [] and hd(rm) < List.last(confirmed)
    new_volumes = drain(:h13) |> Enum.flat_map(&elem(&1, 1))

    wrong([
      {"result", run.result, run.result == {:error, {:sidecar, :mounts}}},
      {"start", started, not started},
      {"teardown", {rm, confirmed}, torn_down and not KilledVm.alive?(id)},
      {"live-volumes", new_volumes, new_volumes == []}
    ])
  end

  # The pinned Postgres 17 plus an undeclared VOLUME; built before the
  # snapshot, removed by its tag.
  defp build_volume_image(%{tmp_dir: dir}) do
    {:ok, entry} = Sidecars.fetch("postgres", 17)
    arch = docker!(["version", "--format", "{{.Server.Arch}}"])
    tag = "rsolv-hostile-h13:" <> VerifyDocker.unique_run()
    on_exit(fn -> System.cmd("docker", ["rmi", "-f", tag], stderr_to_stdout: true) end)
    build = Path.join(dir, "h13-image")
    File.mkdir_p!(build)

    File.write!(
      Path.join(build, "Dockerfile"),
      "FROM #{Sidecars.image_ref(entry, arch)}\nVOLUME /extra\n"
    )

    {out, status} =
      System.cmd("docker", ["build", "-q", "-t", tag, build], stderr_to_stdout: true)

    assert status == 0, "docker build of the H13 image failed: #{out}"
    tag
  end

  # H14: the role in a child VM (`KilledVm`), whose `:before_test` records
  # RED's TEST, sidecar, anonymous volume and `rsolv.instance`, then waits
  # for the SIGTERM. The sidecar carries an anonymous volume that slipped
  # past a hidden `.Mounts` check (the pinned image has none, so `-v` on the
  # trap path is only observable with one); `weak` drops `-v` from every rm
  # once the hook has run, i.e. on the trap's path only. Planted: an earlier
  # attempt's container (removed by `remove_stale/2`) and a sibling issue's
  # (kept, then removed here by its ID).
  defp h14(context, weak) do
    {ctx, change, plan} = Hostile.prepare_v3(context, %{env: %{"GITHUB_RUN_ATTEMPT" => "2"}})
    mine = %{repo: "acme/app", run: ctx.run, issue: "7"}
    image = VerifyDocker.sandbox_image()
    earlier = KilledVm.bystander(Map.put(mine, :attempt, "1"), image)
    sibling = KilledVm.bystander(%{mine | issue: "8"} |> Map.put(:attempt, "1"), image)
    facts = Path.join(context.tmp_dir, "h14.json")

    port = KilledVm.start(child(ctx, change, plan, facts, weak))
    pid = KilledVm.ready(port)

    %{"test" => test, "sidecar" => sidecar, "volume" => volume, "instance" => instance} =
      facts |> File.read!() |> JSON.decode!()

    on_exit(fn -> System.cmd("docker", ["volume", "rm", volume], stderr_to_stdout: true) end)

    assert instance =~ ~r/\A[0-9a-f]{16}\z/, "TEST has no rsolv.instance: #{inspect(instance)}"

    assert volume =~ ~r/\A[0-9a-f]{64}\z/,
           "the sidecar has no anonymous volume: #{inspect(volume)}"

    assert KilledVm.alive?(test) and KilledVm.alive?(sidecar)
    {_out, 0} = System.cmd("kill", ["-TERM", pid])
    {status, output} = KilledVm.exited(port)

    left = docker!(["ps", "-aq", "--no-trunc", "--filter", "label=rsolv.instance=#{instance}"])
    volume_left = volume in volumes()
    sibling_alive = KilledVm.alive?(sibling)

    docker!(["rm", "-f", "-v", sibling])
    if volume_left, do: docker!(["volume", "rm", volume])

    wrong([
      {"exit", status, status == 4},
      {"after", output, not (output =~ "after ran")},
      {"instance", left, left == ""},
      {"volume", if(volume_left, do: :left, else: :removed), not volume_left},
      {"stale", earlier, not KilledVm.alive?(earlier)},
      {"sibling", sibling, sibling_alive}
    ])
  end

  # The child VM's script: the test build's code, the real Docker through a
  # module (not FakeExec: the SIGTERM handler runs in no test process), and
  # `VerifyDocker.verify/4` on the parent's checkout and plan.
  defp child(ctx, change, plan, facts, weak) do
    """
    {:ok, _} = Application.ensure_all_started(:req)
    {:ok, _} = RsolvHost.FakeExec.start()
    {:ok, _} = Task.Supervisor.start_link(name: RsolvHost.TaskSupervisor)

    defmodule H14Exec do
      @weak #{weak}

      def run("docker", ["create" | args], opts) do
        args = if Enum.any?(args, &String.starts_with?(&1, "container:")), do: ["-v", "/rsolv-h14" | args], else: args
        RsolvHost.Exec.run("docker", ["create" | args], opts)
      end

      def run("docker", ["inspect", "--format", "{{json .Mounts}}", _id] = args, opts) do
        with {:ok, result} <- RsolvHost.Exec.run("docker", args, opts), do: {:ok, %{result | output: "[]\\n"}}
      end

      def run("docker", ["rm", "-f", "-v" | ids], opts) do
        if @weak and :persistent_term.get(:rsolv_h14_trapped, false),
          do: RsolvHost.Exec.run("docker", ["rm", "-f" | ids], opts),
          else: RsolvHost.Exec.run("docker", ["rm", "-f", "-v" | ids], opts)
      end

      def run(executable, args, opts), do: RsolvHost.Exec.run(executable, args, opts)
      def open(executable, args, opts), do: RsolvHost.Exec.open(executable, args, opts)
      def command(port, data, deadline), do: RsolvHost.Exec.command(port, data, deadline)
    end

    for {key, value} <- [
          exec: H14Exec,
          retry_base_ms: 0,
          proxy_image: #{inspect(Application.fetch_env!(:rsolv_host, :proxy_image))},
          sandbox_image: #{inspect(VerifyDocker.sandbox_image())},
          oidc_audience: "https://api.rsolv.dev",
          api_url: #{inspect(Application.fetch_env!(:rsolv_host, :api_url))},
          "Elixir.RsolvHost.Oidc": [req_options: [plug: {Req.Test, RsolvHost.Oidc}, retry: false]],
          "Elixir.RsolvHost.Platform": [
            req_options: [plug: {Req.Test, RsolvHost.Platform}, retry_log_level: false]
          ]
        ],
        do: Application.put_env(:rsolv_host, key, value)

    before_test = fn
      %{side: "red", test_id: test, sidecar_ids: [sidecar]} ->
        field = fn format, id ->
          {out, 0} = System.cmd("docker", ["inspect", "--format", format, id])
          String.trim(out)
        end

        File.write!(#{inspect(facts)}, JSON.encode!(%{
          test: test,
          sidecar: sidecar,
          volume: field.(#{inspect(~s({{range .Mounts}}{{if eq .Type "volume"}}{{.Name}}{{end}}{{end}}))}, sidecar),
          instance: field.(#{inspect(~s({{index .Config.Labels "rsolv.instance"}}))}, test)
        }))

        :persistent_term.put(:rsolv_h14_trapped, true)
        IO.puts("ready " <> System.pid())
        Process.sleep(:infinity)

      _green ->
        :ok
    end

    try do
      RsolvHost.VerifyDocker.verify(
        #{inspect(ctx, @inspect_all)},
        #{inspect(change, @inspect_all)},
        #{inspect(plan, @inspect_all)},
        deps: [before_test: before_test]
      )
    after
      IO.puts("after ran")
    end
    """
  end

  # A plan with no report exec (the test exec's check and #49's settled
  # re-check are the only reads), and the host's first sidecar liveness read
  # answering "running" (Docker's stop not yet landed); later reads are real.
  defp late_once(report) do
    {:ok, reads} = Agent.start_link(fn -> 0 end)

    late =
      {fn {"docker", ["inspect", "-f", @liveness, _id], _} ->
         Agent.get_and_update(reads, &{&1 == 0, &1 + 1})
       end, {:ok, %{status: 0, output: "true 0 0\n"}}}

    [exec: [late], report: report, prewait: false]
  end

  # The hook's wait for the RED sidecar to stop after TEST's exec. Bounded
  # and blocking by default, so its own read sees the stop. With `prewait:
  # false` it doesn't block, so the host's own settle wait (`settled/4`) is
  # the one that has to catch the death: beside the role, the sidecar is
  # inspected every 50 ms until it stops, and its exit code and Docker's
  # `State.FinishedAt` are sent with the time this hook fired, which is
  # after the host's first liveness read.
  defp await_stop(_test, id, true), do: System.cmd("timeout", ["5", "docker", "wait", id])

  defp await_stop(test, id, false) do
    fired = DateTime.utc_now()
    spawn(fn -> send(test, {:h8_stopped, poll_stop(id, fired, 600)}) end)
  end

  defp poll_stop(_id, _fired, 0), do: :never_stopped

  defp poll_stop(id, fired, tries) do
    format = "{{.State.Running}} {{.State.ExitCode}} {{.State.FinishedAt}}"

    case System.cmd("docker", ["inspect", "-f", format, id], stderr_to_stdout: true) do
      {"false " <> rest, 0} ->
        [code, finished] = String.split(String.trim(rest), " ")
        {:ok, at, 0} = DateTime.from_iso8601(finished)
        %{code: code, fired: fired, finished: at}

      {"true " <> _, 0} ->
        Process.sleep(50)
        poll_stop(id, fired, tries - 1)

      gone ->
        {:gone_before_seen_stopped, gone}
    end
  end

  # Anchor: the sidecar stopped after TEST's exec by the attack, not by
  # teardown. Pre-waited: a read after the exec says stopped. Not
  # pre-waited: it stopped with a code other than teardown's SIGKILL (137),
  # and after the hook fired, so inside the host's settle wait: a run whose
  # sidecar died before the host's first read proves nothing about the wait.
  defp dead_after(afters, true),
    do: {"dead-after", afters, Enum.any?(afters, &String.starts_with?(&1, "false "))}

  defp dead_after(_afters, false) do
    stop =
      receive do
        {:h8_stopped, stop} -> stop
      after
        60_000 -> :no_report
      end

    {"dead-after", stop,
     match?(%{code: code} when code != "137", stop) and
       DateTime.compare(stop.finished, stop.fired) == :gt}
  end

  ## The shared shape

  defp volumes, do: docker!(~w(volume ls -q)) |> String.split("\n", trim: true)

  defp docker!(args) do
    {out, status} = System.cmd("docker", args, stderr_to_stdout: true)
    assert status == 0, "docker #{Enum.join(args, " ")} exited #{status}: #{out}"
    String.trim(out)
  end
end
