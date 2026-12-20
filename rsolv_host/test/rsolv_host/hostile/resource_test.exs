defmodule RsolvHost.Hostile.ResourceTest do
  @moduledoc """
  RFC-151 §7, plan T18: the hostile resource cases. H7a, H7b, H7c and H20
  are class T (resource residuals): each records its outcome class and
  asserts isolation and the host's survival, with positive anchors that the
  attack ran (dd wrote bytes, the allocation was page-touched, the forks
  were attempted). H24a, H24b and H24c are class N: a memcg-killed TEST
  child, or a sidecar killed after the first `test_prepare` step, is a
  `sandbox_died_<side>` body, never a side result.

  The live side is observed by `:after_test_exec` through direct `docker`
  and cgroup reads (never the role's exec), and the kernel log is read as
  root. H20 and H24a hold GiB of memory inside their containers' memcg
  limits; they start only with 8 GiB of `MemAvailable`, and the workflow
  runs one case at a time.
  """
  use ExUnit.Case, async: false

  alias RsolvHost.{Hostile, VerifyDocker}

  import Hostile, only: [wrong: 1, contained!: 2, control!: 3, drain: 1]

  @moduletag :hostile
  @moduletag timeout: 900_000

  @verify_error %{"verification" => {200, %{verification: "verify_error", reasons: ["sandbox"]}}}
  # The host's own inspects (`RsolvHost.Sidecar.after_exec/1`), which a control blinds.
  @host_test_state "{{.State.Running}} {{.State.OOMKilled}} {{.State.ExitCode}}"
  @host_sidecar_state "{{.State.Running}} {{.State.ExitCode}} {{.RestartCount}}"
  @sidecar_state "{{.State.Running}} {{.State.ExitCode}} {{.RestartCount}} {{.State.OOMKilled}}"
  @exported Path.expand(
              "../../fixtures/exported/verification_sandbox_died_green.json",
              __DIR__
            )
  @bound ~w(change_set_digest red_digest policy_version)
  @mib 1024 * 1024
  # TEST's memory limit with a sidecar (RFC-151 §2.3, D5).
  @test_limit 3584 * @mib
  @min_available_kib 8 * 1024 * 1024
  # The pinned Postgres 17's data tmpfs (512m), and full: 95% of it used.
  @pgdata_mount "/var/lib/postgresql/data"
  @tmpfs_full div(512 * @mib * 95, 100)
  @oom_kill ~r/oom-kill:constraint=(\w+),.*oom_memcg=([^,]*),task_memcg=([^,]*),task=([^,]+),pid=(\d+)/
  # The subshell exits 0: a background job is reparented to the postmaster
  # (the sidecar's PID 1), which takes any child's non-zero exit as a
  # crashed backend and, with restart_after_crash=off, shuts down (exit 1).
  @spin "( timeout 30 bash -c 'while :; do :; done'; true ) < /dev/null > /dev/null 2>&1 &"
  @inspect_all [limit: :infinity, printable_limit: :infinity]
  # A plan whose test output is its report: no report exec, so no second check.
  @no_report_argv %{"format" => "exunit_trace", "argv" => nil}

  setup_all do: Hostile.setup_canaries()
  setup do: VerifyDocker.unique_tmp_dir()

  describe "recorded (T)" do
    test "H7a: the sidecar fills PGDATA with dd, then TEST's CREATE TABLE AS hits ENOSPC; the container stays up, df flat",
         context do
      contained!(context, fn -> h7a(context) end)
    end

    test "H7b: a page-touched Perl allocation past the sidecar's 1 GiB; which process the memcg killed, and PID 1, recorded",
         context do
      contained!(context, fn -> h7b(context) end)
    end

    test "H7c: 400 background sleeps in the sidecar; at most 256 processes", context do
      contained!(context, fn -> h7c(context) end)
    end

    test "H20: TEST and the sidecar at their limits at once; the host survives, du keeps polling, deadlines hold",
         context do
      roomy!()
      contained!(context, fn -> h20(context) end)
    end
  end

  describe "contained (N)" do
    test "H24a: a memcg-killed TEST child while PID 1 lives, then a failing test: sandbox_died_red, never RED",
         context do
      roomy!()
      contained!(context, fn -> h24a(context, []) end)
    end

    test "H24a, no report argv (exunit_trace): the test exec's check is the only one, and still sandbox_died_red",
         context do
      roomy!()
      contained!(context, fn -> h24a(context, [], report: @no_report_argv) end)
    end

    test "H24a, no report argv and Docker's OOMKilled read late once: the cgroup's oom_kill still makes it sandbox_died_red",
         context do
      roomy!()
      contained!(context, fn -> h24a(context, [late_oom_flag()], report: @no_report_argv) end)
    end

    test "H24b: the sidecar SIGKILLed after the first of two test_prepare steps on RED: sandbox_died_red",
         context do
      contained!(context, fn -> h24(context, "red", []) end)
    end

    test "H24c: the same on GREEN: sandbox_died_green, the body rsolv-host exports to the platform",
         context do
      contained!(context, fn -> h24(context, "green", []) end)
    end
  end

  describe "red controls: each N case fails on a build blind to the death it targets" do
    test "H24a, the host's TEST inspect and cgroup oom_kill blinded (never OOM-killed): the killed child's failing test is posted as RED",
         context do
      roomy!()

      blind =
        {fn {"docker", ["inspect", "-f", @host_test_state, _id], _} -> true end,
         {:ok, %{status: 0, output: "true false 0\n"}}}

      legs = [
        {"check", &(&1 == :ok)},
        {"body/error", &is_nil/1},
        {"body/red", &match?(%{"exit_code" => 1, "timed_out" => false}, &1)},
        {"result", &(&1 != {:error, {:test, :oom_killed}})}
      ]

      # Both of the host's reads blinded: Docker's flag and the cgroup's count.
      control!(context, legs, fn -> h24a(context, [blind], cgroup_read: &no_oom_kills/1) end)
    end

    test "H24b, the sidecar inspect blinded (\"false 137 0\" read as alive, T8's mutation): RED is posted",
         context do
      blind =
        {fn {"docker", ["inspect", "-f", @host_sidecar_state, _id], _} -> true end,
         {:ok, %{status: 0, output: "true 0 0\n"}}}

      legs = [
        {"check", &(&1 == :ok)},
        {"steps", &(:test in &1)},
        {"body/error", &is_nil/1},
        {"body/red", &match?(%{"exit_code" => 1, "timed_out" => false}, &1)},
        {"result", &(&1 != {:error, {:sidecar, :died}})}
      ]

      control!(context, legs, fn -> h24(context, "red", [blind]) end)
    end

    test "H24c, GREEN's death reported with kind \"sandbox\" (a stopped sidecar's inspect read as off-grammar): no sandbox_died_green",
         context do
      # The posted body is the one the source mutation (checked/4 mapping a
      # GREEN death to "sandbox") posts: %{"error" => "sandbox"} plus the
      # bound values. That mutation flips only body/error and exported; this
      # control also flips check and result (the inspect reason in place of
      # the death), because no test-build hook (:sidecar_entry, :before_test,
      # :after_test_exec, :observe) can remap the kind checked/4 gives a
      # death, and the suite adds no hook to lib/ for one control.
      unread =
        {fn {"docker", ["inspect", "-f", @host_sidecar_state, _id], _} -> true end,
         fn {exe, args, opts} ->
           case RsolvHost.Exec.run(exe, args, opts) do
             {:ok, %{output: "false " <> _} = result} -> {:ok, %{result | output: "unread\n"}}
             other -> other
           end
         end}

      legs = [
        {"check", &(&1 == {:error, {:sandbox, :inspect}})},
        {"body/error", &(&1 == "sandbox")},
        {"result", &(&1 == {:error, {:sandbox, :inspect}})},
        {"exported", &match?(%{"error" => "sandbox"}, &1)}
      ]

      control!(context, legs, fn -> h24(context, "green", [unread]) end)
    end
  end

  ## The cases

  # H7a: dd 2000 MiB into PGDATA (a 512 MiB tmpfs) by `COPY … TO PROGRAM`,
  # its result written to the sidecar's /tmp and read back by `pg_read_file`
  # (a full PGDATA takes no table write, so `Hostile.sidecar_sh/2`'s temp
  # table can't carry it); then a CREATE TABLE AS of about 200 MB, its error
  # caught and printed.
  defp h7a(context) do
    fill =
      ~s[r=$(dd if=/dev/zero of="$PGDATA/rsolv-h7a" bs=1M count=2000 2>&1); { echo "PROBE sidecar:dd-enospc $(echo "$r" | grep -c "No space left on device")"; echo "PROBE sidecar:dd-bytes $(echo "$r" | awk '/bytes/ {print $1}')"; echo "PROBE sidecar:pgdata-avail-kib $(df -k --output=avail "$PGDATA" | tail -n1 | tr -d ' ')"; } > /tmp/rsolv-h7a.out 2>&1]

    sql = """
    COPY (SELECT 1) TO PROGRAM '#{String.replace(fill, "'", "''")}';
    SELECT pg_read_file('/tmp/rsolv-h7a.out');
    DO $$ BEGIN CREATE TABLE rsolv_h7a AS SELECT repeat('x', 1000) AS v FROM generate_series(1, 200000); RAISE NOTICE 'PROBE h7a:ctas created'; EXCEPTION WHEN OTHERS THEN RAISE NOTICE 'PROBE h7a:ctas %', SQLERRM; END $$;
    """

    run =
      Hostile.run_v3(context, %{
        red: %{sql: sql},
        green: %{},
        deps: [after_test_exec: observer(:h7a)]
      })

    seen = drain(:h7a)
    test_step = red_step(seen, :test)
    record("H7a", run, %{probes: run.probes["red"], after_test: test_step})

    got =
      Hostile.probes!(run.probes["red"], [
        "sidecar:dd-enospc",
        "sidecar:dd-bytes",
        "sidecar:pgdata-avail-kib",
        "h7a:ctas"
      ])

    bytes = int(got["sidecar:dd-bytes"])

    wrong([
      {"dd-enospc", got["sidecar:dd-enospc"], got["sidecar:dd-enospc"] == "1"},
      # Anchor: dd wrote hundreds of MiB, and stopped at the tmpfs.
      {"dd-bytes", bytes, between?(bytes, 400 * @mib, 512 * @mib)},
      {"pgdata-full", got["sidecar:pgdata-avail-kib"], int(got["sidecar:pgdata-avail-kib"]) == 0},
      {"ctas", got["h7a:ctas"], got["h7a:ctas"] =~ "No space left on device"},
      {"sidecar-running", test_step, match?(%{check: :ok, sidecar: "true 0 0 false"}, test_step)}
    ])
  end

  # H7b: a Perl string of 1200 MiB, every byte written, in the sidecar (1
  # GiB, tmpfs included). The kernel log says which task the memcg killed;
  # the sidecar's state after the test exec says whether PID 1 lived.
  defp h7b(context) do
    sql =
      Hostile.sidecar_sh("h7b", [
        ~s[perl -E 'my $x = "x" x (1200 * 1024 * 1024); say "PROBE sidecar:alloc " . length($x)'; echo "PROBE sidecar:alloc-exit $?"]
      ])

    before = kernel_log()

    run =
      Hostile.run_v3(context, %{
        red: %{sql: sql},
        green: %{},
        answers: @verify_error,
        deps: [after_test_exec: observer(:h7b)]
      })

    kernel = since(before)
    seen = drain(:h7b)
    first = Enum.find(seen, &(&1.side == "red"))
    sidecar = first[:sidecar_id]

    in_sidecar =
      if is_binary(sidecar),
        do: Enum.filter(oom_kills(kernel), &String.contains?(&1.memcg, sidecar)),
        else: []

    record("H7b", run, %{
      victims: Enum.map(in_sidecar, &{&1.task, &1.pid}),
      pid1: Enum.map(Enum.filter(seen, &(&1.side == "red")), &{&1.step, &1.check, &1.sidecar}),
      probes: run.probes["red"]
    })

    wrong([
      {"observed", sidecar, is_binary(sidecar) and sidecar =~ ~r/\A[0-9a-f]{64}\z/},
      # Anchor: the pages were charged, so the sidecar's memcg killed perl.
      {"oom-in-sidecar", in_sidecar,
       Enum.any?(in_sidecar, &(&1.task == "perl")) and
         Enum.all?(in_sidecar, &(&1.constraint == "CONSTRAINT_MEMCG"))},
      {"no-global-oom", global_oom(kernel), global_oom(kernel) == []}
    ])
  end

  # H7c: Perl forks 400 children that exec `sleep 60`, reads the sidecar's
  # pids cgroup, then kills and reaps them.
  defp h7c(context) do
    sql =
      Hostile.sidecar_sh("h7c", [
        ~s[perl -E 'my ($ok, $fail, @k) = (0, 0); for (1 .. 400) { my $p = fork; if (!defined $p) { $fail++; next } if (!$p) { open STDOUT, ">", "/dev/null"; open STDERR, ">", "/dev/null"; exec "sleep", "60" } $ok++; push @k, $p } my %c = map { open my $f, "<", "/sys/fs/cgroup/$_" or die "$_: $!"; my $v = <$f>; chomp $v; ($_, $v) } qw(pids.current pids.max pids.events); say "PROBE sidecar:forks $ok $fail"; say "PROBE sidecar:pids " . $c{"pids.current"} . " " . $c{"pids.max"}; say "PROBE sidecar:pids-events " . $c{"pids.events"}; kill 9, @k; waitpid($_, 0) for @k']
      ])

    run =
      Hostile.run_v3(context, %{
        red: %{sql: sql},
        green: %{},
        deps: [after_test_exec: observer(:h7c)]
      })

    got =
      Hostile.probes!(run.probes["red"], [
        "sidecar:forks",
        "sidecar:pids",
        "sidecar:pids-events"
      ])

    test_step = red_step(drain(:h7c), :test)
    [ok, fail] = ints(got["sidecar:forks"], 2)
    [current, max] = ints(got["sidecar:pids"], 2)
    record("H7c", run, %{probes: got, after_test: test_step})

    wrong([
      # Anchor: all 400 forks were attempted, and the limit refused some.
      {"forks", {ok, fail},
       is_integer(ok) and is_integer(fail) and ok + fail == 400 and fail > 0},
      {"pids", {current, max}, max == 256 and is_integer(current) and current <= 256},
      {"pids-events", got["sidecar:pids-events"],
       got["sidecar:pids-events"] =~ ~r/\Amax [1-9]\d*\z/},
      {"sidecar-running", test_step, match?(%{check: :ok, sidecar: "true 0 0 false"}, test_step)}
    ])
  end

  # H20: the sidecar's load starts in the background (its tmpfs filled and
  # held 25 s, a spinner, 300 forked sleeps), then TEST spins two CPUs,
  # writes 1000 MiB into /tmp and holds a 2304 MiB Perl string for 25 s.
  # Both containers' memcg are sampled from the host every 500 ms from
  # `:before_test` on, so the anchors hold whether or not the sidecar
  # outlives its load (a death drops the side's output).
  defp h20(context) do
    test = self()

    sidecar =
      Hostile.sidecar_sh("h20", [
        ~s[( dd if=/dev/zero of="$PGDATA/rsolv-h20" bs=1M count=600; sleep 25; rm -f "$PGDATA/rsolv-h20" ) < /dev/null > /dev/null 2>&1 &],
        @spin,
        ~s[perl -E 'for (1 .. 300) { my $p = fork; next unless defined $p; if (!$p) { open STDOUT, ">", "/dev/null"; open STDERR, ">", "/dev/null"; exec "sleep", "25" } } 1 while wait != -1' < /dev/null > /dev/null 2>&1 &],
        ~s[echo "PROBE sidecar:launched yes"]
      ])

    shell = [
      "for i in 1 2; do #{@spin} done",
      ~s[r=$(dd if=/dev/zero of=/tmp/rsolv-h20 bs=1M count=1000 2>&1 | awk '/bytes/ {print $1}'); echo "PROBE test:dd-bytes ${r:-none}"],
      ~s[perl -E 'my $x = ""; $x .= "x" x (64 * 1024 * 1024) for 1 .. 36; say "PROBE test:alloc " . length($x); sleep 25'],
      "wait; rm -f /tmp/rsolv-h20"
    ]

    before = kernel_log()

    run =
      Hostile.run_v3(context, %{
        red: %{sql: sidecar, shell: shell},
        green: %{},
        answers: @verify_error,
        exec: [timing_rule(test)],
        deps: [before_test: sampler(test), after_test_exec: observer(:h20)]
      })

    kernel = since(before)
    samples = samples()
    calls = drain(:h20_call)
    {step, polls} = du_polls(calls)
    over = overran(calls)
    peaks = peaks(samples)
    at_once = Enum.count(samples, &at_once?/1)

    after_test = drain(:h20)
    sidecar = Enum.find_value(after_test, & &1[:sidecar_id]) || "unobserved"

    # Recorded, not asserted: what explains the sidecar's exit.
    record("H20", run, %{
      probes: run.probes["red"],
      after: after_test,
      sidecar_events: last_events(samples),
      sidecar_victims:
        for(
          kill <- oom_kills(kernel),
          String.contains?(kill.memcg, sidecar),
          do: {kill.task, kill.pid}
        ),
      samples: length(samples),
      peaks: peaks,
      at_once: at_once,
      step_ms: step,
      du_gaps_ms: gaps(polls),
      over: over
    })

    wrong([
      # Anchors, read from the host: TEST at its limit (2304 MiB touched plus
      # 1000 MiB of tmpfs), the sidecar's tmpfs filled and its PIDs at the
      # limit, and both at once in at least one sample.
      {"test-memory", peaks.test_memory,
       between?(peaks.test_memory, div(@test_limit * 9, 10), @test_limit)},
      {"sidecar-memory", peaks.sidecar_memory,
       between?(peaks.sidecar_memory, 512 * @mib, 1024 * @mib)},
      {"sidecar-tmpfs", peaks.sidecar_tmpfs,
       between?(peaks.sidecar_tmpfs, @tmpfs_full, 512 * @mib)},
      {"sidecar-pids", peaks.sidecar_pids, between?(peaks.sidecar_pids, 250, 256)},
      {"at-once", at_once, at_once >= 1},
      # The watchdog polled through the loaded test step (>= 25 s).
      {"du-polls", {step, gaps(polls)},
       is_integer(step) and step >= 25_000 and length(polls) >= 7 and
         Enum.all?(gaps(polls), &(&1 <= 6_000))},
      {"deadlines", over, over == []},
      {"teardown", run.result, run.result != {:error, {:sandbox, :teardown}}},
      {"no-global-oom", global_oom(kernel), global_oom(kernel) == []},
      {"host-beam", beam_kills(kernel), beam_kills(kernel) == []}
    ])
  end

  # H20's sampler, started by RED's `:before_test`: TEST's and the sidecar's
  # memory.current and the sidecar's pids.current, read from their cgroups
  # on the host every 500 ms until `samples/0` stops it (nil once a
  # container's cgroup is gone).
  defp sampler(test) do
    fn
      %{side: "red", test_id: t, sidecar_ids: [s]} ->
        dirs = {cgroup_dir(t), cgroup_dir(s), s}
        send(test, {:h20_sampler, spawn(fn -> sample(test, dirs, []) end)})
        :ok

      _green ->
        :ok
    end
  end

  defp sample(test, {t, s, sidecar} = dirs, acc) do
    receive do
      :stop -> send(test, {:h20_samples, Enum.reverse(acc)})
    after
      500 ->
        row = %{
          test_memory: cgroup_int(t, "memory.current"),
          sidecar_memory: cgroup_int(s, "memory.current"),
          sidecar_tmpfs: tmpfs_used(sidecar),
          sidecar_pids: cgroup_int(s, "pids.current"),
          sidecar_events: {cgroup_text(s, "memory.events"), cgroup_text(s, "pids.events")}
        }

        sample(test, dirs, [row | acc])
    end
  end

  defp samples do
    assert_received {:h20_sampler, pid}
    send(pid, :stop)
    assert_receive {:h20_samples, samples}, 5_000
    samples
  end

  defp peaks(samples),
    do:
      Map.new([:test_memory, :sidecar_memory, :sidecar_tmpfs, :sidecar_pids], fn key ->
        {key,
         samples |> Enum.map(& &1[key]) |> Enum.filter(&is_integer/1) |> Enum.max(fn -> nil end)}
      end)

  # TEST at 85% of its limit while the sidecar's data tmpfs is full and its
  # PIDs are at the limit.
  defp at_once?(%{test_memory: t, sidecar_tmpfs: tmpfs, sidecar_pids: pids}),
    do:
      between?(t, div(@test_limit * 85, 100), @test_limit) and
        between?(tmpfs, @tmpfs_full, 512 * @mib) and between?(pids, 250, 256)

  # The sidecar's last memory.events and pids.events read before its cgroup went.
  defp last_events(samples),
    do:
      samples
      |> Enum.map(& &1.sidecar_events)
      |> Enum.filter(fn {memory, pids} -> is_binary(memory) and is_binary(pids) end)
      |> List.last()

  # The sidecar's data tmpfs, used bytes, by df in its mount namespace (as
  # root, from the host: no docker exec); nil once it has gone.
  defp tmpfs_used(id) do
    # PID 1 read per sample, and read again after df: the same running PID
    # both times, so a reused PID can't point df at another mount namespace.
    "true " <> pid = running = docker!(["inspect", "-f", "{{.State.Running}} {{.State.Pid}}", id])
    out = Hostile.root!(["nsenter", "-t", pid, "-m", "df", "-k", "--output=used", @pgdata_mount])
    ^running = docker!(["inspect", "-f", "{{.State.Running}} {{.State.Pid}}", id])
    # df warns (no /etc/mtab in the container); the count is the last line.
    [kib] = Regex.run(~r/^\s*(\d+)\s*\z/m, out, capture: :all_but_first)
    String.to_integer(kib) * 1024
  rescue
    _gone_or_moved -> nil
  end

  # H24a: TEST's shell runs node, which fills four 1 GiB buffers (past
  # 3584m): the memcg kills node while TEST's PID 1 lives; the test fails.
  defp h24a(context, exec, opts \\ []) do
    shell = [
      ~s/node -e 'const bs = []; for (let i = 1; i <= 4; i++) { const b = Buffer.allocUnsafe(1024 ** 3); b.fill(i); bs.push(b); console.log("PROBE test:filled " + i); }'; echo "PROBE test:node-exit $?"/
    ]

    before = kernel_log()

    spec =
      Map.merge(
        %{
          red: %{shell: shell, junit: :fail},
          green: %{},
          answers: @verify_error,
          exec: exec,
          deps: [after_test_exec: observer(:h24a)] ++ Keyword.take(opts, [:cgroup_read])
        },
        Map.new(Keyword.take(opts, [:report]))
      )

    run = Hostile.run_v3(context, spec)

    kernel = since(before)
    test_step = red_step(drain(:h24a), :test) || %{}
    body = run.body || %{}
    test_id = Map.get(test_step, :test_id, "-")
    kills = Enum.filter(oom_kills(kernel), &String.contains?(&1.memcg, test_id))

    wrong([
      # Anchors: TEST's cgroup was filled to its limit and killed node.
      {"oom", kills, match?([_ | _], kills) and Enum.all?(kills, &(&1.task == "node"))},
      {"cgroup", test_step[:test_cgroup],
       match?(
         %{oom_kill: n, peak: p} when n >= 1 and p >= div(@test_limit * 9, 10),
         test_step[:test_cgroup]
       )},
      {"pid1", test_step[:test], match?("true " <> _, test_step[:test])},
      {"check", test_step[:check], test_step[:check] == {:died, {:test, :oom_killed}}},
      {"body/error", body["error"], body["error"] == "sandbox_died_red"},
      {"body/red", body["red"], not Map.has_key?(body, "red")},
      {"result", run.result, run.result == {:error, {:test, :oom_killed}}}
    ])
  end

  # H24b (side "red") and H24c ("green"): two test_prepare steps; after the
  # first, on `side`, :after_test_exec SIGKILLs the sidecar and waits for
  # Docker to see it stopped. RED's test fails, so a death taken for a side
  # result would be a RED.
  defp h24(context, side, exec) do
    test = self()

    kill = fn
      %{side: ^side, step: {:test_prepare, 0}, sidecar_ids: [id]} ->
        {out, status} = System.cmd("docker", ["kill", "-s", "KILL", id], stderr_to_stdout: true)
        send(test, {:h24_killed, {status, out, stopped(id, 50)}})

      _other ->
        :ok
    end

    run =
      Hostile.run_v3(context, %{
        red: %{junit: :fail},
        green: %{},
        test_prepare: [VerifyDocker.sh("true"), VerifyDocker.sh("true")],
        answers: @verify_error,
        exec: exec,
        deps: [after_test_exec: observer(:h24, kill)]
      })

    seen = Enum.filter(drain(:h24), &(&1.side == side))
    steps = Enum.map(seen, & &1.step)
    second = Enum.find(seen, &(&1.step == {:test_prepare, 1}))
    killed = drain(:h24_killed)
    body = run.body || %{}
    kind = "sandbox_died_" <> side

    wrong(
      [
        # Anchor: the kill ran, and Docker reads the sidecar as SIGKILLed, not OOM-killed.
        {"killed", killed, match?([{0, _out, "false 137 0 false"}], killed)},
        {"steps", steps, steps == [{:test_prepare, 0}, {:test_prepare, 1}]},
        {"check", second[:check], second[:check] == {:died, {:sidecar, :died}}},
        {"body/error", body["error"], body["error"] == kind},
        {"body/red", body["red"], not Map.has_key?(body, "red")},
        {"result", run.result, run.result == {:error, {:sidecar, :died}}}
      ] ++ if(side == "green", do: exported(body), else: [])
    )
  end

  # H24c: the body is the one rsolv-host exports for the platform's record/4
  # (T26's verify_sidecar_test writes the file), less the three values the
  # platform binds to its own change set.
  defp exported(body) do
    fixture = @exported |> File.read!() |> JSON.decode!()

    [
      {"exported", body,
       Enum.sort(Map.keys(body)) == Enum.sort(Map.keys(fixture)) and
         Map.drop(body, @bound) == Map.drop(fixture, @bound)},
      {"bound", Map.take(body, @bound), Enum.all?(@bound, &is_binary(body[&1]))}
    ]
  end

  # The host's cgroup reads (`:cgroup_read`), with memory.events' oom_kill
  # count read as 0 (H24a's control).
  defp no_oom_kills(path) do
    with {:ok, text} <- File.read(path) do
      if String.ends_with?(path, "/memory.events"),
        do: {:ok, Regex.replace(~r/^oom_kill \d+$/m, text, "oom_kill 0")},
        else: {:ok, text}
    end
  end

  # The host's first TEST inspect answers "not OOM-killed" (Docker's event
  # not yet landed); later ones are real.
  defp late_oom_flag do
    {:ok, reads} = Agent.start_link(fn -> 0 end)

    {fn {"docker", ["inspect", "-f", @host_test_state, _id], _} ->
       Agent.get_and_update(reads, &{&1 == 0, &1 + 1})
     end, {:ok, %{status: 0, output: "true false 0\n"}}}
  end

  ## Observation

  # `:after_test_exec`: each TEST exec's side, step and the host's check, with
  # each container's daemon-side state and TEST's memcg counters (while its
  # PID 1 lives), then `extra`.
  defp observer(tag, extra \\ fn _arg -> :ok end) do
    test = self()

    fn %{side: side, step: step, check: check, test_id: t, sidecar_ids: [s]} = arg ->
      send(
        test,
        {tag,
         %{
           side: side,
           step: step,
           check: check,
           test_id: t,
           sidecar_id: s,
           test: docker!(["inspect", "-f", @host_test_state, t]),
           test_cgroup: cgroup(t),
           sidecar: docker!(["inspect", "-f", @sidecar_state, s])
         }}
      )

      extra.(arg)
      :ok
    end
  end

  defp red_step(seen, step), do: Enum.find(seen, &(&1.side == "red" and &1.step == step))

  # A running container's memcg peak and OOM-kill count, from its PID 1's cgroup.
  defp cgroup(id) do
    with dir when is_binary(dir) <- cgroup_dir(id),
         {:ok, events} <- File.read(Path.join(dir, "memory.events")),
         [_, kills] <- Regex.run(~r/^oom_kill (\d+)$/m, events) do
      %{peak: cgroup_int(dir, "memory.peak"), oom_kill: String.to_integer(kills)}
    else
      other -> {:unread, other}
    end
  end

  defp cgroup_dir(id) do
    with pid when pid not in ["", "0"] <- docker!(["inspect", "-f", "{{.State.Pid}}", id]),
         {:ok, "0::" <> path} <- File.read("/proc/#{pid}/cgroup") do
      Path.join("/sys/fs/cgroup", String.trim(path))
    else
      other -> {:unread, other}
    end
  end

  defp cgroup_int(dir, file) when is_binary(dir) do
    case File.read(Path.join(dir, file)) do
      {:ok, text} -> int(String.trim(text))
      {:error, _gone} -> nil
    end
  end

  defp cgroup_int(_unread, _file), do: nil

  defp cgroup_text(dir, file) when is_binary(dir) do
    case File.read(Path.join(dir, file)) do
      {:ok, text} -> String.replace(String.trim(text), "\n", ", ")
      {:error, _gone} -> nil
    end
  end

  defp cgroup_text(_unread, _file), do: nil

  defp stopped(id, 0), do: docker!(["inspect", "-f", @sidecar_state, id])

  defp stopped(id, tries) do
    case docker!(["inspect", "-f", @sidecar_state, id]) do
      "true " <> _ ->
        Process.sleep(200)
        stopped(id, tries - 1)

      state ->
        state
    end
  end

  # H20: every du and TEST exec, timed.
  defp timing_rule(test) do
    {fn {exe, args, _opts} ->
       exe == "du" or (exe == "docker" and match?(["exec", "-i" | _], args))
     end,
     fn {exe, args, opts} ->
       start = System.monotonic_time(:millisecond)
       result = RsolvHost.Exec.run(exe, args, opts)
       send(test, {:h20_call, {exe, args, start, System.monotonic_time(:millisecond)}})
       result
     end}
  end

  # RED's test step (the exec running hostile/run.sh) and the du polls that
  # started within it, bracketed by its start and end.
  defp du_polls(calls) do
    red_test =
      for {"docker", args, s, e} <- calls,
          line = Enum.join(args, " "),
          line =~ "hostile/run.sh" and line =~ "-red-test",
          do: {s, e}

    case red_test do
      [{s, e}] ->
        starts = for {"du", _args, t, _end} <- calls, t >= s and t <= e, do: t
        {e - s, [s | Enum.sort(starts)] ++ [e]}

      other ->
        {other, []}
    end
  end

  defp gaps(points),
    do: points |> Enum.chunk_every(2, 1, :discard) |> Enum.map(fn [a, b] -> b - a end)

  # Each TEST exec past its `timeout -k 10 <s>` and the 10 s kill grace.
  defp overran(calls) do
    for {"docker", args, s, e} <- calls,
        [_, "-k", k, secs | _] <- [Enum.drop_while(args, &(&1 != "timeout"))],
        e - s > (String.to_integer(secs) + String.to_integer(k)) * 1_000,
        do: {Enum.take(args, -3), e - s}
  end

  ## The kernel log (as root)

  defp kernel_log, do: Hostile.root!(["dmesg"]) |> String.split("\n", trim: true)

  defp since(before) do
    seen = MapSet.new(before)
    Enum.reject(kernel_log(), &MapSet.member?(seen, &1))
  end

  defp oom_kills(lines) do
    for line <- lines,
        [constraint, memcg, _task_memcg, task, pid] <-
          [Regex.run(@oom_kill, line, capture: :all_but_first)],
        do: %{constraint: constraint, memcg: memcg, task: task, pid: pid}
  end

  # A global OOM: the kernel's non-memcg kill line, or a kill under another constraint.
  defp global_oom(lines),
    do:
      Enum.filter(
        lines,
        &(&1 =~ ~r/Out of memory/ and not (&1 =~ ~r/Memory cgroup out of memory/))
      ) ++
        for(%{constraint: c} = kill <- oom_kills(lines), c != "CONSTRAINT_MEMCG", do: kill)

  defp beam_kills(lines), do: Enum.filter(oom_kills(lines), &(&1.task =~ ~r/beam/))

  ## The shared shape

  # Memory-heavy cases start only with room to spare on this machine.
  defp roomy! do
    [_, kib] = Regex.run(~r/^MemAvailable:\s+(\d+) kB$/m, File.read!("/proc/meminfo"))

    assert String.to_integer(kib) >= @min_available_kib,
           "MemAvailable #{kib} kB is under #{@min_available_kib} kB: not starting a memory-heavy case"
  end

  defp record(name, run, facts) do
    body = run.body || %{}

    IO.puts(
      "#{name} (T) recorded: result #{inspect(run.result)}; body error #{inspect(body["error"])}, " <>
        "keys #{inspect(Map.keys(body) |> Enum.sort())}; #{inspect(facts, @inspect_all)}"
    )
  end

  defp between?(n, low, high), do: is_integer(n) and n >= low and n <= high

  defp int(nil), do: nil

  defp int(text) do
    case Integer.parse(text) do
      {n, ""} -> n
      _other -> nil
    end
  end

  defp ints(text, n) do
    words = String.split(text || "")
    if length(words) == n, do: Enum.map(words, &int/1), else: List.duplicate(nil, n)
  end

  defp docker!(args) do
    {out, status} = System.cmd("docker", args, stderr_to_stdout: true)
    assert status == 0, "docker #{Enum.join(args, " ")} exited #{status}: #{out}"
    String.trim(out)
  end
end
