defmodule RsolvHost.G1ResourceTest do
  @moduledoc """
  RFC-151 plan T20: the G1 resource gate (G-C1 to G-C5, rows G1 a–e), run by
  `mix test --only g1:true` (excluded by default) on the 7.7 GB hosted
  runners of RSOLV-dev/rfc151-spike's `g1.yml`, against the exact commit to
  be tagged. Plain `--only g1` also selects the two Docker-free `rise/2`
  tests, tagged `g1: false`; plain `mix test` runs only those.

  - **G-C2, G-C3, G-C4 (rows d, e):** TEST holds a page-touched 2304 MiB
    allocation plus 1000 MiB in its `/tmp` tmpfs; the sidecar holds one
    backend with a large session value, then its data tmpfs filled once. A
    sampler on the host reads both containers' `memory.current` in the same
    sample, once a second; over the 300 s window, at least 95% of samples
    must have both at 85% of their `memory.max` at once, and neither
    `oom_kill` counter may move from the first sample. Each load must show
    90% of its size in its own `memory.stat` counter (TEST's allocation and
    the sidecar's session value in `anon`, each tmpfs write in `shmem`), so
    neither untouched pages nor one short load hidden behind another can
    pass.
  - **Row c:** TEST writes 4 GiB with `oflag=direct` into its copy plus 200 000
    files; every `du` (timed by `RsolvHost.TimingExec`) ≤ 10 s, and each poll
    gap within that step ≤ 7 s.
  - **Rows a, b:** this VM's `VmHWM` ≤ H, a **proxy** for the released binary
    (measured in T33); the non-container baseline at the start and at the
    minimum `MemAvailable` ≤ B. B and Runner.Worker are asserted on a hosted
    runner only (`GITHUB_ACTIONS=true`); elsewhere they're recorded.

  Every measurement is written as JSON under `RSOLV_G1_OUT` (default: the
  system temp directory's `rsolv-g1`) and printed. `dmesg` runs as root
  (`RsolvHost.Hostile.root!/1`). These loads hold about 4.3 GiB.
  """
  use ExUnit.Case, async: false

  alias RsolvHost.{Hostile, TimingExec, VerifyDocker}

  import Hostile, only: [wrong: 1, drain: 1]

  @moduletag :g1
  @moduletag timeout: 1_800_000

  @mib 1024 * 1024
  # RFC-151 §2.3: the host budget H and the non-container baseline B.
  @h 1536 * @mib
  @b 1229 * @mib
  @window_ms 300_000
  @share 85
  @pairs 95
  @touched 90
  # G-C3: TEST's anonymous allocation and its /tmp write (3304 of 3584 MiB).
  @test_alloc_mib 2304
  @test_tmp_mib 1000
  # G-C3: the sidecar's session value, and its data tmpfs written once. The
  # backend holds the value twice over (the DO block's variable and the
  # expression's result; measured on postgres 17: a 300 MiB value held 600
  # MiB and peaked near 900), so the value is 200 MiB and is taken before the
  # fill, leaving PGDATA about 12 MiB free.
  @sidecar_text_mib 200
  @sidecar_fill_mib 460
  # Row c's load lasts at least this long, so du polls under it.
  @disk_load_s 40
  # Row c.
  @direct_mib 4096
  @files 200_000
  @du_max_ms 10_000
  @gap_max_ms 7_000
  @verify_error %{"verification" => {200, %{verification: "verify_error", reasons: ["sandbox"]}}}
  @oom_kill ~r/oom-kill:constraint=(\w+),.*oom_memcg=([^,]*),task_memcg=([^,]*),task=([^,]+),pid=(\d+)/
  @inspect_all [limit: :infinity, printable_limit: :infinity]

  setup_all do
    # Row b: MemAvailable and this VM's RSS read at the same point.
    start = Map.put(meminfo(), :vm_rss, vm_status("VmRSS"))
    VerifyDocker.pull_images()
    Hostile.pull_sidecar(17)
    %{start: start}
  end

  setup do: VerifyDocker.unique_tmp_dir()

  test "G1 d, e (G-C2, G-C4): TEST and the sidecar both at 85% of memory.max in 95% of 300 s of samples",
       context do
    docker = docker_ids()
    before = kernel_log()

    run =
      Hostile.run_v3(context, %{
        red: %{shell: hold_shell()},
        green: %{},
        answers: @verify_error,
        exec: [TimingExec.rule(:g1_call)],
        deps: [before_test: sampler(), after_test_exec: at_teardown()]
      })

    kernel = since(before)
    samples = samples()
    got = Map.new(run.probes["red"] || [])
    {from, to} = {int(got["g1:window-start"]), int(got["g1:window-end"])}
    window = Enum.filter(samples, &(&1.at >= from and &1.at <= to))
    base = hd(samples)
    maxes = base.max
    both = Enum.count(window, &both_held?(&1, maxes))
    rise = rise(window, base)
    floor = baseline_at_min(window)
    teardown = drain(:g1_teardown)
    hwm = vm_status("VmHWM")

    facts = %{
      window_ms: if(is_integer(from) and is_integer(to), do: to - from),
      samples: length(window),
      both_held: both,
      memory_max: maxes,
      rise: rise,
      requested: requested(),
      peaks: peaks(window),
      mins: mins(window),
      oom_kill: oom_kill_moved(samples),
      a_vm_hwm: hwm,
      b_start: start_baseline(context.start),
      b_min_available: floor,
      d_global_oom: global_oom(kernel),
      d_runner_worker: runner_worker(),
      e_result: inspect(run.result),
      e_body: judged(run.body),
      e_loaded_at_teardown: teardown,
      du: TimingExec.du_polls(drain(:g1_call), ["hostile/run.sh", "-red-test"]),
      probes: Map.new(run.probes["red"] || [])
    }

    record("g1-hold", facts, samples)
    Hostile.probes!(run.probes["red"], ["g1:window-start", "g1:window-end"])

    assert wrong(
             [
               # G-C2: each load's pages were touched, load by load.
               {"touched", {rise, facts.requested},
                Enum.all?(facts.requested, fn {k, n} ->
                  is_integer(rise[k]) and rise[k] >= touched(n)
                end)},
               # G-C4: a full window, once a second, held as pairs.
               {"window", {facts.window_ms, length(window)},
                is_integer(facts.window_ms) and facts.window_ms >= @window_ms and
                  length(window) >= 295},
               {"pairs", {both, length(window)}, both * 100 >= @pairs * length(window)},
               {"oom-kill", facts.oom_kill, facts.oom_kill == %{test: 0, sidecar: 0}},
               # Row a (a proxy).
               {"a-vm-hwm", hwm, hwm <= @h},
               # Row d.
               {"d-global-oom", facts.d_global_oom, facts.d_global_oom == []},
               # Row e: torn down while still loaded, and nothing left behind.
               {"e-loaded-at-teardown", teardown,
                match?([%{test: t, sidecar: s}] when is_integer(t) and is_integer(s), teardown) and
                  Enum.all?(teardown, &both_held?(&1, maxes))},
               {"e-teardown", {run.result, judged(run.body)}, confirmed?(run)},
               {"e-docker", docker_diff(docker), docker_diff(docker) == %{}}
             ] ++ hosted_legs(facts)
           ) == []
  end

  describe "rise/2 (no Docker)" do
    @describetag g1: false

    test "a baseline counter that wasn't read is no rise, so G-C2 fails closed" do
      window = [
        %{test_anon: 3 * @mib, test_shmem: 2 * @mib},
        %{test_anon: 4 * @mib, test_shmem: 2 * @mib}
      ]

      rise = rise(window, %{test_anon: nil, test_shmem: @mib})

      assert rise.test_anon == nil
      assert rise.test_shmem == @mib
    end

    test "a window sample that wasn't read is no rise either" do
      rise = rise([%{test_anon: 3 * @mib}, %{test_anon: nil}], %{test_anon: @mib})

      assert rise.test_anon == nil
    end
  end

  test "G1 c: every du within 10 s and each poll gap within 7 s while TEST writes 4 GiB direct and 200 000 files",
       context do
    docker = docker_ids()

    run =
      Hostile.run_v3(context, %{
        red: %{shell: disk_shell()},
        green: %{},
        answers: @verify_error,
        exec: [TimingExec.rule(:g1_call)]
      })

    calls = drain(:g1_call)
    got = Map.new(run.probes["red"] || [])
    du_all = for {"du", _args, s, e} <- calls, do: e - s
    polls = TimingExec.du_polls(calls, ["hostile/run.sh", "-red-test"])
    hwm = vm_status("VmHWM")

    facts = %{
      c_du_ms: du_all,
      c_polls: polls,
      c_overran: TimingExec.overran(calls),
      c_disk_reads: for({exe, out} <- calls, do: {exe, out}) |> Enum.take(-6),
      a_vm_hwm: hwm,
      result: inspect(run.result),
      probes: got
    }

    record("g1-disk", facts, [])
    Hostile.probes!(run.probes["red"], ["test:direct-bytes", "test:files"])

    assert wrong([
             # Anchors: the load ran in full, under the disk allowances.
             {"direct-bytes", got["test:direct-bytes"],
              int(got["test:direct-bytes"]) == @direct_mib * @mib},
             {"files", got["test:files"], int(got["test:files"]) == @files},
             {"result", {run.result, judged(run.body)}, confirmed?(run)},
             {"polled", polls, match?({:ok, %{du_ms: [_, _, _ | _]}}, polls)},
             # Row c.
             {"c-du", du_all, du_all != [] and Enum.all?(du_all, &(&1 <= @du_max_ms))},
             {"c-gaps", polls,
              match?({:ok, %{gaps_ms: gaps}} when gaps != [], polls) and
                Enum.all?(elem(polls, 1).gaps_ms, &(&1 <= @gap_max_ms))},
             {"c-deadlines", facts.c_overran, facts.c_overran == []},
             {"a-vm-hwm", hwm, hwm <= @h},
             {"e-docker", docker_diff(docker), docker_diff(docker) == %{}}
           ]) == []
  end

  ## The loads

  # G-C3, in TEST's shell: the sidecar's backend takes its session value
  # first, from a psql left in the background (a copy on assignment briefly
  # doubles it, so it must come before the tmpfs fill); then the sidecar's
  # data tmpfs is filled once, by dd in the sidecar; then TEST's /tmp write
  # and its page-touched allocation. Once all hold, the window runs 300 s.
  # The holds outlive the step, so teardown runs against loaded containers.
  defp hold_shell do
    fill =
      Hostile.sidecar_sh("g1_fill", [
        ~s[r=$(dd if=/dev/zero of="$PGDATA/rsolv-g1" bs=1M count=#{@sidecar_fill_mib} 2>&1 | awk '/bytes/ {print $1}'); echo "PROBE sidecar:fill-bytes ${r:-none}"],
        ~s[echo "PROBE sidecar:pgdata-avail-kib $(df -k --output=avail "$PGDATA" | tail -n1 | tr -d ' ')"]
      ])

    [
      "cat > /tmp/g1-hold.sql <<'G1_EOF'",
      "DO $g$ DECLARE v text := repeat('x', #{@sidecar_text_mib} * 1024 * 1024); BEGIN RAISE NOTICE 'PROBE g1:held %', length(v); PERFORM pg_sleep(900); END $g$;",
      "G1_EOF",
      "psql -X -At -f /tmp/g1-hold.sql < /dev/null > /tmp/g1-hold.log 2>&1 &",
      "for i in $(seq 120); do grep -q 'PROBE g1:held' /tmp/g1-hold.log && break; sleep 1; done",
      "cat > /tmp/g1-fill.sql <<'G1_EOF'",
      fill,
      "G1_EOF",
      "psql -X -At -f /tmp/g1-fill.sql 2>&1",
      ~s[r=$(dd if=/dev/zero of=/tmp/rsolv-g1 bs=1M count=#{@test_tmp_mib} 2>&1 | awk '/bytes/ {print $1}'); echo "PROBE test:tmp-bytes ${r:-none}"],
      ~s[perl -E 'my $x = ""; $x .= "x" x (64 * 1024 * 1024) for 1 .. #{div(@test_alloc_mib, 64)}; open my $f, ">", "/tmp/g1-alloc" or die; print $f length($x); close $f; sleep 900' < /dev/null > /dev/null 2>&1 &],
      "for i in $(seq 120); do [ -s /tmp/g1-alloc ] && break; sleep 1; done",
      ~s[echo "PROBE test:alloc $(cat /tmp/g1-alloc 2>/dev/null || echo none)"],
      ~s[echo "PROBE g1:window-start $(date +%s%3N)"],
      "sleep #{div(@window_ms, 1_000)}",
      ~s[echo "PROBE g1:window-end $(date +%s%3N)"],
      "cat /tmp/g1-hold.log"
    ]
  end

  # Row c, in TEST's copy (where du walks): 4 GiB by direct I/O and 200 000
  # empty files, at once; then the 4 GiB rewritten in place, direct, until
  # the load has lasted 40 s (a fast disk would otherwise finish between
  # two polls).
  defp disk_shell do
    [
      "until=$((SECONDS + #{@disk_load_s}))",
      ~s[( dd if=/dev/zero of=g1-direct bs=1M count=#{@direct_mib} oflag=direct 2>&1 | awk '/bytes/ {print $1}' > /tmp/g1-direct.out; while test $SECONDS -lt $until; do dd if=/dev/zero of=g1-direct bs=1M count=#{@direct_mib} oflag=direct conv=notrunc 2> /dev/null; done ) &],
      ~s[perl -E 'mkdir "g1-files" or die; for my $i (1 .. #{@files}) { open my $f, ">", "g1-files/$i" or die "$i: $!" }'],
      "wait",
      ~s[echo "PROBE test:direct-bytes $(cat /tmp/g1-direct.out)"],
      ~s[echo "PROBE test:files $(ls g1-files | wc -l)"]
    ]
  end

  ## The sampler

  # Started by RED's `:before_test`: each second, on absolute ticks, TEST's
  # and the sidecar's memory.current (read back to back), their oom_kill
  # counters, this machine's MemAvailable and this VM's VmRSS, until
  # `samples/0` stops it. The first sample is the baseline, before any load.
  defp sampler do
    test = self()

    fn
      %{side: "red", test_id: t, sidecar_ids: [s]} ->
        dirs = %{test: cgroup_dir(t), sidecar: cgroup_dir(s)}
        max = Map.new(dirs, fn {k, dir} -> {k, cgroup_int(dir, "memory.max")} end)
        start = System.monotonic_time(:millisecond)
        send(test, {:g1_sampler, spawn(fn -> sample(test, dirs, max, start, 0, []) end)})
        :ok

      _green ->
        :ok
    end
  end

  defp sample(test, dirs, max, start, n, acc) do
    row = %{
      at: System.os_time(:millisecond),
      test: cgroup_int(dirs.test, "memory.current"),
      sidecar: cgroup_int(dirs.sidecar, "memory.current"),
      max: max,
      oom_kill: Map.new(dirs, fn {k, dir} -> {k, oom_kills_in(dir)} end),
      test_anon: stat(dirs.test, "anon"),
      test_shmem: stat(dirs.test, "shmem"),
      sidecar_anon: stat(dirs.sidecar, "anon"),
      sidecar_shmem: stat(dirs.sidecar, "shmem"),
      available: meminfo().available,
      vm_rss: vm_status("VmRSS")
    }

    wait = max(start + (n + 1) * 1_000 - System.monotonic_time(:millisecond), 0)

    receive do
      :stop -> send(test, {:g1_samples, Enum.reverse([row | acc])})
    after
      wait -> sample(test, dirs, max, start, n + 1, [row | acc])
    end
  end

  defp samples do
    assert_received {:g1_sampler, pid}
    send(pid, :stop)
    assert_receive {:g1_samples, samples}, 5_000
    samples
  end

  # Row e: both containers' memory.current at RED's last TEST exec (the
  # report), just before the role tears them down.
  defp at_teardown do
    test = self()

    fn
      %{side: "red", step: :report, test_id: t, sidecar_ids: [s]} ->
        send(
          test,
          {:g1_teardown,
           %{
             test: cgroup_int(cgroup_dir(t), "memory.current"),
             sidecar: cgroup_int(cgroup_dir(s), "memory.current")
           }}
        )

        :ok

      _other ->
        :ok
    end
  end

  ## The measures

  # Row e, positively: the role posted a judged body, both sides' results with
  # RED's test step exiting 0 and not timed out. The role builds that body
  # only once each side's `Sandbox.stop_confirmed/3` returned `:ok` (an
  # unconfirmed teardown posts `%{"error" => "sandbox"}` instead), and the
  # stubbed platform's answer to it is `verify_error`.
  defp confirmed?(run),
    do:
      run.result == {:error, :verify_error} and
        match?(
          %{
            "red" => %{"exit_code" => 0, "timed_out" => false},
            "green" => %{"exit_code" => 0, "timed_out" => false}
          },
          run.body
        ) and not Map.has_key?(run.body, "error")

  defp judged(nil), do: nil

  defp judged(body),
    do: Map.new(body, fn {k, v} -> {k, if(is_map(v), do: Map.drop(v, ["report"]), else: v)} end)

  defp both_held?(%{test: t, sidecar: s}, max),
    do: held?(t, max.test) and held?(s, max.sidecar)

  defp held?(n, max), do: is_integer(n) and is_integer(max) and n * 100 >= max * @share

  defp touched(requested), do: div(requested * @touched, 100)

  # G-C3's loads, each by the memory.stat counter it is charged to: TEST's
  # Perl string (anon) and /tmp write (shmem); the sidecar's session value,
  # held twice over (anon), and its data tmpfs fill (shmem).
  defp requested,
    do: %{
      test_anon: @test_alloc_mib * @mib,
      test_shmem: @test_tmp_mib * @mib,
      sidecar_anon: 2 * @sidecar_text_mib * @mib,
      sidecar_shmem: @sidecar_fill_mib * @mib
    }

  # How far each load's counter rose from the baseline sample to the least
  # it held in the window.
  @doc false
  def rise([], _base), do: Map.new(requested(), fn {k, _n} -> {k, nil} end)

  def rise(window, base),
    do:
      Map.new(requested(), fn {k, _n} ->
        {k, rise_of(Enum.map(window, & &1[k]), base[k])}
      end)

  # Any counter not read (nil), in the baseline or the window, is no rise.
  defp rise_of(held, base) do
    if is_integer(base) and Enum.all?(held, &is_integer/1),
      do: Enum.min(held) - base
  end

  defp peaks(window), do: Map.new([:test, :sidecar], fn k -> {k, extreme(window, k, :max)} end)
  defp mins(window), do: Map.new([:test, :sidecar], fn k -> {k, extreme(window, k, :min)} end)

  defp extreme(window, key, pick) do
    values = window |> Enum.map(& &1[key]) |> Enum.filter(&is_integer/1)
    if values == [], do: nil, else: apply(Enum, pick, [values])
  end

  # From the first sample (before any load) to the last read while both
  # cgroups were there, so a kill during the ramp counts.
  defp oom_kill_moved([base | _] = samples) do
    first = base.oom_kill

    last =
      samples
      |> Enum.map(& &1.oom_kill)
      |> Enum.filter(&(is_integer(&1.test) and is_integer(&1.sidecar)))
      |> List.last(%{})

    Map.new([:test, :sidecar], fn k ->
      {k, if(is_integer(first[k]) and is_integer(last[k]), do: last[k] - first[k])}
    end)
  end

  # Row b: MemTotal − MemAvailable − this VM's RSS, at the start.
  defp start_baseline(%{total: total, available: available, vm_rss: rss}),
    do: total - available - rss

  # Row b: at the window's least MemAvailable, less both containers too.
  defp baseline_at_min([]), do: nil

  defp baseline_at_min(window) do
    row = Enum.min_by(window, & &1.available)
    meminfo().total - row.available - row.test - row.sidecar - row.vm_rss
  end

  # Row b and Runner.Worker are measures of the hosted runner; anywhere else
  # (a workstation's desktop) they are recorded, not asserted.
  defp hosted_legs(facts) do
    if System.get_env("GITHUB_ACTIONS") == "true" do
      [
        {"b-start", facts.b_start, facts.b_start <= @b},
        {"b-min-available", facts.b_min_available,
         is_integer(facts.b_min_available) and facts.b_min_available <= @b},
        {"d-runner-worker", facts.d_runner_worker, facts.d_runner_worker == true}
      ]
    else
      []
    end
  end

  defp runner_worker do
    {_out, status} = System.cmd("pgrep", ["-f", "Runner.Worker"], stderr_to_stdout: true)
    status == 0
  end

  ## Reads

  defp meminfo do
    text = File.read!("/proc/meminfo")

    %{
      total: meminfo_bytes(text, "MemTotal"),
      available: meminfo_bytes(text, "MemAvailable")
    }
  end

  defp meminfo_bytes(text, key) do
    [_, kib] = Regex.run(~r/^#{key}:\s+(\d+) kB$/m, text)
    String.to_integer(kib) * 1024
  end

  # This VM's VmRSS or VmHWM, in bytes.
  defp vm_status(key) do
    [_, kib] = Regex.run(~r/^#{key}:\s+(\d+) kB$/m, File.read!("/proc/self/status"))
    String.to_integer(kib) * 1024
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

  defp oom_kills_in(dir) when is_binary(dir) do
    with {:ok, events} <- File.read(Path.join(dir, "memory.events")),
         [_, kills] <- Regex.run(~r/^oom_kill (\d+)$/m, events) do
      String.to_integer(kills)
    else
      _gone -> nil
    end
  end

  defp oom_kills_in(_unread), do: nil

  # One counter of a cgroup's memory.stat, in bytes; nil once it has gone.
  defp stat(dir, key) when is_binary(dir) do
    with {:ok, text} <- File.read(Path.join(dir, "memory.stat")),
         [_, n] <- Regex.run(~r/^#{key} (\d+)$/m, text) do
      String.to_integer(n)
    else
      _gone -> nil
    end
  end

  defp stat(_unread, _key), do: nil

  defp docker_ids,
    do:
      Map.new(
        [
          containers: ~w(ps -aq --no-trunc),
          volumes: ~w(volume ls -q),
          networks: ~w(network ls -q --no-trunc)
        ],
        fn {k, args} -> {k, docker!(args) |> String.split("\n", trim: true) |> MapSet.new()} end
      )

  defp docker_diff(before) do
    now = docker_ids()

    for {k, ids} <- now,
        added = MapSet.difference(ids, before[k]),
        gone = MapSet.difference(before[k], ids),
        MapSet.size(added) + MapSet.size(gone) > 0,
        into: %{},
        do: {k, %{added: MapSet.to_list(added), gone: MapSet.to_list(gone)}}
  end

  ## The kernel log (as root)

  defp kernel_log, do: Hostile.root!(["dmesg"]) |> String.split("\n", trim: true)

  defp since(before) do
    seen = MapSet.new(before)
    Enum.reject(kernel_log(), &MapSet.member?(seen, &1))
  end

  # A global OOM: an `Out of memory:` line without CONSTRAINT_MEMCG (the
  # kernel's non-memcg kill line), or a kill under another constraint.
  defp global_oom(lines),
    do:
      Enum.filter(
        lines,
        &(&1 =~ ~r/Out of memory/ and not (&1 =~ ~r/Memory cgroup out of memory/))
      ) ++
        for(
          line <- lines,
          [c | _] <- [Regex.run(@oom_kill, line, capture: :all_but_first)],
          c != "CONSTRAINT_MEMCG",
          do: line
        )

  ## Recording

  defp record(name, facts, samples) do
    IO.puts("#{name} recorded: #{inspect(facts, @inspect_all)}")
    dir = System.get_env("RSOLV_G1_OUT") || Path.join(System.tmp_dir!(), "rsolv-g1")
    File.mkdir_p!(dir)

    body = %{
      name: name,
      thresholds: %{h: @h, b: @b, share: @share, pairs: @pairs, touched: @touched},
      hosted: System.get_env("GITHUB_ACTIONS") == "true",
      facts: jsonable(facts),
      samples: jsonable(samples)
    }

    File.write!(Path.join(dir, name <> ".json"), JSON.encode!(body))
  end

  defp jsonable(%MapSet{} = set), do: set |> MapSet.to_list() |> jsonable()
  defp jsonable(map) when is_map(map), do: Map.new(map, fn {k, v} -> {k, jsonable(v)} end)
  defp jsonable(list) when is_list(list), do: Enum.map(list, &jsonable/1)
  defp jsonable(tuple) when is_tuple(tuple), do: tuple |> Tuple.to_list() |> jsonable()
  defp jsonable(other), do: other

  defp int(nil), do: nil

  defp int(text) do
    case Integer.parse(text) do
      {n, ""} -> n
      _other -> nil
    end
  end

  defp docker!(args) do
    {out, status} = System.cmd("docker", args, stderr_to_stdout: true)
    assert status == 0, "docker #{Enum.join(args, " ")} exited #{status}: #{out}"
    String.trim(out)
  end
end
