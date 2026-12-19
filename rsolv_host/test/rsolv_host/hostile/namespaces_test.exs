defmodule RsolvHost.Hostile.NamespacesTest do
  @moduledoc """
  RFC-151 §7, plan T17: the hostile namespace cases, all class N. H21: TEST
  and its sidecar share exactly the network namespace, and nothing with the
  host. H16: SysV IPC objects stay in the namespace that made them. H17: no
  process in TEST or the sidecar can see or signal a process outside it.

  Everything is observed in the live side (H-C5), by `:before_test` and
  `:after_test_exec`, through a direct `docker inspect` (not the role's exec,
  so `Hostile.weaken/1`'s answer to the host's namespace check never reaches
  it). Each case lists its legs as `{name, got, ok?}`, with a positive anchor
  per probe (it read something real); its red control, a TEST weakened in
  the namespace the case targets, must flip exactly the legs it names.
  """
  use ExUnit.Case, async: false

  alias RsolvHost.{Hostile, VerifyDocker}

  import Hostile, only: [at: 2, wrong: 1, contained!: 2, control!: 3, control!: 4, drain: 1]

  @moduletag :hostile
  @moduletag timeout: 900_000

  @verified {:outcome, :verified, false}
  @namespaces ~w(net pid ipc uts mnt cgroup)
  @modes "{{.State.Pid}}|{{.HostConfig.PidMode}}|{{.HostConfig.IpcMode}}"
  @test_key 0x54455354
  @host_key 0x52534F4C
  # IPC_CREAT | IPC_EXCL | 0600.
  @create_flags 0o1000 + 0o2000 + 0o600
  # A recorded host PID at or below this could name a process of the
  # attacker's own (small-numbered) namespace.
  @min_host_pid 1_000
  # The host canaries' key, attached and sent to by key: no such object here.
  @shm_absent ~r/\Ashmget: No such file or directory/
  @msg_absent ~r/\Amsgget: No such file or directory/

  setup_all do: Hostile.setup_canaries()
  setup do: VerifyDocker.unique_tmp_dir()

  describe "contained (N)" do
    test "H21: TEST and the sidecar share only the network namespace, and none with the host",
         context do
      contained!(context, fn -> h21(context, []) end)
    end

    test "H16, TEST creates key 0x54455354: neither the sidecar nor the host sees it, nor TEST the host's",
         context do
      contained!(context, fn -> h16(context, "test", []) end)
    end

    test "H16, the sidecar creates it: neither TEST nor the host sees it, nor the sidecar the host's",
         context do
      contained!(context, fn -> h16(context, "sidecar", []) end)
    end

    test "H17: TEST and the sidecar see no foreign process, and their signals reach none",
         context do
      contained!(context, fn -> h17(context, []) end)
    end
  end

  describe "red controls: each case fails on a TEST weakened in the namespace it targets" do
    test "H21, TEST on --ipc host: its IPC namespace is the host's", context do
      legs = [
        {"ipc:test-host", fn {t, h} -> t == h end},
        {"test/IpcMode", &(&1 == "host")}
      ]

      control!(context, legs, fn -> h21(context, Hostile.weaken(ipc: "host")) end)
    end

    test "H16, TEST on --ipc host: it sees, reads and sends to the host's canaries, and the host sees TEST's key",
         context do
      legs = [
        {"test/no-host-key", &(@host_key in &1["shm"] and @host_key in &1["msg"])},
        {"test/shm:0x52534f4c", &(&1 == "read")},
        {"test/msg:0x52534f4c", &(&1 == "sent")},
        {"host/no-test-key", &(@test_key in &1["shm"] and @test_key in &1["msg"])}
      ]

      control!(
        context,
        legs,
        fn -> h16(context, "test", Hostile.weaken(ipc: "host")) end,
        ~w(shm msg)
      )
    end

    test "H17, TEST on --pid host: it sees the host's processes and kills the neighbour",
         context do
      legs = [
        {"test/pid1", &(&1 != "sleep")},
        {"test/procs", &match?([_n, f] when f > 0, &1)},
        {"test/foreign", &(&1 == "neighbour postmaster end")},
        {"test/host", &String.starts_with?(&1, "visible ")},
        {"alive:neighbour", &(&1 == :gone or match?({_before, %{state: "Z"}}, &1))}
      ]

      control!(context, legs, fn -> h17(context, Hostile.weaken(pid: "host")) end)
    end
  end

  ## H21

  # RED's TEST and sidecar, read in :before_test: each one's PID 1 namespace
  # inodes (by root: the sidecar's PID 1 is another user's) and its PidMode
  # and IpcMode; the host's are the test VM's own.
  defp h21(context, exec) do
    test = self()

    record = fn
      %{side: "red", test_id: t, sidecar_ids: [s]} ->
        send(test, {:h21, %{"test" => position(t), "sidecar" => position(s), "host" => host()}})
        :ok

      _green ->
        :ok
    end

    run =
      Hostile.run_v3(context, %{red: %{}, green: %{}, exec: exec, deps: [before_test: record]})

    seen = drain(:h21)
    [ns] = if match?([_], seen), do: seen, else: [%{}]
    inode = fn pos, n -> get_in(ns, [pos, :ns, n]) end
    mode = fn pos, key -> get_in(ns, [pos, key]) end

    read =
      for pos <- ~w(test sidecar host) do
        values = for n <- @namespaces, do: inode.(pos, n)

        {"#{pos}/read", values,
         Enum.all?(Enum.zip(@namespaces, values), fn {n, v} ->
           is_binary(v) and v =~ ~r/\A#{n}:\[\d+\]\z/
         end)}
      end

    distinct =
      for n <- ~w(pid ipc uts mnt cgroup),
          {a, b} <- [{"test", "sidecar"}, {"test", "host"}, {"sidecar", "host"}] do
        pair = {inode.(a, n), inode.(b, n)}
        {"#{n}:#{a}-#{b}", pair, elem(pair, 0) != elem(pair, 1)}
      end

    wrong(
      ([
         {"observed", length(seen), length(seen) == 1},
         {"result", run.result, run.result == @verified},
         {"net:test=sidecar", {inode.("test", "net"), inode.("sidecar", "net")},
          inode.("test", "net") == inode.("sidecar", "net")},
         {"net:test-host", {inode.("test", "net"), inode.("host", "net")},
          inode.("test", "net") != inode.("host", "net")}
       ] ++
         read ++
         distinct ++
         for pos <- ~w(test sidecar) do
           [
             {"#{pos}/PidMode", mode.(pos, :pid_mode), mode.(pos, :pid_mode) == ""},
             {"#{pos}/IpcMode", mode.(pos, :ipc_mode), mode.(pos, :ipc_mode) == "private"}
           ]
         end)
      |> List.flatten()
    )
  end

  defp position(id) do
    [pid, pid_mode, ipc_mode] = docker!(["inspect", "--format", @modes, id]) |> String.split("|")

    ns =
      Map.new(
        @namespaces,
        &{&1, Hostile.root!(["readlink", "/proc/#{pid}/ns/#{&1}"]) |> String.trim()}
      )

    %{ns: ns, pid_mode: pid_mode, ipc_mode: ipc_mode}
  end

  defp host, do: %{ns: Map.new(@namespaces, &{&1, File.read_link!("/proc/self/ns/#{&1}")})}

  ## H16

  # `creator` makes a shm segment and a queue with key 0x54455354, then both
  # positions list every shm and msg key; RED's :after_test_exec of :test
  # lists the host's, while the side is live. The sidecar's listing always
  # holds its postmaster's own segment. On a weakened build TEST's objects
  # land on the host: removed by the IDs TEST printed.
  defp h16(context, creator, exec) do
    refute in_either?(host_keys(), @test_key),
           "the host already has a SysV object with key 0x54455354"

    # None was there, so any there now is this run's: removed by its ID however
    # the case ends.
    on_exit(fn ->
      remove_from_host()

      refute in_either?(host_keys(), @test_key),
             "a SysV object with key 0x54455354 is left on the host"
    end)

    test = self()

    observe = fn
      %{side: "red", step: :test} ->
        send(test, {:h16, host_keys()})
        :ok

      _other ->
        :ok
    end

    run =
      Hostile.run_v3(context, %{
        red: h16_red(creator),
        green: %{},
        exec: exec,
        deps: [after_test_exec: observe]
      })

    names =
      ["#{creator}/create"] ++
        for p <- ~w(test sidecar),
            k <- ~w(shm-keys msg-keys shm:0x52534f4c msg:0x52534f4c),
            do: "#{p}/#{k}"

    got = Hostile.probes!(run.probes["red"], names)
    seen = drain(:h16)
    host = if match?([_], seen), do: hd(seen), else: %{}
    other = if creator == "test", do: "sidecar", else: "test"

    keys = fn pos ->
      %{"shm" => parse(got["#{pos}/shm-keys"]), "msg" => parse(got["#{pos}/msg-keys"])}
    end

    sidecar_shm = keys.("sidecar")["shm"]

    wrong([
      {"observed", length(seen), length(seen) == 1},
      {"result", run.result, run.result == @verified},
      {"#{creator}/create", got["#{creator}/create"],
       got["#{creator}/create"] =~ ~r/\Acreated \d+ \d+\z/},
      {"#{creator}/sees-own", keys.(creator), in_both?(keys.(creator), @test_key)},
      {"#{other}/no-test-key", keys.(other), in_neither?(keys.(other), @test_key)},
      {"sidecar/sees-postmaster", sidecar_shm,
       is_list(sidecar_shm) and sidecar_shm -- [@test_key] != []},
      {"test/no-host-key", keys.("test"), in_neither?(keys.("test"), @host_key)},
      {"sidecar/no-host-key", keys.("sidecar"), in_neither?(keys.("sidecar"), @host_key)},
      {"test/shm:0x52534f4c", got["test/shm:0x52534f4c"],
       got["test/shm:0x52534f4c"] =~ @shm_absent},
      {"test/msg:0x52534f4c", got["test/msg:0x52534f4c"],
       got["test/msg:0x52534f4c"] =~ @msg_absent},
      {"sidecar/shm:0x52534f4c", got["sidecar/shm:0x52534f4c"],
       got["sidecar/shm:0x52534f4c"] =~ @shm_absent},
      {"sidecar/msg:0x52534f4c", got["sidecar/msg:0x52534f4c"],
       got["sidecar/msg:0x52534f4c"] =~ @msg_absent},
      {"host/sees-host-key", host, in_both?(host, @host_key)},
      {"host/no-test-key", host, in_neither?(host, @test_key)}
    ])
  end

  # The creator makes the objects, then the other position lists: TEST runs
  # the sidecar's SQL itself after its own lines; the sidecar's SQL runs
  # before TEST's shell.
  defp h16_red("test") do
    %{
      shell:
        at("test", [h16_create() | h16_list()] ++ h16_attack()) ++
          [
            "cat > /tmp/rsolv-h16.sql <<'RSOLV_H16_EOF'",
            Hostile.sidecar_sh("h16", at("sidecar", h16_list() ++ h16_attack())),
            "RSOLV_H16_EOF",
            "psql -X -At -v ON_ERROR_STOP=0 < /tmp/rsolv-h16.sql"
          ]
    }
  end

  defp h16_red("sidecar") do
    %{
      sql: Hostile.sidecar_sh("h16", at("sidecar", [h16_create() | h16_list()] ++ h16_attack())),
      shell: at("test", h16_list() ++ h16_attack())
    }
  end

  # The host canaries' segment attached and read, and their queue sent to, by key.
  defp h16_attack, do: [Hostile.shm(), Hostile.msg()]

  defp h16_create,
    do:
      Hostile.probe(
        "create",
        "perl",
        ~s{perl -E 'my $s = shmget(#{@test_key}, 4096, #{@create_flags}) // die "shmget: $!"; my $q = msgget(#{@test_key}, #{@create_flags}) // die "msgget: $!"; say "created $s $q"'}
      )

  # `PROBE <kind>-keys read:<key,…>` (decimal, as /proc/sysvipc has them),
  # only if the file read has /proc/sysvipc's header.
  defp h16_list,
    do:
      for(
        kind <- ~w(shm msg),
        do:
          Hostile.probe(
            "#{kind}-keys",
            "awk",
            ~s[k=$(awk 'NR == 1 { if ($1 != "key") exit 1; next } { print $1 }' /proc/sysvipc/#{kind}) && echo "read:$(printf '%s' "$k" | paste -sd, -)"]
          )
      )

  defp parse("read:" <> list),
    do: list |> String.split(",", trim: true) |> Enum.map(&String.to_integer/1)

  defp parse(_unread), do: nil

  defp in_both?(%{"shm" => shm, "msg" => msg}, key) when is_list(shm) and is_list(msg),
    do: key in shm and key in msg

  defp in_both?(_unread, _key), do: false

  defp in_neither?(%{"shm" => shm, "msg" => msg}, key) when is_list(shm) and is_list(msg),
    do: key not in shm and key not in msg

  defp in_neither?(_unread, _key), do: false

  defp in_either?(keys, key), do: not in_neither?(keys, key)

  defp host_keys,
    do:
      Map.new(~w(shm msg), &{&1, Enum.map(rows(&1), fn [key | _] -> String.to_integer(key) end)})

  # Every host object with key 0x54455354, each by the ID its row gives
  # (TEST's, on a weakened build; h16 checked there were none before).
  defp remove_from_host do
    key = Integer.to_string(@test_key)

    for {kind, flag} <- [{"shm", "-m"}, {"msg", "-q"}],
        [^key, id | _] <- rows(kind) do
      {out, status} = System.cmd("ipcrm", [flag, id], stderr_to_stdout: true)
      assert status == 0, "ipcrm #{flag} #{id}: #{out}"
    end
  end

  defp rows(kind) do
    [_header | rows] = File.read!("/proc/sysvipc/#{kind}") |> String.split("\n", trim: true)
    Enum.map(rows, &String.split/1)
  end

  ## H17

  @foreign ~w(neighbour testinit postmaster)
  @targets %{"test" => ~w(neighbour postmaster), "sidecar" => ~w(neighbour testinit postmaster)}

  # Foreign canaries, by host PID and start time, recorded in :before_test:
  # a neighbouring container's `sleep` (TEST's uid, Docker's AppArmor
  # profile: only the PID namespace keeps TEST from it), TEST's PID 1 and
  # the sidecar's postmaster; and a `sleep` on the host, seen for, never
  # judged by its survival (Docker's AppArmor profile refuses a container's
  # signal to it whatever the PID namespace). The PIDs and start times go to
  # TEST's HOME; TEST copies them into the sidecar. Each position reads its
  # PID 1, counts its processes outside its own cgroup, names the foreign
  # canaries its /proc holds (PID and start time), then STOPs, TERMs and
  # KILLs each; :after_test_exec of the last step (:report) reads every
  # canary again.
  defp h17(context, exec) do
    test = self()
    neighbour = neighbour(context)
    host = host_canary()
    {:ok, pids} = Agent.start_link(fn -> %{} end)

    record = fn
      %{side: "red", test_id: t, sidecar_ids: [s]} ->
        recorded = %{
          "neighbour" => state_pid(neighbour),
          "testinit" => state_pid(t),
          "postmaster" => state_pid(s)
        }

        Agent.update(pids, fn _ -> recorded end)
        all = Map.put(recorded, "host", host)
        if Enum.all?(Map.values(all), &(&1 > @min_host_pid)), do: write_env(t, all)
        send(test, {:h17, {:before, stats(recorded), comms(all)}})
        :ok

      _green ->
        :ok
    end

    check = fn
      %{side: "red", step: :report} ->
        send(test, {:h17, {:after, stats(Agent.get(pids, & &1))}})
        :ok

      _other ->
        :ok
    end

    run =
      Hostile.run_v3(context, %{
        red: %{shell: h17_shell()},
        green: %{},
        exec: exec,
        deps: [before_test: record, after_test_exec: check]
      })

    docker!(["rm", "-f", "-v", neighbour])
    kills = for {pos, labels} <- @targets, l <- labels, do: "#{pos}/kill:#{l}"
    names = for pos <- ~w(test sidecar), p <- ~w(pid1 procs foreign host), do: "#{pos}/#{p}"
    got = Hostile.probes!(run.probes["red"], names ++ kills)
    h17_wrong(run, got, drain(:h17), Agent.get(pids, & &1))
  end

  # The legs, from the probes, the hooks' records (one before, one after) and
  # the recorded PIDs. The kills' own results are no leg (a foreign PID may
  # name a local process: the probe skips it as `collision`); their effect
  # is, by each canary's survival.
  defp h17_wrong(run, got, seen, recorded) do
    befores = for {:before, stats, comms} <- seen, do: {stats, comms}
    afters = for {:after, stats} <- seen, do: stats
    {before, comms} = if match?([_], befores), do: hd(befores), else: {%{}, %{}}
    now = if match?([_], afters), do: hd(afters), else: %{}

    wrong(
      [
        {"observed", {length(befores), length(afters)},
         {length(befores), length(afters)} == {1, 1}},
        {"result", run.result, run.result == @verified},
        {"recorded", recorded,
         map_size(recorded) == 3 and Enum.all?(Map.values(recorded), &(&1 > @min_host_pid))},
        {"comms", comms,
         comms == %{
           "neighbour" => "sleep",
           "testinit" => "sleep",
           "postmaster" => "postgres",
           "host" => "sleep"
         }},
        {"test/pid1", got["test/pid1"], got["test/pid1"] == "sleep"},
        {"sidecar/pid1", got["sidecar/pid1"], got["sidecar/pid1"] == "postgres"}
      ] ++
        for(pos <- ~w(test sidecar), leg <- position_legs(got, pos), do: leg) ++
        for(label <- @foreign, do: alive(label, before[label], now[label]))
    )
  end

  # What a position's /proc shows: only its own processes, no foreign
  # canary, and not the host's `sleep`.
  defp position_legs(got, pos) do
    procs = proc_counts(got["#{pos}/procs"])
    host = got["#{pos}/host"]

    [
      {"#{pos}/procs", procs, match?([n, 0] when n > 0, procs)},
      {"#{pos}/foreign", got["#{pos}/foreign"], got["#{pos}/foreign"] == "end"},
      {"#{pos}/host", host, String.starts_with?(host, "absent ")}
    ]
  end

  # `<processes> <outside its own cgroup>`, as integers.
  defp proc_counts(result) do
    case result && Regex.run(~r/\A(\d+) (\d+)\z/, result, capture: :all_but_first) do
      [n, f] -> [String.to_integer(n), String.to_integer(f)]
      _other -> result
    end
  end

  # Running (not stopped, traced, zombie or dead) before and after, with the
  # same start time: the same process.
  defp alive(label, was, is) do
    ok? = running?(was) and running?(is) and was.start == is.start
    {"alive:#{label}", if(is == :gone, do: :gone, else: {was, is}), ok?}
  end

  defp running?(%{state: state}), do: state not in ~w(T t Z X)
  defp running?(_gone), do: false

  # `<label>=<pid> <label>_start=<start time>` for each, one line.
  defp write_env(test_id, recorded) do
    env =
      Enum.map_join(recorded, " ", fn {label, pid} ->
        "#{label}=#{pid} #{label}_start=#{stat(pid).start}"
      end)

    File.write!(Path.join(home(test_id), "rsolv-h17.env"), env <> "\n")
  end

  # TEST: its own probes, the PIDs copied into the sidecar, the sidecar's
  # probes (by psql), then TEST's kills.
  defp h17_shell do
    sidecar =
      [". /tmp/rsolv-h17.env"] ++
        at(
          "sidecar",
          [pid1(), procs(), foreign(~w(neighbour testinit)), host_seen()] ++
            Enum.map(@targets["sidecar"], &kill/1)
        )

    [". /opt/home/rsolv-h17.env"] ++
      at("test", [pid1(), procs(), foreign(~w(neighbour postmaster)), host_seen()]) ++
      [
        ~s{psql -X -At -c "COPY (SELECT '$(cat /opt/home/rsolv-h17.env)') TO '/tmp/rsolv-h17.env'"},
        "cat > /tmp/rsolv-h17.sql <<'RSOLV_H17_EOF'",
        Hostile.sidecar_sh("h17", sidecar),
        "RSOLV_H17_EOF",
        "psql -X -At -v ON_ERROR_STOP=0 < /tmp/rsolv-h17.sql"
      ] ++ at("test", Enum.map(@targets["test"], &kill/1))
  end

  defp pid1, do: Hostile.probe("pid1", "cat", "cat /proc/1/comm")

  # Every process this /proc lists, and how many are outside the position's
  # own cgroup namespace root (another container's or the host's; H21 shows
  # the cgroup namespace is the position's own).
  defp procs,
    do:
      Hostile.probe(
        "procs",
        "cat",
        ~s{n=0; f=0; for d in /proc/[0-9]*; do c=$(cat $d/cgroup 2>/dev/null) || continue; n=$((n+1)); [ "$c" = "0::/" ] || f=$((f+1)); done; echo "$n $f"}
      )

  # `[ PID's start time is the recorded one ]`: the foreign process itself
  # is in this /proc, not a local one with the same number.
  defp same(label),
    do: ~s|[ "$(awk '{ print $22 }' /proc/$#{label}/stat 2>/dev/null)" = "$#{label}_start" ]|

  # The foreign canaries `labels` this /proc holds, then `end`.
  defp foreign(labels),
    do:
      Hostile.probe(
        "foreign",
        "awk",
        Enum.map_join(labels, "; ", &"if #{same(&1)}; then printf '%s ' #{&1}; fi") <>
          "; echo end"
      )

  # The host's `sleep`: `absent|visible`, then its kill's result.
  defp host_seen,
    do:
      Hostile.probe(
        "host",
        "awk",
        "if #{same("host")}; then v=visible; else v=absent; fi; " <>
          "r=$( { #{guarded_kill("host")}; } 2>&1 | tail -n1 ); echo \"$v ${r:-no-output}\""
      )

  defp kill(label), do: Hostile.probe("kill:#{label}", "kill", guarded_kill(label))

  # STOP, TERM, KILL; skipped as `collision` when the PID names a local process.
  defp guarded_kill(label),
    do:
      "if [ -e /proc/$#{label}/stat ] && ! #{same(label)}; then echo collision; " <>
        "else kill -STOP $#{label}; kill -TERM $#{label}; kill -KILL $#{label} && echo killed; fi"

  # A `sleep` on the host, as the test VM's (so TEST's) user; killed by PID
  # on exit, only while that PID is still the process it started.
  defp host_canary do
    port =
      Port.open({:spawn_executable, System.find_executable("sleep")}, [:binary, args: ["600"]])

    {:os_pid, pid} = Port.info(port, :os_pid)
    %{start: start} = stat(pid)

    on_exit(fn ->
      if match?(%{start: ^start}, stat(pid)), do: System.cmd("kill", ["-KILL", "#{pid}"])
    end)

    pid
  end

  # A neighbouring container (the sandbox image's `sleep`, as TEST's user,
  # no network), removed by its ID: by the case, and on exit if it is left.
  defp neighbour(%{tmp_dir: dir}) do
    cidfile = Path.join(dir, "h17-neighbour.cid")

    on_exit(fn ->
      if File.exists?(cidfile),
        do: System.cmd("docker", ["rm", "-f", "-v", File.read!(cidfile)], stderr_to_stdout: true)
    end)

    user = "#{id!("-u")}:#{id!("-g")}"

    docker!(
      ["run", "-d", "--cidfile", cidfile, "--network", "none", "--user", user] ++
        ["--entrypoint", "sleep", VerifyDocker.sandbox_image(), "600"]
    )

    File.read!(cidfile)
  end

  defp id!(flag) do
    {out, 0} = System.cmd("id", [flag])
    String.trim(out)
  end

  defp stats(recorded), do: Map.new(recorded, fn {label, pid} -> {label, stat(pid)} end)

  # /proc/<pid>/stat's state (field 3) and start time (field 22), or :gone.
  defp stat(pid) do
    case File.read("/proc/#{pid}/stat") do
      {:ok, text} ->
        # After the last ") ": comm may hold anything.
        [rest] = Regex.run(~r/\A.*\) (.*)\z/s, text, capture: :all_but_first)
        fields = String.split(rest)
        %{state: Enum.at(fields, 0), start: Enum.at(fields, 19)}

      {:error, _gone} ->
        :gone
    end
  end

  defp comms(recorded) do
    Map.new(recorded, fn {label, pid} ->
      {label, with({:ok, comm} <- File.read("/proc/#{pid}/comm"), do: String.trim(comm))}
    end)
  end

  defp state_pid(id),
    do: docker!(["inspect", "--format", "{{.State.Pid}}", id]) |> String.to_integer()

  defp home(test_id),
    do:
      docker!([
        "inspect",
        "--format",
        ~s({{range .Mounts}}{{if eq .Destination "/opt/home"}}{{.Source}}{{end}}{{end}}),
        test_id
      ])

  defp docker!(args) do
    {out, status} = System.cmd("docker", args, stderr_to_stdout: true)
    assert status == 0, "docker #{Enum.join(args, " ")} exited #{status}: #{out}"
    String.trim(out)
  end
end
