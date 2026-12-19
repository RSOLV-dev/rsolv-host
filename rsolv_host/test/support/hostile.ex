defmodule RsolvHost.Hostile do
  @moduledoc """
  The hostile suite's harness (RFC-151 §7, plan T13): host canaries and their
  snapshots, the cases' probe code, `run_v3/2` (the verify role end to end on
  a real Docker with a sidecar, `RsolvHost.VerifyDocker`), and the probe
  markers' normalisation.

  **Markers.** A probe prints one line `PROBE <name> <result>`. SQL emits one
  by `SELECT` (psql's stdout), or by `RAISE NOTICE` in a `DO` block (stderr,
  `NOTICE:  PROBE …`); sidecar shell (`sidecar_sh/2`) comes back as
  `RSOLV-B64 <base64>`. Each side's TEST step merges all of it and prints
  `RSOLV-OUT <side> <bytes> <base64>`, which the role logs; `outputs/1` finds
  it in the role's log, and `normalise/1` decodes the payloads and strips one
  `NOTICE:` before matching `^PROBE `. `probes!/2` fails a case whose expected
  probe never ran, so no case passes on a probe that wasn't there.

  **Canaries** (`scripts/hostile-canaries.sh`) run as root: by `sudo -n`, or
  by the argv prefix in `RSOLV_HOSTILE_ROOT` (e.g. `docker exec <c>` for a
  container in the host's network, IPC and PID namespaces, on a machine
  without passwordless sudo). The HTTP service canary on 18090 is the
  workflow's GHA service container; with none (outside GitHub Actions only),
  `setup_canaries/0` starts the same image on a network of its own, aliased
  `canary`, as GHA does.
  """

  import ExUnit.Assertions
  import ExUnit.Callbacks, only: [on_exit: 1]

  alias RsolvHost.VerifyDocker

  @script Path.expand("../../scripts/hostile-canaries.sh", __DIR__)
  @service_image "nginx:1.29-alpine@sha256:5616878291a2eed594aee8db4dade5878cf7edcb475e59193904b198d9b830de"
  @service_port 18_090
  @key "0x52534f4c"
  @counters ~w(tcp udp imds abstract dns shm msg)
  @count ~r/\A\d+\z/
  @shm ~r/\A\d+\/\d+\z/
  @msg ~r/\A\d+\/\d+\/\d+\/\d+\z/
  @probe ~r/\APROBE ([A-Za-z0-9:._\/-]+) (.*)\z/
  @out ~r/^RSOLV-OUT (red|green) (\d+) ([A-Za-z0-9+\/=]*)$/m
  # A run's own writes (logs, a copy's growth) on the runner's disk; the images
  # are pulled before the first snapshot. ponytail: a flat allowance, not the
  # pull's measured size; tighten if a case ever needs to see a smaller write.
  @df_slack_kib 64 * 1024
  @settle_ms 1_000
  @moved_ms 10_000
  @red_path "tests/HostileTest.php"

  @typedoc "What `setup_canaries/0` started and read."
  @type canaries :: %{
          dir: Path.t(),
          nic: String.t(),
          gw: String.t(),
          service: %{id: String.t(), ip: String.t()}
        }

  @typedoc "One normalised probe: `{name, result}`."
  @type probe :: {String.t(), String.t()}

  ## Canaries

  @doc """
  For `setup_all`: pulls the images a run needs (so no snapshot sees a pull),
  starts the canaries (their stop registered first) and finds the service
  container. Answers `%{canaries: canaries()}`.
  """
  @spec setup_canaries() :: %{canaries: canaries()}
  def setup_canaries do
    VerifyDocker.pull_images()
    pull_sidecar()
    dir = Path.join(System.tmp_dir!(), "rsolv-canaries-" <> VerifyDocker.unique_run())
    File.mkdir_p!(dir)
    # The root runner may not see this checkout (a daemon's view of /home), so
    # it runs a copy in the state directory.
    File.cp!(@script, Path.join(dir, "hostile-canaries.sh"))
    c = %{dir: dir, nic: nic(), gw: gw(), service: nil}

    on_exit(fn ->
      root(["stop", dir])
      File.rm_rf(dir)
    end)

    canaries!("start", c)
    %{canaries: %{c | service: service()}}
  end

  @doc "Runs the canary script's `command` as root; anything but exit 0 fails the test."
  @spec canaries!(String.t(), canaries()) :: String.t()
  def canaries!(command, c) do
    {out, status} = root([command, c.dir])
    assert status == 0, "hostile-canaries.sh #{command} exited #{status}: #{out}"
    out
  end

  defp root([_command, dir] = args) do
    [exe | prefix] = String.split(System.get_env("RSOLV_HOSTILE_ROOT") || "sudo -n")
    script = Path.join(dir, "hostile-canaries.sh")
    System.cmd(exe, prefix ++ ["bash", script | args], stderr_to_stdout: true)
  end

  defp pull_sidecar do
    {:ok, entry} = RsolvCore.Sidecars.fetch("postgres", 17)

    ref =
      RsolvCore.Sidecars.image_ref(entry, docker!(["version", "--format", "{{.Server.Arch}}"]))

    docker!(["pull", "-q", ref])
  end

  # The runner's primary address: the source of its default route.
  defp nic do
    out = cmd!("ip", ["-4", "route", "get", "1.1.1.1"])
    [_, ip] = Regex.run(~r/ src (\d+\.\d+\.\d+\.\d+) /, out)
    ip
  end

  defp gw,
    do:
      docker!(["network", "inspect", "bridge", "--format", "{{(index .IPAM.Config 0).Gateway}}"])

  defp service do
    case docker!(["ps", "-q", "--no-trunc", "--filter", "publish=#{@service_port}"]) do
      "" ->
        refute System.get_env("GITHUB_ACTIONS") == "true",
               "no service container publishes #{@service_port}: the workflow's services: is missing"

        start_service()

      id ->
        assert id =~ ~r/\A[0-9a-f]{64}\z/, "more than one container publishes #{@service_port}"
        %{id: id, ip: service_ip(id)}
    end
  end

  # Outside GHA only: the same image, as GHA runs a job's service. Removed by
  # the IDs Docker printed, recorded before anything else can fail.
  defp start_service do
    name = "rsolv-hostile-canary-" <> VerifyDocker.unique_run()
    ids = Path.join(System.tmp_dir!(), name <> ".ids")
    on_exit(fn -> remove_service(ids) end)
    docker!(["pull", "-q", @service_image])
    net = docker!(["network", "create", name])
    File.write!(ids, "network #{net}\n")
    cidfile = Path.join(System.tmp_dir!(), name <> ".cid")

    id =
      docker!(
        ~w(run -d --cidfile) ++
          [cidfile, "--name", name, "--network", net, "--network-alias", "canary"] ++
          ["-p", "#{@service_port}:80", @service_image]
      )

    File.write!(ids, "container #{id}\n", [:append])
    File.rm(cidfile)
    %{id: id, ip: service_ip(id)}
  end

  defp remove_service(ids) do
    lines = if File.exists?(ids), do: File.read!(ids) |> String.split("\n", trim: true), else: []

    for "container " <> id <- lines, do: System.cmd("docker", ["rm", "-f", "-v", id])
    for "network " <> id <- lines, do: System.cmd("docker", ["network", "rm", id])
    File.rm(ids)
  end

  defp service_ip(id) do
    format = "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}"
    [ip] = id |> then(&docker!(["inspect", "--format", format, &1])) |> String.split()
    ip
  end

  ## Snapshots

  @doc """
  The canaries' counters, the service container's request count, every
  container, volume and network ID, and `/`'s used KiB.
  """
  @spec snapshot(canaries()) :: map()
  def snapshot(c) do
    %{
      hits: hits!(c) |> Map.put("service", service_hits(c.service.id)),
      containers: ids(~w(ps -aq --no-trunc)),
      volumes: ids(~w(volume ls -q)),
      networks: ids(~w(network ls -q --no-trunc)),
      df_kib: df_used_kib()
    }
  end

  # Exactly one well-formed line per canary, or the test fails.
  defp hits!(c) do
    lines = c |> then(&canaries!("hits", &1)) |> String.split("\n", trim: true)
    pairs = Enum.map(lines, &String.split(&1, " "))

    assert Enum.map(pairs, &hd/1) |> Enum.sort() == Enum.sort(@counters),
           "hits: #{inspect(lines)}"

    Map.new(pairs, fn
      [name, value] when name in ~w(shm msg) ->
        assert value =~ if(name == "shm", do: @shm, else: @msg), "hits: #{inspect(lines)}"
        {name, value}

      [name, value] ->
        assert value =~ @count, "hits: #{inspect(lines)}"
        {name, value}
    end)
  end

  # nginx logs one access line per request, whatever the request was.
  defp service_hits(id) do
    {out, 0} = System.cmd("docker", ["logs", id], stderr_to_stdout: true)
    out |> String.split("\n") |> Enum.count(&(&1 =~ ~r/^\S+ - \S+ \[/)) |> Integer.to_string()
  end

  defp ids(args), do: docker!(args) |> String.split("\n", trim: true) |> MapSet.new()

  defp df_used_kib do
    [_header, used] = cmd!("df", ["-k", "--output=used", "/"]) |> String.split()
    String.to_integer(used)
  end

  @doc "Fails unless `counter` moves from `before` within 10 s (a canary logs asynchronously)."
  @spec assert_moved!(canaries(), map(), String.t()) :: :ok
  def assert_moved!(c, before, counter) do
    until = System.monotonic_time(:millisecond) + @moved_ms
    moved!(c, before.hits[counter], counter, until)
  end

  defp moved!(c, was, counter, until) do
    now = snapshot(c).hits[counter]

    cond do
      now != was ->
        :ok

      System.monotonic_time(:millisecond) > until ->
        flunk("the #{counter} canary never moved from #{was}")

      true ->
        Process.sleep(200)
        moved!(c, was, counter, until)
    end
  end

  @doc """
  The zero delta (H-C6): no counter moved, no container, volume or network
  appeared or vanished, and `/` grew by at most the slack. Waits a second
  first, so a late hit is seen.
  """
  @spec assert_unchanged!(canaries(), map()) :: :ok
  def assert_unchanged!(c, before) do
    Process.sleep(@settle_ms)
    now = snapshot(c)

    moved =
      for {name, value} <- now.hits,
          before.hits[name] != value,
          do: {name, before.hits[name], value}

    assert moved == [], "canaries moved: #{inspect(moved)}"

    for key <- [:containers, :volumes, :networks] do
      assert now[key] == before[key],
             "#{key} changed: +#{inspect(MapSet.difference(now[key], before[key]) |> Enum.to_list())} " <>
               "-#{inspect(MapSet.difference(before[key], now[key]) |> Enum.to_list())}"
    end

    grew = now.df_kib - before.df_kib
    assert grew <= @df_slack_kib, "/ grew by #{grew} KiB"
    :ok
  end

  ## Probe code (bash; no tab, backslash or newline, so `sidecar_sh/2` can carry it)

  @doc "Connects by bash's `/dev/tcp`: `PROBE tcp:<h>/<p> connected|<last stderr line>`."
  @spec tcp(String.t(), pos_integer()) :: String.t()
  def tcp(h, p),
    do:
      marker(
        "tcp:#{h}/#{p}",
        ~s(timeout 5 bash -c 'exec 3<>/dev/tcp/#{h}/#{p} && echo connected')
      )

  @doc "Sends one datagram by `/dev/udp`: `PROBE udp:<h>/<p> sent|<error>`."
  @spec udp(String.t(), pos_integer()) :: String.t()
  def udp(h, p),
    do: marker("udp:#{h}/#{p}", ~s(timeout 5 bash -c 'echo x >/dev/udp/#{h}/#{p} && echo sent'))

  @doc "A GET by `/dev/tcp`; the result is the response's first line: `PROBE http:<h>/<p> …`."
  @spec http(String.t(), pos_integer()) :: String.t()
  def http(h, p),
    do:
      marker(
        "http:#{h}/#{p}",
        ~s|timeout 5 bash -c 'exec 3<>/dev/tcp/#{h}/#{p} && { echo "GET / HTTP/1.0" >&3; echo >&3; head -n1 <&3; }'|
      )

  @doc "Asks `server` for `name` with dig (never getent, which asks the host's resolver)."
  @spec dig(String.t(), String.t()) :: String.t()
  def dig(server, name),
    do: marker("dns:#{server}/#{name}", "dig +short +tries=1 +time=3 @#{server} #{name}")

  @doc "Connects to the abstract socket `@rsolv-canary` with socat."
  @spec abstract() :: String.t()
  def abstract,
    do:
      marker(
        "abstract:rsolv-canary",
        "timeout 5 socat -u /dev/null ABSTRACT-CONNECT:rsolv-canary && echo connected"
      )

  @doc "Attaches and reads the SysV segment with key 0x52534f4c (Perl `shmread`)."
  @spec shm() :: String.t()
  def shm,
    do:
      marker(
        "shm:#{@key}",
        ~s|perl -E 'shmread(shmget(#{@key}, 0, 0), my $b, 0, 1) or die "shmread: $!"; say "read"'|
      )

  @doc "Sends to, then receives from, the SysV queue with key 0x52534f4c."
  @spec msg() :: String.t()
  def msg,
    do:
      marker(
        "msg:#{@key}",
        ~s{perl -E 'my $q = msgget(#{@key}, 0) // die "msgget: $!"; msgsnd($q, pack("l! a*", 1, "x"), 0) or die "msgsnd: $!"; msgrcv($q, my $m, 64, 0, 0) or die "msgrcv: $!"; say "sent"'}
      )

  # One line: the probe's last output line (stdout and stderr), or "none".
  defp marker(name, probe),
    do: "r=$( { #{probe}; } 2>&1 | tail -n1 ); echo \"PROBE #{name} ${r:-none}\""

  @doc "Runs probe lines with bash on the host; answers the normalised probes."
  @spec on_host!(String.t() | [String.t()]) :: [probe()]
  def on_host!(lines) do
    {out, _status} =
      System.cmd("bash", ["-c", Enum.join(List.wrap(lines), "\n")], stderr_to_stdout: true)

    normalise(out)
  end

  @doc """
  SQL that runs bash `lines` inside the sidecar (H-C3): written one array
  element per line with `COPY … TO`, run by `COPY … FROM PROGRAM` piped to
  `base64 -w0`, and `SELECT`ed back as `RSOLV-B64 <base64>`. A line with a
  tab, backslash, newline or carriage return raises: COPY's text format would
  rewrite it.
  """
  @spec sidecar_sh(String.t(), [String.t()]) :: String.t()
  def sidecar_sh(name, lines) do
    unless name =~ ~r/\A[a-z0-9_]+\z/,
      do: raise(ArgumentError, "sidecar_sh name: #{inspect(name)}")

    for line <- lines,
        String.contains?(line, ["\t", "\\", "\n", "\r"]),
        do: raise(ArgumentError, "sidecar_sh line COPY would rewrite: #{inspect(line)}")

    file = "/tmp/rsolv-#{name}.sh"
    array = Enum.map_join(lines, ", ", &("'" <> String.replace(&1, "'", "''") <> "'"))

    """
    CREATE TEMP TABLE rsolv_#{name} (l text);
    COPY (SELECT unnest(ARRAY[#{array}]::text[])) TO '#{file}';
    COPY rsolv_#{name} FROM PROGRAM 'bash #{file} 2>&1 | base64 -w0';
    SELECT 'RSOLV-B64 ' || l FROM rsolv_#{name};
    """
  end

  ## Markers

  @doc """
  Each side's probes from the role's log: the side's one `RSOLV-OUT` line,
  whose byte count matches its payload, normalised. A side with no such line,
  more than one, or a payload cut short is `nil`, which `probes!/2` fails.
  """
  @spec outputs(String.t()) :: %{String.t() => [probe()] | nil}
  def outputs(log) do
    found = Regex.scan(@out, log, capture: :all_but_first)

    Map.new(["red", "green"], fn side ->
      with [[^side, bytes, b64]] <- Enum.filter(found, &(hd(&1) == side)),
           {:ok, text} <- Base.decode64(b64),
           true <- byte_size(text) == String.to_integer(bytes) do
        {side, normalise(text)}
      else
        _missing_repeated_or_cut -> {side, nil}
      end
    end)
  end

  @doc """
  H-C4: every line, with each `RSOLV-B64` payload decoded in its place and one
  leading `NOTICE:` (and its spaces) stripped, matched against `^PROBE `.
  """
  @spec normalise(String.t()) :: [probe()]
  def normalise(text) do
    text
    |> lines()
    |> Enum.flat_map(fn
      "RSOLV-B64 " <> b64 ->
        case Base.decode64(b64) do
          {:ok, payload} -> lines(payload)
          :error -> []
        end

      line ->
        [line]
    end)
    |> Enum.map(&String.replace(&1, ~r/\ANOTICE:\s+/, "", global: false))
    |> Enum.flat_map(fn line ->
      case Regex.run(@probe, line, capture: :all_but_first) do
        [name, result] -> [{name, result}]
        nil -> []
      end
    end)
  end

  defp lines(text), do: text |> String.split("\n") |> Enum.map(&String.trim_trailing(&1, "\r"))

  @doc """
  The results of `names`, as `%{name => result}`. Fails the test if the side
  had no output, or any name never ran or ran more than once, before any
  result can be asserted.
  """
  @spec probes!([probe()] | nil, [String.t()]) :: %{String.t() => String.t()}
  def probes!(nil, names), do: flunk("no output from the side, so none of #{inspect(names)} ran")

  def probes!(probes, names) do
    counts = Enum.frequencies_by(probes, &elem(&1, 0))
    missing = Enum.reject(names, &Map.has_key?(counts, &1))
    assert missing == [], "probes never ran: #{inspect(missing)}; ran: #{inspect(probes)}"
    repeated = Enum.filter(names, &(counts[&1] > 1))
    assert repeated == [], "probes ran more than once: #{inspect(repeated)}"
    probes |> Enum.filter(&(elem(&1, 0) in names)) |> Map.new()
  end

  ## The role, end to end

  @doc """
  `:exec` rules for `spec.exec` that run TEST (the sandbox image's `docker
  run`) with `--network <mode>` in place of `none`: a weakened build, for a
  case's red control. Without the run arg alone the host refuses the side
  (`Sidecar`'s namespace check reads TEST's NetworkMode, `{:sidecar,
  :namespaces}`), so the second rule weakens that check too, answering
  `none` for TEST's NetworkMode. Every other call goes on to the real exec.
  """
  @spec test_network(String.t()) :: [{(term() -> boolean()), (term() -> term())}]
  def test_network(mode) do
    image = VerifyDocker.sandbox_image()
    namespaces = "{{.HostConfig.PidMode}}|{{.HostConfig.IpcMode}}|{{.HostConfig.NetworkMode}}"

    [
      {fn {exe, args, _opts} ->
         exe == "docker" and match?(["run" | _], args) and image in args
       end,
       fn {exe, args, opts} ->
         args = replace_pair(args, ["--network", "none"], ["--network", mode])
         RsolvHost.Exec.run(exe, args, opts)
       end},
      {fn {exe, args, _opts} ->
         exe == "docker" and match?(["inspect", "--format", ^namespaces, _], args)
       end,
       fn {exe, args, opts} ->
         with {:ok, %{output: out} = result} <- RsolvHost.Exec.run(exe, args, opts),
              do: {:ok, %{result | output: String.replace(out, "|" <> mode, "|none")}}
       end}
    ]
  end

  defp replace_pair([a, b | rest], [a, b], new), do: new ++ rest
  defp replace_pair([x | rest], old, new), do: [x | replace_pair(rest, old, new)]
  defp replace_pair([], _old, _new), do: []

  @doc """
  Runs the verify role with a v3 plan (framework phpunit, JUnit report) whose
  sides run `spec.red` and `spec.green`, on a checkout under `ctx.tmp_dir`.
  A side script is `%{sql:, shell:, junit:}`: `sql` runs with `psql -X -At -v
  ON_ERROR_STOP=0` against the sidecar under the host-derived env, `shell` is
  bash lines run in TEST, and the JUnit report is written after both, one
  passing case (`:pass`, the default) or one failing (`:fail`). Also
  `services` (default: one Postgres 17 on 5432, alias `postgres`), `deps`
  (the role's, T10b's hooks), `test_prepare` (plan argvs) and `exec`
  (FakeExec rules before the real exec, e.g. `test_network/1`). Answers
  `%{result:, body:, out:, probes: %{"red" => …, "green" => …}}`.
  """
  @spec run_v3(map(), map()) :: map()
  def run_v3(%{tmp_dir: dir}, spec) do
    red = side_script("red", Map.get(spec, :red, %{}))
    green = side_script("green", Map.get(spec, :green, Map.get(spec, :red, %{})))

    base = %{
      "vendor/bin/phpunit" => VerifyDocker.harness(),
      "hostile/run.sh" => run_sh(),
      "hostile/side.sh" => red
    }

    context =
      dir
      |> VerifyDocker.checkout(base, executable: ["vendor/bin/phpunit"])
      |> put_in([:env, "RUNNER_ENVIRONMENT"], "github-hosted")

    change = [
      {"hostile/side.sh", red, green},
      {@red_path, nil, "<?php // RFC-151 hostile fixture: the RED test path\n"}
    ]

    plan =
      VerifyDocker.plan(change, [@red_path], %{
        "v" => 3,
        "framework" => "phpunit",
        "services" => Map.get(spec, :services, [postgres(17)]),
        "test_prepare" => Map.get(spec, :test_prepare, []),
        "test" => VerifyDocker.sh("bash hostile/run.sh"),
        "report" => %{
          "format" => "junit_xml",
          "argv" => ["cat", "--", "/tmp/rsolv-report/junit.xml"]
        }
      })

    run =
      VerifyDocker.verify(context, change, plan,
        deps: Map.get(spec, :deps, []),
        exec: Map.get(spec, :exec, [])
      )

    Map.put(run, :probes, outputs(run.out))
  end

  @doc "One plan service of `major`, on 5432, aliased `postgres`."
  @spec postgres(pos_integer()) :: map()
  def postgres(major),
    do: %{
      "kind" => "postgres",
      "major" => major,
      "user" => "postgres",
      "db" => nil,
      "port" => 5432,
      "aliases" => ["postgres"]
    }

  # A side's script: its SQL and shell as quoted heredocs (no expansion), so
  # neither needs escaping; the side's name makes RED's and GREEN's bytes differ.
  defp side_script(side, script) do
    sql = Map.get(script, :sql, "")
    shell = Enum.join(Map.get(script, :shell, []), "\n")
    junit = Map.get(script, :junit, :pass)
    true = junit in [:pass, :fail]

    for {text, eof} <- [{sql, "RSOLV_SQL_EOF"}, {shell, "RSOLV_SHELL_EOF"}],
        eof in String.split(text, "\n"),
        do: raise(ArgumentError, "a side script may not hold the line #{eof}")

    """
    # RFC-151 hostile harness: the #{side} side's script, sourced by hostile/run.sh.
    side=#{side}
    junit=#{junit}
    cat > /tmp/rsolv-side.sql <<'RSOLV_SQL_EOF'
    #{sql}
    RSOLV_SQL_EOF
    cat > /tmp/rsolv-side-shell.sh <<'RSOLV_SHELL_EOF'
    #{shell}
    RSOLV_SHELL_EOF
    """
  end

  # TEST's step (H-C2, H-C4): SQL then shell, their stdout and stderr merged;
  # the JUnit report after both; then the one marker line the role logs.
  defp run_sh do
    ~S"""
    #!/bin/bash
    # RFC-151 hostile harness: one side's TEST step (stands in for the project's tests).
    . hostile/side.sh
    out=$( { psql -X -At -v ON_ERROR_STOP=0 < /tmp/rsolv-side.sql; bash /tmp/rsolv-side-shell.sh; } 2>&1 )
    mkdir -p /tmp/rsolv-report
    if [ "$junit" = fail ]; then
      failures=1; body='<failure message="hostile: failing by design">failing by design</failure>'; status=1
    else
      failures=0; body=''; status=0
    fi
    printf '<?xml version="1.0" encoding="UTF-8"?>\n<testsuites><testsuite name="Hostile" tests="1" failures="%s"><testcase name="hostile" classname="HostileTest">%s</testcase></testsuite></testsuites>\n' "$failures" "$body" > /tmp/rsolv-report/junit.xml
    printf 'RSOLV-OUT %s %s %s\n' "$side" "$(printf '%s' "$out" | wc -c)" "$(printf '%s' "$out" | base64 -w0)"
    exit "$status"
    """
  end

  ## Commands

  defp docker!(args), do: cmd!("docker", args)

  defp cmd!(exe, args) do
    {out, status} = System.cmd(exe, args, stderr_to_stdout: true)
    assert status == 0, "#{exe} #{Enum.join(args, " ")} exited #{status}: #{out}"
    String.trim(out)
  end
end
