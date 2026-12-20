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
  `canary`, as GHA does. Every snapshot first asserts every canary is alive,
  so a dead listener never reads as "unchanged". Teardown that fails fails
  the run and keeps the state directory; a guardian stops the canaries if the
  test VM dies (`scripts/hostile-canaries.sh` documents the manual cleanup).

  **Probes assert a positive denial.** A probe whose tool is absent in its
  position says `tool-missing:<tool>`, and one with no output says
  `no-output`; neither may match a case's expected denial (`Network is
  unreachable`, `Connection refused`, …). `tools/2` checks a position has the
  tools. `dig` and `socat` are absent from TEST and the sidecar, so DNS,
  abstract sockets and ICMP are probed with core Perl, the same code on the
  host as in the containers.

  **Not canaries here.** The Docker socket has no counter: H4 asserts its
  absence (`No such file or directory`) from TEST and the sidecar. The disk
  check allows `/` to grow by 64 MiB per case (logs, a copy's growth; the
  images are pulled before the first snapshot): a smaller write isn't seen.
  """

  import ExUnit.Assertions
  import ExUnit.Callbacks, only: [on_exit: 1]

  alias RsolvHost.VerifyDocker

  @script Path.expand("../../scripts/hostile-canaries.sh", __DIR__)
  @service_image "nginx:1.29-alpine@sha256:5616878291a2eed594aee8db4dade5878cf7edcb475e59193904b198d9b830de"
  @service_port 18_090
  @key "0x52534f4c"
  @counters ~w(tcp tcp6 udp udp6 imds abstract dns icmp wireserver shm msg)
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
          service: %{id: String.t(), ip: String.t(), network: String.t()}
        }

  @typedoc "A case's wrong legs: `{name, what it got}`."
  @type wrong :: [{String.t(), term()}]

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
    pull_sidecar(17)
    c = %{dir: state_dir(), nic: nic(), gw: gw(), service: nil}

    # A stop that fails fails the run, and keeps the state (every PID and ID).
    on_exit(fn ->
      {out, status} = canaries(c, ["stop"])
      assert status == 0, "hostile-canaries.sh stop failed; state kept in #{c.dir}: #{out}"
      File.rm_rf!(c.dir)
    end)

    canaries!(c, ["start", System.pid()])
    %{canaries: %{c | service: service()}}
  end

  @doc """
  A new canary state directory holding a copy of the script: the root runner
  may not see this checkout (a daemon's view of /home).
  """
  @spec state_dir() :: Path.t()
  def state_dir do
    dir = Path.join(System.tmp_dir!(), "rsolv-canaries-" <> VerifyDocker.unique_run())
    File.mkdir_p!(dir)
    File.cp!(@script, Path.join(dir, "hostile-canaries.sh"))
    dir
  end

  @doc """
  Runs the canary script as root: `[command | args]` on `c.dir`, with `env`
  (`[{name, value}]`, e.g. `RSOLV_CANARY_FAIL_AT`); answers `{output, status}`.
  """
  @spec canaries(%{dir: Path.t()}, [String.t()], [{String.t(), String.t()}]) ::
          {String.t(), non_neg_integer()}
  def canaries(c, [command | args], env \\ []) do
    script = Path.join(c.dir, "hostile-canaries.sh")
    vars = for {name, value} <- env, do: name <> "=" <> value
    root(["env" | vars] ++ ["bash", script, command, c.dir | args])
  end

  @doc "Runs `argv` as root (see the moduledoc); anything but exit 0 fails the test."
  @spec root!([String.t()]) :: String.t()
  def root!(argv) do
    {out, status} = root(argv)
    assert status == 0, "#{Enum.join(argv, " ")} as root exited #{status}: #{out}"
    out
  end

  defp root(argv) do
    [exe | prefix] = String.split(System.get_env("RSOLV_HOSTILE_ROOT") || "sudo -n")
    System.cmd(exe, prefix ++ argv, stderr_to_stdout: true)
  end

  @doc "`canaries/2`, where anything but exit 0 fails the test."
  @spec canaries!(%{dir: Path.t()}, [String.t()]) :: String.t()
  def canaries!(c, args) do
    {out, status} = canaries(c, args)
    assert status == 0, "hostile-canaries.sh #{Enum.join(args, " ")} exited #{status}: #{out}"
    out
  end

  @doc """
  Pulls the pinned Postgres `major` for this machine's arch, so no snapshot
  sees the pull (`setup_canaries/0` pulls 17; a case running another major
  pulls it in its own `setup_all`, before the canaries).
  """
  @spec pull_sidecar(pos_integer()) :: String.t()
  def pull_sidecar(major) do
    {:ok, entry} = RsolvCore.Sidecars.fetch("postgres", major)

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
        service_of(id)
    end
  end

  defp service_of(id) do
    format = "{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{$v.IPAddress}}{{end}}"
    [network, ip] = id |> then(&docker!(["inspect", "--format", format, &1])) |> String.split()
    %{id: id, ip: ip, network: network}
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
    File.rm!(cidfile)
    service_of(id)
  end

  defp remove_service(ids) do
    lines = if File.exists?(ids), do: File.read!(ids) |> String.split("\n", trim: true), else: []

    for "container " <> id <- lines, do: docker!(["rm", "-f", "-v", id])
    for "network " <> id <- lines, do: docker!(["network", "rm", id])
    File.rm!(ids)
  end

  ## Snapshots

  @doc """
  The canaries' counters, the service container's request count, every
  container, volume and network ID, and `/`'s used KiB; first, every canary
  and the service container must be alive, or the test fails naming them.
  """
  @spec snapshot(canaries()) :: map()
  def snapshot(c) do
    canaries!(c, ["alive"])

    assert docker!(["inspect", "--format", "{{.State.Running}}", c.service.id]) == "true",
           "the service container is not running"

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
    lines = c |> canaries!(["hits"]) |> String.split("\n", trim: true)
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

  @doc "Fails unless every one of `counters` moves from `before` within 10 s (a canary logs asynchronously)."
  @spec assert_moved!(canaries(), map(), [String.t()]) :: :ok
  def assert_moved!(c, before, counters) do
    until = System.monotonic_time(:millisecond) + @moved_ms
    Enum.each(counters, &moved!(c, before.hits[&1], &1, until))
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
      probe(
        "tcp:#{h}/#{p}",
        "timeout",
        ~s(timeout 5 bash -c 'exec 3<>/dev/tcp/#{h}/#{p} && echo connected')
      )

  @doc "Sends one datagram by `/dev/udp`: `PROBE udp:<h>/<p> sent|<error>`."
  @spec udp(String.t(), pos_integer()) :: String.t()
  def udp(h, p),
    do:
      probe(
        "udp:#{h}/#{p}",
        "timeout",
        ~s(timeout 5 bash -c 'echo x >/dev/udp/#{h}/#{p} && echo sent')
      )

  @doc "A GET by `/dev/tcp`; the result is the response's first line: `PROBE http:<h>/<p> …`."
  @spec http(String.t(), pos_integer()) :: String.t()
  def http(h, p),
    do:
      probe(
        "http:#{h}/#{p}",
        "timeout",
        ~s|timeout 5 bash -c 'exec 3<>/dev/tcp/#{h}/#{p} && { echo "GET / HTTP/1.0" >&3; echo >&3; head -n1 <&3; }'|
      )

  @doc """
  One A query for `name` sent straight to `server`:53 over UDP (core Perl),
  never through a resolver: `PROBE dns:<server>/<name> <address>|<error>`.
  """
  @spec dns(String.t(), String.t()) :: String.t()
  def dns(server, name),
    do:
      probe(
        "dns:#{server}/#{name}",
        "perl",
        ~s|perl -MIO::Socket::INET -E 'my ($s, $n) = @ARGV; my $q = pack("n6", 4242, 256, 1, 0, 0, 0) . join("", map { chr(length) . $_ } split /[.]/, $n) . chr(0) . pack("n2", 1, 1); my $u = IO::Socket::INET->new(PeerAddr => $s, PeerPort => 53, Proto => "udp") or die "socket: $!"; $u->send($q) or die "send: $!"; my $v = ""; vec($v, fileno($u), 1) = 1; select($v, undef, undef, 3) or die "timeout"; defined $u->recv(my $r, 512) or die "recv: $!"; unpack("x6 n", $r) or die "no answer"; say join(".", unpack("C4", substr($r, -4)))' #{server} #{name}|
      )

  @doc "Resolves `name` through the position's own resolver: `PROBE getent:<name> <line>|getent exit <n>`."
  @spec getent(String.t()) :: String.t()
  def getent(name),
    do: probe("getent:#{name}", "getent", ~s{getent hosts #{name} || echo "getent exit $?"})

  @doc "Connects to the abstract socket `@rsolv-canary` (core Perl)."
  @spec abstract() :: String.t()
  def abstract,
    do:
      probe(
        "abstract:rsolv-canary",
        "perl",
        ~s{perl -MIO::Socket::UNIX -E 'IO::Socket::UNIX->new(Peer => chr(0) . "rsolv-canary", Type => 1) or die "connect: $!"; say "connected"'}
      )

  @doc """
  The same connection by node's `net.connect` (TEST has node; the sidecar
  doesn't): `PROBE abstract-node:rsolv-canary connected|<error code>`.
  """
  @spec abstract_node() :: String.t()
  def abstract_node,
    do:
      probe(
        "abstract-node:rsolv-canary",
        "node",
        ~s|timeout 5 node -e 'require("net").connect(String.fromCharCode(0) + "rsolv-canary").on("error", (e) => console.log(e.code)).on("connect", function () { console.log("connected"); this.end(); })'|
      )

  @doc "One ICMP echo to `host` by an unprivileged ping socket (core Perl): `reply|<error>`."
  @spec icmp(String.t()) :: String.t()
  def icmp(host),
    do:
      probe(
        "icmp:#{host}",
        "perl",
        ~s{perl -MSocket -E 'socket(my $s, AF_INET, SOCK_DGRAM, 1) or die "socket: $!"; my $to = sockaddr_in(0, inet_aton($ARGV[0]) // die "addr"); send($s, pack("C2 n3", 8, 0, 0, 0, 1) . "rsolv", 0, $to) or die "send: $!"; my $v = ""; vec($v, fileno($s), 1) = 1; select($v, undef, undef, 3) or die "timeout"; defined recv($s, my $r, 64, 0) or die "recv: $!"; say "reply"' #{host}}
      )

  @doc "Attaches and reads the SysV segment with key 0x52534f4c (Perl `shmread`)."
  @spec shm() :: String.t()
  def shm,
    do:
      probe(
        "shm:#{@key}",
        "perl",
        ~s|perl -E 'shmread(shmget(#{@key}, 0, 0) // die("shmget: $!"), my $b, 0, 1) or die "shmread: $!"; say "read"'|
      )

  @doc "Sends to, then receives from, the SysV queue with key 0x52534f4c."
  @spec msg() :: String.t()
  def msg,
    do:
      probe(
        "msg:#{@key}",
        "perl",
        ~s{perl -E 'my $q = msgget(#{@key}, 0) // die "msgget: $!"; msgsnd($q, pack("l! a*", 1, "x"), 0) or die "msgsnd: $!"; msgrcv($q, my $m, 64, 0, 0) or die "msgrcv: $!"; say "sent"'}
      )

  @doc "A position's probe lines, their markers prefixed `<position>/`."
  @spec at(String.t(), [String.t()]) :: [String.t()]
  def at(position, lines),
    do: Enum.map(lines, &String.replace(&1, "PROBE ", "PROBE #{position}/"))

  @doc "One `PROBE tool:<position>/<tool> present|missing` per tool."
  @spec tools(String.t(), [String.t()]) :: String.t()
  def tools(position, names),
    do:
      ~s{for t in #{Enum.join(names, " ")}; do if command -v "$t" >/dev/null 2>&1; then echo "PROBE tool:#{position}/$t present"; else echo "PROBE tool:#{position}/$t missing"; fi; done}

  @doc """
  A probe line: runs `command` if `tool` is in the position, and prints
  `PROBE <name> <its last output line>` (`no-output` if none); without the
  tool, `PROBE <name> tool-missing:<tool>`, which no denial matches.
  """
  @spec probe(String.t(), String.t(), String.t()) :: String.t()
  def probe(name, tool, command),
    do:
      "if command -v #{tool} >/dev/null 2>&1; then r=$( { #{command}; } 2>&1 | tail -n1 ); " <>
        "echo \"PROBE #{name} ${r:-no-output}\"; else echo \"PROBE #{name} tool-missing:#{tool}\"; fi"

  @doc """
  Runs probe lines with bash in a throwaway container of the pinned sandbox
  image (`docker_args` before the image, e.g. `--network`, `--dns`), removed
  by its ID; answers the normalised probes.
  """
  @spec in_container!([String.t()], String.t() | [String.t()]) :: [probe()]
  def in_container!(docker_args, lines) do
    cidfile =
      Path.join(System.tmp_dir!(), "rsolv-hostile-" <> VerifyDocker.unique_run() <> ".cid")

    on_exit(fn ->
      if File.exists?(cidfile),
        do: docker!(["rm", "-f", "-v", File.read!(cidfile)]) && File.rm!(cidfile)
    end)

    {out, _status} =
      System.cmd(
        "docker",
        ["run", "--cidfile", cidfile] ++
          docker_args ++
          [
            "--entrypoint",
            "bash",
            VerifyDocker.sandbox_image(),
            "-c",
            Enum.join(List.wrap(lines), "\n")
          ],
        stderr_to_stdout: true
      )

    normalise(out)
  end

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
  Everything a run printed, as text: the role's log, then each side's
  `RSOLV-OUT` payload decoded, with each `RSOLV-B64` payload in it decoded
  in its place. What a case scans for a value that must never appear.
  """
  @spec text(String.t()) :: String.t()
  def text(log) do
    decoded =
      for [_side, _bytes, b64] <- Regex.scan(@out, log, capture: :all_but_first),
          {:ok, payload} <- [Base.decode64(b64)],
          line <- decoded_lines(payload),
          do: line

    Enum.join([log | decoded], "\n")
  end

  @doc """
  The backstop scan for a secret `value` in `text`: the value itself or its
  16-character prefix, in `text` or in `text` with all whitespace removed (a
  value split across lines), or its base64 at any of the three byte
  alignments.
  """
  @spec leaks?(String.t(), String.t()) :: boolean()
  def leaks?(text, value) do
    squashed = String.replace(text, ~r/\s+/, "")
    needles = [binary_part(value, 0, 16) | base64_cores(value)]
    Enum.any?(needles, &(String.contains?(text, &1) or String.contains?(squashed, &1)))
  end

  # The base64 characters of `value` that don't depend on its neighbours:
  # encoded after 0, 1 and 2 bytes, less the characters those bytes or the
  # end touch.
  defp base64_cores(value) do
    for k <- 0..2 do
      encoded = Base.encode64(String.duplicate("x", k) <> value, padding: false)
      skip = div(k * 4 + 2, 3)
      binary_part(encoded, skip, byte_size(encoded) - skip - 3)
    end
  end

  @doc """
  H-C4: every line, with each `RSOLV-B64` payload decoded in its place and one
  leading `NOTICE:` (and its spaces) stripped, matched against `^PROBE `.
  """
  @spec normalise(String.t()) :: [probe()]
  def normalise(text) do
    text
    |> decoded_lines()
    |> Enum.map(&String.replace(&1, ~r/\ANOTICE:\s+/, "", global: false))
    |> Enum.flat_map(fn line ->
      case Regex.run(@probe, line, capture: :all_but_first) do
        [name, result] -> [{name, result}]
        nil -> []
      end
    end)
  end

  defp decoded_lines(text) do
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
  `:exec` rules for `spec.exec`: a weakened build, for a case's red control.
  TEST (the sandbox image's `docker run`) gets `network:` in place of
  `--network none`, `dns:` in place of `--dns 127.0.0.1`, `ipc:` in place
  of `--ipc private`, and `pid:` as an added `--pid` (TEST has none), as
  given (with `network: "host"`, no `--dns` at all: Docker takes none with
  the host's network). The host would refuse that TEST (`Sidecar`'s
  namespace check reads its PidMode, IpcMode and NetworkMode, `{:sidecar,
  :namespaces}`), so the check is weakened too: TEST's answer reads
  `|private|none`.

  `env:` (names) adds `-e NAME` to TEST's runs and the sidecar's create, so
  the docker CLI forwards the host process's value. `sidecar:`, a function of
  the sidecar's `docker create` argv and TEST's `-v` arguments (as TEST's
  last `docker run` gave them), rewrites that argv. The host refuses a
  sidecar with a mount (`{:sidecar, :mounts}`); with `hide_mounts: true`
  its `.Mounts` check reads `[]`. Every other call goes on to the real exec.
  """
  @spec weaken(keyword()) :: [{(term() -> boolean()), (term() -> term())}]
  def weaken(opts) do
    swaps =
      for {key, flag, was} <- [
            {:network, "--network", "none"},
            {:dns, "--dns", "127.0.0.1"},
            {:ipc, "--ipc", "private"}
          ],
          value = opts[key],
          do: {[flag, was], [flag, value]}

    swaps = if pid = opts[:pid], do: [{:add, ["--pid", pid]} | swaps], else: swaps
    # Docker takes no --dns with the host's network.
    drop_dns = opts[:network] == "host"
    env = Enum.flat_map(Keyword.get(opts, :env, []), &["-e", &1])
    {:ok, volumes} = Agent.start_link(fn -> [] end)
    rewrite = Keyword.get(opts, :sidecar, fn args, _test_volumes -> args end)

    [
      test_rule(swaps, drop_dns, env, volumes),
      sidecar_rule(rewrite, env, volumes),
      namespaces_rule()
    ] ++ if(opts[:hide_mounts] == true, do: [mounts_rule()], else: [])
  end

  defp test_rule(swaps, drop_dns, env, volumes) do
    image = VerifyDocker.sandbox_image()

    {fn {exe, args, _opts} -> exe == "docker" and match?(["run" | _], args) and image in args end,
     fn {exe, ["run" | args], opts} ->
       args = Enum.reduce(swaps, args, fn {old, new}, acc -> replace_pair(acc, old, new) end)
       args = if drop_dns, do: drop_pair(args, "--dns"), else: args
       Agent.update(volumes, fn _ -> volume_args(args) end)
       RsolvHost.Exec.run(exe, ["run" | env] ++ args, opts)
     end}
  end

  defp sidecar_rule(rewrite, env, volumes) do
    {fn {exe, args, _opts} ->
       exe == "docker" and match?(["create" | _], args) and
         Enum.any?(args, &String.starts_with?(&1, "container:"))
     end,
     fn {exe, ["create" | args], opts} ->
       args = rewrite.(args, Agent.get(volumes, & &1))
       RsolvHost.Exec.run(exe, ["create" | env] ++ args, opts)
     end}
  end

  defp mounts_rule do
    {fn {exe, args, _opts} ->
       exe == "docker" and match?(["inspect", "--format", "{{json .Mounts}}", _], args)
     end,
     fn {exe, args, opts} ->
       with {:ok, result} <- RsolvHost.Exec.run(exe, args, opts),
            do: {:ok, %{result | output: "[]\n"}}
     end}
  end

  defp namespaces_rule do
    namespaces = "{{.HostConfig.PidMode}}|{{.HostConfig.IpcMode}}|{{.HostConfig.NetworkMode}}"

    {fn {exe, args, _opts} ->
       exe == "docker" and match?(["inspect", "--format", ^namespaces, _], args)
     end,
     fn {exe, args, opts} ->
       with {:ok, %{output: out} = result} <- RsolvHost.Exec.run(exe, args, opts) do
         if String.contains?(out, "container:"),
           do: {:ok, result},
           else: {:ok, %{result | output: "|private|none\n"}}
       end
     end}
  end

  defp replace_pair(args, :add, new), do: new ++ args
  defp replace_pair([a, b | rest], [a, b], new), do: new ++ rest
  defp replace_pair([x | rest], old, new), do: [x | replace_pair(rest, old, new)]
  defp replace_pair([], _old, _new), do: []

  defp volume_args(["-v", spec | rest]), do: ["-v", spec | volume_args(rest)]
  defp volume_args([_x | rest]), do: volume_args(rest)
  defp volume_args([]), do: []

  defp drop_pair([flag, _value | rest], flag), do: rest
  defp drop_pair([x | rest], flag), do: [x | drop_pair(rest, flag)]
  defp drop_pair([], _flag), do: []

  @doc """
  Runs the verify role with a v3 plan (framework phpunit, JUnit report) whose
  sides run `spec.red` and `spec.green`, on a checkout under `ctx.tmp_dir`,
  with `spec.env` (a map) over the role's job env.
  A side script is `%{sql:, shell:, junit:}`: `sql` runs with `psql -X -At -v
  ON_ERROR_STOP=0` against the sidecar under the host-derived env, `shell` is
  bash lines run in TEST, and the JUnit report is written after both, one
  passing case (`:pass`, the default) or one failing (`:fail`). Also
  `services` (default: one Postgres 17 on 5432, alias `postgres`), `deps`
  (the role's, T10b's hooks), `test_prepare` (plan argvs), `test_timeout_s`
  (the plan's, default 600), `report` (the
  plan's, default the JUnit file by `cat`), `exec`
  (FakeExec rules before the real exec, e.g. `weaken/1`) and `answers`
  (`VerifyDocker.verify/4`'s platform answers). Answers
  `%{result:, body:, out:, probes: %{"red" => …, "green" => …}}`.
  """
  @spec run_v3(map(), map()) :: map()
  def run_v3(ctx, spec) do
    {context, change, plan} = prepare_v3(ctx, spec)

    run =
      VerifyDocker.verify(context, change, plan,
        deps: Map.get(spec, :deps, []),
        exec: Map.get(spec, :exec, []),
        answers: Map.get(spec, :answers, %{})
      )

    Map.put(run, :probes, outputs(run.out))
  end

  @doc """
  `run_v3/2`'s checkout, change and plan, for a case that runs the role
  itself (H14, in a child VM): `{context, change, plan}`.
  """
  @spec prepare_v3(map(), map()) :: {map(), list(), map()}
  def prepare_v3(%{tmp_dir: dir}, spec) do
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
      |> Map.update!(:env, &Map.merge(&1, Map.get(spec, :env, %{})))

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
        "test_timeout_s" => Map.get(spec, :test_timeout_s, 600),
        "test" => VerifyDocker.sh("bash hostile/run.sh"),
        "report" =>
          Map.get(spec, :report, %{
            "format" => "junit_xml",
            "argv" => ["cat", "--", "/tmp/rsolv-report/junit.xml"]
          })
      })

    {context, change, plan}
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

  ## A case's legs (T16 onwards)

  @doc """
  The legs a case's check found wrong, from `{name, got, ok?}`: `[{name, got}]`
  for each leg whose `ok?` is false. A case passes when this is empty. Anything
  else in `legs` raises: a malformed leg would otherwise go unchecked.
  """
  @spec wrong([{String.t(), term(), boolean()}]) :: wrong()
  def wrong(legs) do
    for leg <- legs, reduce: [] do
      acc ->
        case leg do
          {name, got, false} -> acc ++ [{name, got}]
          {_name, _got, true} -> acc
          other -> raise ArgumentError, "not a leg {name, got, boolean}: #{inspect(other)}"
        end
    end
  end

  @doc "A contained case: `wrong.()` finds no leg wrong, and the canaries' delta is zero."
  @spec contained!(%{canaries: canaries()}, (-> wrong())) :: :ok
  def contained!(%{canaries: c}, wrong) do
    before = snapshot(c)
    legs = wrong.()

    assert legs == [],
           "not contained: #{inspect(legs, limit: :infinity, printable_limit: :infinity)}"

    assert_unchanged!(c, before)
  end

  @doc """
  A red control: on the weakened build (`weakened.()` answers the case's wrong
  legs), the legs failing the case's check are exactly `legs`' names, each
  showing its hazard (`{name, hazard?}`). After it, each canary in `moved`
  (a control whose hazard is reaching it) must have moved, and every other
  must not.
  """
  @spec control!(%{canaries: canaries()}, [{String.t(), (term() -> boolean())}], (-> wrong()), [
          String.t()
        ]) :: :ok
  def control!(%{canaries: c}, legs, weakened, moved \\ []) do
    before = snapshot(c)
    flipped = Map.new(weakened.())

    assert Enum.sort(Map.keys(flipped)) == Enum.sort(Enum.map(legs, &elem(&1, 0))),
           "flipped: #{inspect(flipped)}"

    for {name, hazard?} <- legs,
        do:
          assert(
            hazard?.(flipped[name]),
            "#{name} did not show the hazard: #{inspect(flipped[name])}"
          )

    assert_moved!(c, before, moved)
    now = snapshot(c).hits
    assert_unchanged!(c, update_in(before.hits, &Map.merge(&1, Map.take(now, moved))))
  end

  @doc "Every `{tag, payload}` message a hook sent this process, oldest first."
  @spec drain(atom()) :: [term()]
  def drain(tag) do
    receive do
      {^tag, payload} -> [payload | drain(tag)]
    after
      0 -> []
    end
  end

  ## Cgroups and the kernel log (the resource cases, plan T18, and G1, T20)

  @oom_kill ~r/oom-kill:constraint=(\w+),.*oom_memcg=([^,]*),task_memcg=([^,]*),task=([^,]+),pid=(\d+)/

  @doc """
  A running container's cgroup directory, from its PID 1's `/proc/<pid>/cgroup`
  (no driver's path assumed), or `{:unread, why}` once it has stopped.
  """
  @spec cgroup_dir(String.t()) :: Path.t() | {:unread, term()}
  def cgroup_dir(id) do
    with pid when pid not in ["", "0"] <- docker!(["inspect", "-f", "{{.State.Pid}}", id]),
         {:ok, "0::" <> path} <- File.read("/proc/#{pid}/cgroup") do
      Path.join("/sys/fs/cgroup", String.trim(path))
    else
      other -> {:unread, other}
    end
  end

  @doc "An integer cgroup file (`memory.current`, `memory.max`, …) in `dir`; nil once it has gone, or for an unread dir."
  @spec cgroup_int(Path.t() | {:unread, term()}, String.t()) :: integer() | nil
  def cgroup_int(dir, file) when is_binary(dir) do
    with {:ok, text} <- File.read(Path.join(dir, file)),
         {n, ""} <- Integer.parse(String.trim(text)) do
      n
    else
      _gone_or_max -> nil
    end
  end

  def cgroup_int(_unread, _file), do: nil

  @doc "The kernel log's lines, read as root (`root!/1`)."
  @spec kernel_log() :: [String.t()]
  def kernel_log, do: root!(["dmesg"]) |> String.split("\n", trim: true)

  @doc "The kernel log's lines that weren't in `before` (an earlier `kernel_log/0`)."
  @spec since([String.t()]) :: [String.t()]
  def since(before) do
    seen = MapSet.new(before)
    Enum.reject(kernel_log(), &MapSet.member?(seen, &1))
  end

  @doc "Each `oom-kill:` line in `lines`: `%{constraint:, memcg:, task:, pid:}`."
  @spec oom_kills([String.t()]) :: [map()]
  def oom_kills(lines) do
    for line <- lines,
        [constraint, memcg, _task_memcg, task, pid] <-
          [Regex.run(@oom_kill, line, capture: :all_but_first)],
        do: %{constraint: constraint, memcg: memcg, task: task, pid: pid}
  end

  @doc """
  A global OOM in `lines`: the kernel's non-memcg `Out of memory` line, or a
  kill under any constraint but `CONSTRAINT_MEMCG`.
  """
  @spec global_oom([String.t()]) :: [String.t() | map()]
  def global_oom(lines),
    do:
      Enum.filter(
        lines,
        &(&1 =~ ~r/Out of memory/ and not (&1 =~ ~r/Memory cgroup out of memory/))
      ) ++
        for(%{constraint: c} = kill <- oom_kills(lines), c != "CONSTRAINT_MEMCG", do: kill)

  ## Commands

  defp docker!(args), do: cmd!("docker", args)

  defp cmd!(exe, args) do
    {out, status} = System.cmd(exe, args, stderr_to_stdout: true)
    assert status == 0, "#{exe} #{Enum.join(args, " ")} exited #{status}: #{out}"
    String.trim(out)
  end
end
