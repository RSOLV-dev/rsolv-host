defmodule RsolvHost.Sidecar do
  @moduledoc """
  A sealed service for one side (RFC-151 §2.1-§2.4): created in TEST's network
  namespace (`--network container:<TEST>`), so the compartment's only interface
  is TEST's `lo`; private IPC; the image's non-root uid; read-only root; a tmpfs
  on exactly each `VOLUME` the pin table records, which `.Mounts == []` then
  proves; bounded memory, CPU and PIDs, inside which the tmpfs is charged; no
  log. The host execs into it only before TEST's first exec (readiness,
  evidence); after that only daemon-side `inspect` and `rm`. A sidecar and TEST
  with its sidecars form one hostile compartment (§1): nothing here restricts
  what the service can do inside it, and nothing it reports after TEST starts
  is trusted.

  Every docker answer is parsed exactly: one line, in the asked-for grammar.
  Anything else is refused as the step's error, never classified as a death or
  a success, and never raised on.
  """

  @call_ms 60_000
  @pull_ms 900_000
  @ready_poll_ms 500
  @ready_max_ms 60_000
  @ready_call_ms 5_000
  @evidence_max_bytes 16 * 1024
  @tmpfs_data "rw,nosuid,nodev,size=512m,mode=1777"
  @evidence_sql "SELECT current_setting('server_version_num') || ' ' || " <>
                  "encode(sha256(convert_to(coalesce((SELECT string_agg(name || '=' || setting, " <>
                  "E'\\n' ORDER BY name) FROM pg_settings WHERE source NOT IN ('default', 'override')), " <>
                  "''), 'UTF8')), 'hex') || ' ' || " <>
                  "encode(sha256(convert_to(coalesce((SELECT string_agg(name || '=' || " <>
                  "coalesce(default_version, ''), E'\\n' ORDER BY name) FROM pg_available_extensions), " <>
                  "''), 'UTF8')), 'hex')"
  @evidence ~r/\A(\d{6}) ([0-9a-f]{64}) ([0-9a-f]{64})\z/
  @container_id ~r/\A[0-9a-f]{64}\z/
  @image_id ~r/\Asha256:[0-9a-f]{64}\z/
  @digest ~r/\Asha256:[0-9a-f]{64}\z/
  # Only a test build may run an entry that isn't the pin table's (T10b's
  # `:sidecar_entry`, cases H8c and H13); a release ignores `allow_unpinned`.
  @hooks Mix.env() == :test
  @test_format "{{.State.Running}} {{.State.OOMKilled}} {{.State.ExitCode}}"
  @sidecar_format "{{.State.Running}} {{.State.ExitCode}} {{.RestartCount}}"
  @namespaces_format "{{.HostConfig.PidMode}}|{{.HostConfig.IpcMode}}|{{.HostConfig.NetworkMode}}"

  @typedoc "One plan service (`RsolvCore.VerifyPlan`'s `services` entry)."
  @type service :: %{
          kind: String.t(),
          major: pos_integer(),
          user: String.t(),
          db: String.t() | nil,
          port: pos_integer(),
          aliases: [String.t()]
        }

  @doc """
  `image@digest` for `arch`, from the entry the caller resolved (the pin table,
  or a test build's `:sidecar_entry`). `:error` unless the image is a string
  and the arch's digest is `sha256:<64 hex>`.
  """
  @spec image_ref(map(), term()) :: {:ok, String.t()} | :error
  def image_ref(%{image: image, digests: %{} = digests}, arch)
      when is_binary(image) and is_binary(arch) do
    case digests do
      %{^arch => digest} when is_binary(digest) ->
        if digest =~ @digest, do: {:ok, image <> "@" <> digest}, else: :error

      _no_digest ->
        :error
    end
  end

  def image_ref(_entry, _arch), do: :error

  @doc """
  The `docker create` argv (§2.2). `--pull never`: only the image `pull/5`
  verified is ever created. Raises on an entry `image_ref/2` refuses;
  `start/2` refuses those before calling it.
  """
  @spec create_args(service(), map()) :: [String.t()]
  def create_args(svc, %{entry: e, name: name, test_id: test_id, labels: labels, arch: arch}) do
    {:ok, ref} = image_ref(e, arch)

    ["create", "--name", name, "--pull", "never"] ++
      Enum.flat_map(Enum.sort(labels), fn {k, v} -> ["--label", k <> "=" <> v] end) ++
      ["--network", "container:" <> test_id, "--ipc", "private", "--user", "#{e.uid}:#{e.uid}"] ++
      ["--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only"] ++
      Enum.flat_map(e.volumes, &["--tmpfs", &1 <> ":" <> @tmpfs_data]) ++
      ["--tmpfs", "/var/run/postgresql:rw,nosuid,nodev,size=1m,mode=1777"] ++
      ["--tmpfs", "/tmp:rw,nosuid,nodev,size=64m", "--shm-size", "128m"] ++
      ["--memory", "1g", "--memory-swap", "1g", "--cpus", "1", "--pids-limit", "256"] ++
      ["--oom-score-adj", "1000", "--ulimit", "nofile=4096:4096", "--log-driver", "none"] ++
      ["-e", "PGDATA=" <> e.pgdata, "-e", "POSTGRES_HOST_AUTH_METHOD=trust"] ++
      ["-e", "POSTGRES_USER=" <> svc.user] ++
      if(svc.db, do: ["-e", "POSTGRES_DB=" <> svc.db], else: []) ++
      [ref, "postgres", "-c", "port=#{svc.port}"] ++
      Enum.flat_map(e.settings, fn {k, v, _tier} -> ["-c", k <> "=" <> v] end)
  end

  @doc "The env every TEST exec gets for `svc`, on top of the plan's (§3.3, §3.4). `path` is TEST's own PATH."
  @spec test_env(service(), String.t()) :: %{String.t() => String.t()}
  def test_env(%{kind: "postgres", major: m, user: user, port: port}, path),
    do: %{
      "DATABASE_URL" => "postgres://#{user}@127.0.0.1:#{port}",
      "PGHOST" => "127.0.0.1",
      "PGPORT" => Integer.to_string(port),
      "PGUSER" => user,
      # The PATH prepend is what pins a bare name's client to the server's major.
      # RFC-151 §3.4 residual: /usr/bin/<tool> (pg_wrapper) runs the newest
      # client whatever this env says (it reads PGCLUSTER only without PGHOST),
      # and a step reaches it when it calls that path, runs a login shell
      # (`bash -lc`, `sh -l`: Debian's /etc/profile resets PATH) or rewrites
      # PATH itself. A wrong client fails prepare, never a verdict.
      "PATH" => "/usr/lib/postgresql/#{m}/bin:" <> path
    }

  @doc """
  TEST's own PATH, for `test_env/2`: read daemon-side (`.Config.Env`, from the
  pinned sandbox image) before TEST's first exec. Exactly one line, a JSON
  list of strings, with exactly one `PATH=` entry whose value is non-empty and
  holds no control character; anything else is `{:sandbox, :inspect}`.
  """
  @spec test_path(module(), String.t()) :: {:ok, String.t()} | {:error, {:sandbox, :inspect}}
  def test_path(exec, test_id) do
    args = ["inspect", "--format", "{{json .Config.Env}}", test_id]

    with {:ok, %{status: 0, output: out}} <- exec.run("docker", args, timeout_ms: @call_ms),
         {:ok, line} <- line(out),
         {:ok, env} when is_list(env) <- JSON.decode(line),
         true <- Enum.all?(env, &is_binary/1),
         ["PATH=" <> path] <- Enum.filter(env, &String.starts_with?(&1, "PATH=")),
         true <- path =~ ~r/\A[^\x00-\x1f\x7f]+\z/ do
      {:ok, path}
    else
      _unreadable -> {:error, {:sandbox, :inspect}}
    end
  end

  @doc """
  Pulls `entry`'s image for `svc` and `arch` by digest, then requires `docker image
  inspect` to report exactly that architecture and that `image@digest` among
  its repo digests (§4.1). Called before RED's BUILD, so the pull's disk lands
  before any disk baseline (§2.3). `entry` must be for `svc`'s kind and
  major, and exactly the pin table's, or it is `{:sidecar, :image}` before
  any docker call (`opts`' `allow_unpinned: true` lifts only the second, in
  a test build only).
  """
  @spec pull(service(), map(), term(), module(), keyword()) ::
          :ok | {:error, {:sidecar, :pull | :image}}
  def pull(svc, entry, arch, exec, opts \\ []) do
    with true <- serves?(entry, svc),
         true <- pinned?(entry, opts[:allow_unpinned]),
         {:ok, ref} <- image_ref(entry, arch) do
      pull_ref(ref, arch, exec)
    else
      _refused -> {:error, {:sidecar, :image}}
    end
  end

  # The guard sits here, at the sink, whatever the caller resolved; both
  # callers check `serves?/2` first, so `entry` has a kind and major.
  defp pinned?(%{kind: kind, major: major} = entry, allow_unpinned) do
    (@hooks and allow_unpinned == true) or RsolvCore.Sidecars.fetch(kind, major) == {:ok, entry}
  end

  defp serves?(%{kind: kind, major: major}, %{kind: kind, major: major}), do: true
  defp serves?(_entry, _svc), do: false

  defp pull_ref(ref, arch, exec) do
    case exec.run("docker", ["pull", "--platform", "linux/" <> arch, ref], timeout_ms: @pull_ms) do
      {:ok, %{status: 0}} -> pulled(ref, arch, exec)
      _failed -> {:error, {:sidecar, :pull}}
    end
  end

  defp pulled(ref, arch, exec) do
    args = ["image", "inspect", "--format", "{{.Architecture}} {{json .RepoDigests}}", ref]

    with {:ok, %{status: 0, output: out}} <- exec.run("docker", args, timeout_ms: @call_ms),
         {:ok, line} <- line(out),
         [^arch, "[" <> _ = json] <- :binary.split(line, " "),
         true <- String.ends_with?(json, "]"),
         {:ok, digests} when is_list(digests) <- JSON.decode(json),
         true <- ref in digests do
      :ok
    else
      _mismatch -> {:error, {:sidecar, :image}}
    end
  end

  @doc """
  Creates, checks and starts the sidecar for `svc` in TEST's namespace, waits
  for it, and captures its evidence (§2.4 steps 2-4). `ctx` has `:exec`,
  `:entry`, `:name`, `:test_id`, `:labels`, `:arch`, `:created` (a
  `Sandbox.trap_sigterm/2` registry, or nil) and `:deadline` (monotonic
  milliseconds, or nil). `{:ok, id, evidence}`.

  A failure after `docker create` is `{:error, reason, id}`: it removes
  nothing itself, so the caller records `id` and `Sandbox.stop_confirmed/3`
  removes it **and confirms it gone** (B7). A `docker create` that fails,
  times out or prints no ID may still have made a container, so the sidecar's
  (unique) name is told to the registry and looked up: an ID found is
  `{:error, {:sidecar, :create}, id}`, Docker's "no such container" is
  `{:error, {:sidecar, :create}}`, and any other answer is `{:error,
  {:sidecar, :create}, name}`, for the caller's teardown to confirm by name.
  An entry that isn't exactly the pin
  table's (unless a test build's `ctx.allow_unpinned` is true), whose kind or
  major isn't `svc`'s, or with no valid image for the arch, is `{:error,
  {:sidecar, :image}}`, refused before any docker call.
  """
  @spec start(service(), map()) ::
          {:ok, String.t(), %{String.t() => term()}}
          | {:error, {:sidecar, atom()} | {:sandbox, :inspect}, String.t()}
          | {:error, {:sidecar, :create | :image}}
  def start(svc, ctx) do
    with true <- serves?(ctx.entry, svc),
         true <- pinned?(ctx.entry, Map.get(ctx, :allow_unpinned)),
         {:ok, _ref} <- image_ref(ctx.entry, ctx.arch) do
      with {:ok, id} <- create(svc, ctx), do: started(svc, id, ctx)
    else
      _refused -> {:error, {:sidecar, :image}}
    end
  end

  defp started(svc, id, ctx) do
    result =
      with :ok <- no_mounts(id, ctx),
           :ok <- call(ctx, ["start", id], :create),
           :ok <- namespaces(id, ctx),
           :ok <- ready(svc, id, ctx),
           {:ok, evidence} <- evidence(svc, id, ctx),
           do: {:ok, id, evidence}

    with {:error, reason} <- result, do: {:error, reason, id}
  end

  # `docker create` prints the new ID last (after any daemon warning); it's
  # recorded before anything else can fail.
  defp create(svc, ctx) do
    with {:ok, %{status: 0, output: out}} when is_binary(out) <-
           ctx.exec.run("docker", create_args(svc, ctx), timeout_ms: @call_ms),
         [id | _] <- out |> String.split("\n", trim: true) |> Enum.reverse(),
         true <- id =~ @container_id do
      register(ctx, id)
      {:ok, id}
    else
      _failed -> recover(ctx)
    end
  end

  defp register(ctx, id_or_name),
    do: if(ctx.created, do: Agent.update(ctx.created, &[{:sidecar, id_or_name} | &1]))

  # The name is unique to the run, attempt, issue and side, so whatever answers
  # to it is this create's.
  defp recover(%{name: name} = ctx) do
    register(ctx, name)
    args = ["inspect", "--type", "container", "--format", "{{.Id}}", name]

    case ctx.exec.run("docker", args, timeout_ms: @call_ms) do
      {:ok, %{status: 0, output: out}} -> found(line(out), name)
      {:ok, %{status: status, output: out}} when status != 0 -> missing(line(out), name)
      _unanswered -> {:error, {:sidecar, :create}, name}
    end
  end

  defp found({:ok, id}, name),
    do:
      if(id =~ @container_id,
        do: {:error, {:sidecar, :create}, id},
        else: {:error, {:sidecar, :create}, name}
      )

  defp found(:error, name), do: {:error, {:sidecar, :create}, name}

  defp missing({:ok, answer}, name) do
    if answer =~
         ~r/\A(?:Error response from daemon|Error|error): No such (?:container|object): #{Regex.escape(name)}\z/,
       do: {:error, {:sidecar, :create}},
       else: {:error, {:sidecar, :create}, name}
  end

  defp missing(:error, name), do: {:error, {:sidecar, :create}, name}

  # Docker makes an anonymous volume, surviving rm -f, for any VOLUME path
  # without a tmpfs on exactly that path (§2.2). Checked before start.
  defp no_mounts(id, ctx) do
    case ctx.exec.run("docker", ["inspect", "--format", "{{json .Mounts}}", id],
           timeout_ms: @call_ms
         ) do
      {:ok, %{status: 0, output: out}} ->
        if line(out) == {:ok, "[]"}, do: :ok, else: {:error, {:sidecar, :mounts}}

      _unanswered ->
        {:error, {:sandbox, :inspect}}
    end
  end

  # Only the network is shared, and it is TEST's: TEST has none of its own and
  # the sidecar joins exactly TEST's; no PID namespace join, private IPC (§2.2).
  defp namespaces(id, ctx) do
    if private?(ctx.test_id, "none", ctx) and private?(id, "container:" <> ctx.test_id, ctx),
      do: :ok,
      else: {:error, {:sidecar, :namespaces}}
  end

  defp private?(id, network, ctx) do
    case ctx.exec.run("docker", ["inspect", "--format", @namespaces_format, id],
           timeout_ms: @call_ms
         ) do
      {:ok, %{status: 0, output: out}} -> line(out) == {:ok, "|private|" <> network}
      _unanswered -> false
    end
  end

  # TCP, not the socket: the entrypoint's init server listens on no TCP (§2.4
  # step 3). Polled at least once, then until the clamped deadline.
  defp ready(svc, id, ctx) do
    until = clamp(now() + @ready_max_ms, ctx.deadline)
    argv = ["exec", id, "pg_isready", "-h", "127.0.0.1", "-p", "#{svc.port}", "-t", "1"]
    poll(ctx.exec, argv, until)
  end

  defp poll(exec, argv, until) do
    case exec.run("docker", argv, timeout_ms: @ready_call_ms) do
      {:ok, %{status: 0}} -> :ok
      _not_yet -> next_poll(exec, argv, until)
    end
  end

  defp next_poll(exec, argv, until) do
    if now() + @ready_poll_ms > until do
      {:error, {:sidecar, :not_ready}}
    else
      Process.sleep(@ready_poll_ms)
      poll(exec, argv, until)
    end
  end

  defp clamp(limit, nil), do: limit
  defp clamp(limit, deadline), do: min(limit, deadline)

  # One bounded exec while the sidecar holds only image bytes and initdb output (§6).
  defp evidence(svc, id, ctx) do
    argv =
      [
        "exec",
        id,
        "psql",
        "-h",
        "127.0.0.1",
        "-p",
        "#{svc.port}",
        "-U",
        svc.user,
        "-d",
        "postgres"
      ] ++
        ["-X", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-c", @evidence_sql]

    with {:ok, %{status: 0, output: out}} <-
           ctx.exec.run("docker", argv, timeout_ms: @call_ms, max_bytes: @evidence_max_bytes),
         {:ok, line} <- line(out),
         [v, settings, extensions] <- Regex.run(@evidence, line, capture: :all_but_first),
         {:ok, image_id} <- image_id(id, ctx) do
      {:ok,
       %{
         "kind" => svc.kind,
         "major" => svc.major,
         "digest" => ctx.entry.digests[ctx.arch],
         "image_id" => image_id,
         "server_version_num" => v,
         "settings_sha256" => settings,
         "extensions_sha256" => extensions
       }}
    else
      _invalid -> {:error, {:sidecar, :evidence}}
    end
  end

  defp image_id(id, ctx) do
    with {:ok, %{status: 0, output: out}} <-
           ctx.exec.run("docker", ["inspect", "--format", "{{.Image}}", id], timeout_ms: @call_ms),
         {:ok, image_id} <- line(out),
         true <- image_id =~ @image_id,
         do: {:ok, image_id}
  end

  @doc """
  §2.4 step 6, after every TEST exec: TEST's OOMKilled (sticky; set for memcg
  kills of a child while PID 1 lives) or stop; then, TEST alive and unflagged,
  the `oom_kill` count in its cgroup's `memory.events`, read on the host (`:read`,
  default `File.read/1`) through PID 1's `/proc/<pid>/cgroup`; then each
  sidecar's Running, exit code and restarts. Never keyed on a sidecar's
  OOMKilled (P0: false on arm64 after a kill). An inspect or read that fails,
  or answers off its grammar, is the sandbox's error, never a death.

  Docker sets OOMKilled from an event, so it can land after the exec returns
  (T18); the kernel counts the kill before the child is reaped. TEST can't
  forge the count: the file is the host's, outside TEST's mount and cgroup
  namespaces, and only the kernel writes or resets it. The cgroup path must be
  exactly TEST's, as the systemd (`/system.slice/docker-<id>.scope`) or
  cgroupfs (`/docker/<id>`) driver names it; any other (PID 1 gone and its PID
  reused, or a nested or look-alike cgroup) is refused.
  """
  @spec after_exec(%{
          required(:exec) => module(),
          required(:test_id) => String.t(),
          required(:sidecar_ids) => [String.t()],
          optional(:read) => (Path.t() -> {:ok, binary()} | {:error, term()})
        }) ::
          :ok | {:died, {:test | :sidecar, :oom_killed | :died}} | {:error, {:sandbox, :inspect}}
  def after_exec(%{exec: exec, test_id: test, sidecar_ids: ids} = check) do
    with :ok <- test_state(state(exec, test, @test_format, [:bool, :bool, :int])),
         :ok <- oom_kills(exec, test, Map.get(check, :read, &File.read/1)) do
      Enum.reduce_while(ids, :ok, fn id, :ok ->
        sidecar_state(state(exec, id, @sidecar_format, [:bool, :int, :count]))
      end)
    end
  end

  @doc """
  Blocks until each sidecar has stopped (`docker wait`), for at most
  `bound_ms` in all and never past `deadline` (a monotonic millisecond time):
  each wait gets `min(start + bound_ms, deadline) - now`, the first from the
  same reading as `start` (`clock`, injectable for tests). A deadline already
  reached waits not at all. A stop, or a wait that runs out (the sidecar
  still running), is `:ok`: `after_exec/1` then reads what happened. A wait
  Docker can't answer leaves the state unknown, so it is the sandbox's error.
  """
  @spec await_exit(module(), [String.t()], pos_integer(), integer(), (-> integer())) ::
          :ok | {:error, {:sandbox, :inspect}}
  def await_exit(exec, ids, bound_ms, deadline, clock \\ &now/0) do
    start = clock.()
    until = min(start + bound_ms, deadline)

    ids
    |> Enum.with_index()
    |> Enum.reduce_while(:ok, fn {id, i}, :ok ->
      now = if i == 0, do: start, else: clock.()
      wait(exec, id, until - now)
    end)
  end

  defp wait(exec, id, left) when left > 0,
    do: exec.run("docker", ["wait", id], timeout_ms: left) |> waited()

  defp wait(_exec, _id, _none_left), do: {:halt, :ok}

  defp waited({:ok, %{status: 0}}), do: {:cont, :ok}
  defp waited({:error, :timeout}), do: {:cont, :ok}
  defp waited(_unanswered), do: {:halt, {:error, {:sandbox, :inspect}}}

  defp oom_kills(exec, test, read) do
    with {:ok, [pid]} when pid > 0 <- state(exec, test, "{{.State.Pid}}", [:count]),
         {:ok, "0::" <> cgroup} <- read.("/proc/#{pid}/cgroup"),
         {:ok, path} <- line(cgroup),
         true <- path in ["/system.slice/docker-#{test}.scope", "/docker/#{test}"],
         {:ok, events} <- read.(Path.join(["/sys/fs/cgroup", path, "memory.events"])),
         [[kills]] <- Regex.scan(~r/^oom_kill (\d{1,20})$/m, events, capture: :all_but_first) do
      if String.to_integer(kills) == 0, do: :ok, else: {:died, {:test, :oom_killed}}
    else
      _unanswered -> {:error, {:sandbox, :inspect}}
    end
  end

  defp state(exec, id, format, fields) do
    with {:ok, %{status: 0, output: out}} <-
           exec.run("docker", ["inspect", "-f", format, id], timeout_ms: @call_ms),
         {:ok, line} <- line(out),
         words when length(words) == length(fields) <- String.split(line, " ") do
      fields |> Enum.zip(words) |> fields()
    else
      _unanswered -> :error
    end
  end

  defp fields(pairs) do
    Enum.reduce_while(pairs, {:ok, []}, fn {kind, word}, {:ok, acc} ->
      case field(kind, word) do
        {:ok, value} -> {:cont, {:ok, acc ++ [value]}}
        :error -> {:halt, :error}
      end
    end)
  end

  defp field(:bool, "true"), do: {:ok, true}
  defp field(:bool, "false"), do: {:ok, false}
  defp field(:int, word), do: integer(word, ~r/\A-?\d{1,10}\z/)
  defp field(:count, word), do: integer(word, ~r/\A\d{1,10}\z/)
  defp field(_kind, _word), do: :error

  defp integer(word, format),
    do: if(word =~ format, do: {:ok, String.to_integer(word)}, else: :error)

  defp test_state({:ok, [true, false, _code]}), do: :ok
  defp test_state({:ok, [_running, true, _code]}), do: {:died, {:test, :oom_killed}}
  defp test_state({:ok, [false, false, _code]}), do: {:died, {:test, :died}}
  defp test_state(_unanswered), do: {:error, {:sandbox, :inspect}}

  defp sidecar_state({:ok, [true, 0, 0]}), do: {:cont, :ok}
  defp sidecar_state({:ok, [_running, _code, _restarts]}), do: {:halt, {:died, {:sidecar, :died}}}
  defp sidecar_state(_unanswered), do: {:halt, {:error, {:sandbox, :inspect}}}

  defp call(ctx, args, why) do
    case ctx.exec.run("docker", args, timeout_ms: @call_ms) do
      {:ok, %{status: 0}} -> :ok
      _failed -> {:error, {:sidecar, why}}
    end
  end

  # Exactly one line: one trailing newline at most, and no other.
  defp line(out) when is_binary(out) do
    body = if String.ends_with?(out, "\n"), do: binary_part(out, 0, byte_size(out) - 1), else: out
    if String.contains?(body, "\n"), do: :error, else: {:ok, body}
  end

  defp line(_not_output), do: :error

  defp now, do: System.monotonic_time(:millisecond)
end
