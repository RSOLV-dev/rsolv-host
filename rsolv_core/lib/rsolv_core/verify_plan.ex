defmodule RsolvCore.VerifyPlan do
  @moduledoc """
  The platform-built verify plan (RFC-150 §5) as the host receives it. In a
  BUILD sandbox on the base alone, the host runs `rsolv-sandbox bootstrap`,
  then `install` (online, behind the proxy), disconnects the sandbox and runs
  `prepare` offline. In an offline TEST sandbox on a copy of that build with
  the change set written in, it runs each `test_prepare` step, then `test`,
  and reads the report with `report.argv` (`null` means the test's own
  output is the report). It never runs a command from the work job.

  `v` is 1, 2 or 3. A v1 plan's `prepare` runs only `rm`, so a host that still
  runs `prepare` after writing the change set (0.1.0) runs no project code
  there. v2 needs a host that builds on the base (0.2.0): its `prepare` may
  run project tooling, and it adds `test_prepare` (0–8 argvs) and `env`, whose
  keys are among #{inspect(~w(MIX_ENV RACK_ENV RAILS_ENV))} and whose every value is
  `"test"`; the host sets it on every TEST step and nowhere else. v1 has
  neither key, and decodes with `test_prepare: []` and `env: %{}`.

  v3 (RFC-151) is v2 plus `services`: 0–1 sidecars, each exactly
  `kind`, `major`, `user`, `db` (or `null`), `port` and `aliases`. `{kind,
  major}` must be pinned in `RsolvCore.Sidecars`; a plan never names an image
  or a digest, and the host derives every image ref and URL. `user` and `db`
  match `[a-z_][a-z0-9_]{0,62}`, `port` is 1024–65535 and unique, and
  `aliases` holds 0–4 distinct lowercase DNS labels. v1 and v2 decode with
  `services: []`. A host older than v3 refuses a v3 plan as `invalid_plan`.

  Every argv is 1–256 arguments of 1–4096 bytes of `RsolvCore.Text.plain?/1`
  text. Its executable must be one of #{inspect(~w(npx python bundle mix mvn vendor/bin/phpunit cat rm find))}.
  No argument is a shell or `env`, by name or path
  (#{inspect(~w(sh bash dash zsh ksh ash fish busybox env))}); no argument is
  `-c`, starts with it (`-cCODE`) or is `--call`; no single-dash argument holds
  `c` after only letters (`-Bc`, `-yc`, `-Dc`), except for `find`, whose every
  `-exec`, `-execdir`, `-ok` and `-okdir` runs `cat` (RFC-150 acceptance 16).
  The change set, its digest, the RED paths and the RED digest must agree.

  These checks are a best-effort denylist: allowlisted tools still run inline code
  (`npx node -e`, `python -m timeit`, `bundle exec ruby -e`, `mix run -e`, `mix cmd`).
  Containment is the sandbox: the verify job runs the repository's tests, which are attacker code.
  """

  alias RsolvCore.{ChangeSet, Sidecars, Text}

  @enforce_keys [
    :framework,
    :install,
    :prepare,
    :test_prepare,
    :env,
    :test,
    :report,
    :install_timeout_s,
    :test_timeout_s,
    :change_set,
    :change_set_digest,
    :red_paths,
    :red_digest,
    :policy_version
  ]
  defstruct @enforce_keys ++ [services: []]

  @type argv :: [String.t(), ...]
  @type t :: %__MODULE__{
          framework: String.t(),
          install: [argv()],
          prepare: [argv()],
          test_prepare: [argv()],
          env: %{optional(String.t()) => String.t()},
          test: argv(),
          report: %{format: String.t(), argv: argv() | nil},
          install_timeout_s: pos_integer(),
          test_timeout_s: pos_integer(),
          change_set: [ChangeSet.Entry.t()],
          change_set_digest: String.t(),
          red_paths: [String.t()],
          red_digest: String.t(),
          policy_version: String.t(),
          services: [service()]
        }
  @type service :: %{
          kind: String.t(),
          major: pos_integer(),
          user: String.t(),
          db: String.t() | nil,
          port: 1024..65_535,
          aliases: [String.t()]
        }

  @frameworks ~w(jest pytest rspec ex_unit junit phpunit)
  @formats ~w(jest_json rspec_json junit_xml exunit_trace)
  @executables ~w(npx python bundle mix mvn vendor/bin/phpunit cat rm find)
  @refused ~w(sh bash dash zsh ksh ash fish busybox env)
  @find_execs ~w(-exec -execdir -ok -okdir)
  @max_args 256
  @max_arg_bytes 4096
  @max_steps 8
  @max_timeout_s 3_600
  @env_keys ~w(MIX_ENV RACK_ENV RAILS_ENV)
  @fields ~w(v framework install prepare test report install_timeout_s test_timeout_s change_set
             change_set_digest red_paths red_digest policy_version)
          |> Enum.sort()
  @fields_v2 Enum.sort(@fields ++ ~w(test_prepare env))
  @fields_v3 Enum.sort(@fields_v2 ++ ~w(services))
  @max_services 1
  @max_aliases 4
  @pg_name ~r/\A[a-z_][a-z0-9_]{0,62}\z/
  @label ~r/\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/

  @doc "Decodes and checks a plan's JSON form."
  @spec decode(term()) :: {:ok, t()} | {:error, :invalid_plan}
  def decode(%{"v" => 1} = json) do
    with true <- json |> Map.keys() |> Enum.sort() == @fields,
         true <- Enum.all?(List.wrap(json["prepare"]), &match?(["rm" | _], &1)),
         do: checked(Map.merge(json, %{"test_prepare" => [], "env" => %{}})),
         else: (_invalid -> {:error, :invalid_plan})
  end

  def decode(%{"v" => 2} = json) do
    with true <- json |> Map.keys() |> Enum.sort() == @fields_v2,
         true <- steps?(json["test_prepare"]) and env?(json["env"]),
         do: checked(json),
         else: (_invalid -> {:error, :invalid_plan})
  end

  def decode(%{"v" => 3} = json) do
    with true <- json |> Map.keys() |> Enum.sort() == @fields_v3,
         true <- steps?(json["test_prepare"]) and env?(json["env"]),
         {:ok, services} <- services(json["services"]),
         {:ok, plan} <- checked(json) do
      {:ok, %{plan | services: services}}
    else
      _invalid -> {:error, :invalid_plan}
    end
  end

  def decode(_json), do: {:error, :invalid_plan}

  defp checked(json) do
    with true <- json["framework"] in @frameworks,
         true <- steps?(json["install"]) and steps?(json["prepare"]) and argv?(json["test"]),
         {:ok, report} <- report(json["report"]),
         true <- timeout?(json["install_timeout_s"]) and timeout?(json["test_timeout_s"]),
         true <- Text.plain?(json["policy_version"]),
         {:ok, entries} <- ChangeSet.from_json(json["change_set"]),
         true <- ChangeSet.digest(entries) == json["change_set_digest"],
         {:ok, red} <- red(entries, json["red_paths"]),
         true <- ChangeSet.digest(red) == json["red_digest"] do
      {:ok,
       %__MODULE__{
         framework: json["framework"],
         install: json["install"],
         prepare: json["prepare"],
         test_prepare: json["test_prepare"],
         env: json["env"],
         test: json["test"],
         report: report,
         install_timeout_s: json["install_timeout_s"],
         test_timeout_s: json["test_timeout_s"],
         change_set: entries,
         change_set_digest: json["change_set_digest"],
         red_paths: json["red_paths"],
         red_digest: json["red_digest"],
         policy_version: json["policy_version"]
       }}
    else
      _invalid -> {:error, :invalid_plan}
    end
  end

  @doc "The RED snapshot's entries: the adds `red_paths` names, each exactly once."
  @spec red([ChangeSet.Entry.t()], term()) :: {:ok, [ChangeSet.Entry.t()]} | :error
  def red(entries, [_ | _] = red_paths) do
    red = Enum.filter(entries, &(&1.path in red_paths))

    if length(red) == length(red_paths) and Enum.uniq(red_paths) == red_paths and
         Enum.all?(red, &(&1.op == :add)),
       do: {:ok, red},
       else: :error
  end

  def red(_entries, _red_paths), do: :error

  defp steps?(steps) when is_list(steps) and length(steps) <= @max_steps,
    do: Enum.all?(steps, &argv?/1)

  defp steps?(_steps), do: false

  defp argv?([executable | args] = argv) when length(argv) <= @max_args do
    executable in @executables and
      Enum.all?(argv, &(is_binary(&1) and byte_size(&1) in 1..@max_arg_bytes and argument?(&1))) and
      arguments?(executable, args)
  end

  defp argv?(_argv), do: false

  defp argument?(arg),
    do: Text.plain?(arg) and Path.basename(arg) not in @refused and not inline_code?(arg)

  defp inline_code?("--call"), do: true
  defp inline_code?("--call=" <> _code), do: true
  defp inline_code?("--" <> _long), do: false
  defp inline_code?("-c" <> _code), do: true
  defp inline_code?(_arg), do: false

  defp arguments?("find", args) do
    args
    |> Enum.chunk_every(2, 1)
    |> Enum.all?(fn
      [exec, next] when exec in @find_execs -> next == "cat"
      [exec] when exec in @find_execs -> false
      _other -> true
    end)
  end

  # find has no option clusters, and its -exec family is held to cat above.
  defp arguments?(_executable, args), do: not Enum.any?(args, &(&1 =~ ~r/\A-[A-Za-z]*c/))

  defp report(%{"format" => "exunit_trace", "argv" => nil} = report) when map_size(report) == 2,
    do: {:ok, %{format: "exunit_trace", argv: nil}}

  defp report(%{"format" => format, "argv" => argv} = report)
       when map_size(report) == 2 and format in @formats,
       do: if(argv?(argv), do: {:ok, %{format: format, argv: argv}}, else: :error)

  defp report(_report), do: :error

  defp env?(env) when is_map(env),
    do: Enum.all?(env, fn {key, value} -> key in @env_keys and value == "test" end)

  defp env?(_env), do: false

  # ponytail: port uniqueness is vacuous while @max_services is 1; it is the
  # §4 contract and holds once the cap rises.
  defp services(list) when is_list(list) and length(list) <= @max_services do
    decoded = Enum.map(list, &service/1)
    ports = for {:ok, s} <- decoded, do: s.port

    if Enum.all?(decoded, &match?({:ok, _}, &1)) and Enum.uniq(ports) == ports,
      do: {:ok, Enum.map(decoded, &elem(&1, 1))},
      else: :error
  end

  defp services(_list), do: :error

  defp service(
         %{
           "kind" => kind,
           "major" => major,
           "user" => user,
           "db" => db,
           "port" => port,
           "aliases" => aliases
         } = service
       )
       when map_size(service) == 6 and is_integer(major) and is_integer(port) and
              port in 1024..65_535 and is_list(aliases) and
              length(aliases) <= @max_aliases do
    with {:ok, _entry} <- Sidecars.fetch(kind, major),
         true <- pg_name?(user) and (is_nil(db) or pg_name?(db)),
         true <- Enum.all?(aliases, &(is_binary(&1) and &1 =~ @label)),
         true <- Enum.uniq(aliases) == aliases do
      {:ok, %{kind: kind, major: major, user: user, db: db, port: port, aliases: aliases}}
    else
      _invalid -> :error
    end
  end

  defp service(_service), do: :error

  defp pg_name?(name), do: is_binary(name) and name =~ @pg_name

  defp timeout?(seconds), do: is_integer(seconds) and seconds in 1..@max_timeout_s
end
