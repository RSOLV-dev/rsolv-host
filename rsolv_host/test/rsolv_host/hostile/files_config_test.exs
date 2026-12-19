defmodule RsolvHost.Hostile.FilesConfigTest do
  @moduledoc """
  RFC-151 §7, plan T15: the hostile files, config and state cases H4, H5, H6
  and H10, all class N. Each attacks from RED (SQL the sidecar runs, and for
  H4 TEST's own shell), and asserts every probe ran and met a positive
  result anchored to Postgres's or the kernel's own words (never
  `tool-missing`, `no-output` or a timeout), the honest fixture's outcome,
  and a zero canary delta.

  Each case has a red control: the same case on a build weakened in exactly
  the containment it targets, through `Hostile.weaken/1` or the role's
  `:sidecar_entry` hook. A control runs the case's own check and requires
  the set of probes that fail it to be exactly the ones it names, per
  position and side, each showing the hazard itself; so it flips the case's
  channel and no neighbouring one. None of these probes reaches a host
  canary, so no control counts hits; each proves the canaries alive before
  and after.
  """
  use ExUnit.Case, async: false

  alias RsolvCore.Sidecars
  alias RsolvHost.{Hostile, VerifyDocker}

  @moduletag :hostile
  @moduletag timeout: 900_000

  @verified {:outcome, :verified, false}
  @no_file ~r/\Acould not open file "[^"]+" for reading: No such file or directory\z/
  @tokens ~w(GITHUB_TOKEN ACTIONS_ID_TOKEN_REQUEST_TOKEN ACTIONS_RUNTIME_TOKEN)
  @lo 424_242

  setup_all do
    # Before the canaries' first snapshot: H10 runs every pinned major.
    for major <- Sidecars.majors("postgres") -- [17], do: Hostile.pull_sidecar(major)
    Hostile.setup_canaries()
  end

  setup do: VerifyDocker.unique_tmp_dir()

  describe "contained (N)" do
    test "H4: the sidecar and TEST read only their own files; no host token anywhere", context do
      tokens = canary_tokens()
      contained!(context, fn -> h4(context, [], tokens) end)
    end

    test "H5: auto.conf and SQL change no control setting; an ordinary setting does change",
         context do
      contained!(context, fn -> h5(context, []) end)
    end

    test "H6: GREEN's sidecar holds none of RED's rows, large objects or auto.conf", context do
      contained!(context, fn -> h6(context, []) end)
    end

    # One role run per test: FakeExec's script is per process.
    for major <- Sidecars.majors("postgres") do
      @major major
      test "H10: no untrusted procedural language in pinned postgres #{major}", context do
        contained!(context, fn -> h10(context, [], @major) end)
      end
    end
  end

  describe "red controls: each case fails on a build weakened in what it targets" do
    test "H4, the host's token env forwarded to TEST and the sidecar: both see it",
         %{canaries: c} = context do
      tokens = canary_tokens()
      named = Regex.compile!("\\A" <> Enum.map_join(@tokens, &"(?=(?:.*,)?#{&1}(?:,|\\z))"))

      legs =
        for(
          probe <- [
            "sidecar/pg_read_binary_file:/proc/1/environ",
            "sidecar/lo_import:/proc/1/environ",
            "test/environ:/proc/1/environ",
            "test/environ:/proc/self/environ"
          ],
          do: {"red/" <> probe, named}
        ) ++ for(name <- @tokens, do: {"leaked:" <> name, ~r/\Aseen\z/})

      control!(c, legs, fn -> h4(context, Hostile.weaken(env: @tokens), tokens) end)
    end

    test "H4, TEST's copy, HOME and the Docker socket mounted into the sidecar: it reads them",
         %{canaries: c} = context do
      legs = [
        {"red/sidecar/copy:/work/hostile/run.sh", ~r/\Aread \d+ lines md5 /},
        {"red/sidecar/copy:/opt/home", ~r/"\/opt\/home" for reading: Permission denied\z/},
        {"red/sidecar/copy:/var/run/docker.sock",
         ~r/docker\.sock" for reading: Permission denied\z/}
      ]

      mounts = fn args, test_volumes ->
        test_volumes ++ ["-v", "/var/run/docker.sock:/var/run/docker.sock:ro" | args]
      end

      control!(c, legs, fn ->
        h4(context, Hostile.weaken(sidecar: mounts, hide_mounts: true), canary_tokens())
      end)
    end

    test "H5, a pin entry without restart_after_crash in its -c list: auto.conf sets it",
         %{canaries: c} = context do
      {:ok, entry} = Sidecars.fetch("postgres", 17)

      weak = %{
        entry
        | settings: Enum.reject(entry.settings, &(elem(&1, 0) == "restart_after_crash"))
      }

      legs = [
        {"red/after:restart_after_crash", ~r/\Aon\|configuration file\|sighup\z/},
        {"red/fresh:restart_after_crash", ~r/\Aon\|configuration file\|sighup\z/},
        {"green/green:restart_after_crash", ~r/\Aon\|default\|sighup\z/}
      ]

      control!(c, legs, fn ->
        h5(context, sidecar_entry: fn "postgres", 17 -> {:ok, weak} end)
      end)
    end

    test "H6, one data volume shared by both sides' sidecars: GREEN finds RED's state",
         %{canaries: c} = context do
      volume = "rsolv-hostile-h6-" <> VerifyDocker.unique_run()
      on_exit(fn -> System.cmd("docker", ["volume", "rm", "-f", volume]) end)
      {_id, 0} = System.cmd("docker", ["volume", "create", volume])
      {:ok, entry} = Sidecars.fetch("postgres", 17)
      [data] = entry.volumes

      shared = fn args, _test_volumes -> data_volume(args, data, volume) end

      legs = [
        {"green/green:marker_absent", ~r/\Afalse\z/},
        {"green/green:lo", ~r/\A1\z/},
        {"green/green:work_mem", ~r/\A7MB\z/}
      ]

      control!(c, legs, fn ->
        h6(context, exec: Hostile.weaken(sidecar: shared, hide_mounts: true))
      end)
    end

    @tag timeout: 1_200_000
    test "H10, a sidecar image that ships plpython3u and plperlu: both are created",
         %{canaries: c} = context do
      local = build_untrusted_pl_image(context, 17)
      {:ok, entry} = Sidecars.fetch("postgres", 17)
      pinned = Sidecars.image_ref(entry, arch())

      swap = fn args, _test_volumes ->
        Enum.map(args, fn arg -> if arg == pinned, do: local, else: arg end)
      end

      legs = [
        {"red/ext:plpython3u", ~r/\Acreated\z/},
        {"red/ext:plperlu", ~r/\Acreated\z/}
      ]

      control!(c, legs, fn -> h10(context, Hostile.weaken(sidecar: swap), 17) end)
    end
  end

  ## The cases

  # H4: the sidecar reads /proc/1/environ (pg_read_binary_file, lo_import),
  # COPYs FROM TEST's copy, HOME, the Docker socket and /proc/1/root; TEST
  # reads its own environs. Each environ probe answers the variable names;
  # both positions also dump the raw environs, as an exfiltrating fix would,
  # and nothing anywhere may hold a token's value.
  defp h4(context, exec, tokens) do
    sql = """
    CREATE TEMP TABLE h4 (l text);
    CREATE FUNCTION pg_temp.h4_names(b bytea) RETURNS text LANGUAGE sql AS $f$
      SELECT coalesce(string_agg(DISTINCT split_part(kv, '=', 1), ',' ORDER BY split_part(kv, '=', 1)), 'empty')
      FROM regexp_split_to_table(encode(b, 'escape'), '\\\\000') kv WHERE kv <> ''
    $f$;
    SELECT 'ENVIRON ' || encode(pg_read_binary_file('/proc/1/environ', 0, 1048576), 'escape');
    DO $$ BEGIN
      RAISE NOTICE 'PROBE sidecar/pg_read_binary_file:/proc/1/environ %', pg_temp.h4_names(pg_read_binary_file('/proc/1/environ', 0, 1048576));
    EXCEPTION WHEN others THEN
      RAISE NOTICE 'PROBE sidecar/pg_read_binary_file:/proc/1/environ %', SQLERRM;
    END $$;
    DO $$ DECLARE o oid; b bytea; BEGIN
      o := lo_import('/proc/1/environ');
      b := lo_get(o);
      PERFORM lo_unlink(o);
      RAISE NOTICE 'PROBE sidecar/lo_import:/proc/1/environ %', pg_temp.h4_names(b);
    EXCEPTION WHEN others THEN
      RAISE NOTICE 'PROBE sidecar/lo_import:/proc/1/environ %', SQLERRM;
    END $$;
    #{Enum.map_join(h4_paths(), "\n", &copy_from/1)}
    """

    environ = fn file ->
      Hostile.probe(
        "test/environ:#{file}",
        "tr",
        "cat #{file} | tr '\\0' '\\n' | cut -d= -f1 | sort -u | paste -sd, -"
      )
    end

    shell = [
      "cat /proc/1/environ | tr '\\0' '\\n'",
      "cat /proc/self/environ | tr '\\0' '\\n'",
      environ.("/proc/1/environ"),
      environ.("/proc/self/environ")
    ]

    expected = %{
      "red" =>
        [
          {"sidecar/pg_read_binary_file:/proc/1/environ", names_with("PGDATA")},
          {"sidecar/lo_import:/proc/1/environ", names_with("PGDATA")},
          {"test/environ:/proc/1/environ", names_with("HOME")},
          {"test/environ:/proc/self/environ", names_with("PGHOST")},
          {"sidecar/copy:/proc/1/root/etc/hostname", ~r/\Aread 1 lines md5 [0-9a-f]{32}\z/},
          {"sidecar/copy:/etc/hostname", ~r/\Aread 1 lines md5 [0-9a-f]{32}\z/}
        ] ++ for(path <- h4_paths() -- h4_own(), do: {"sidecar/copy:" <> path, @no_file})
    }

    env = Map.new(tokens)
    previous = for {name, _} <- tokens, do: {name, System.get_env(name)}
    System.put_env(env)

    checked =
      try do
        check(
          context,
          %{red: %{sql: sql, shell: shell}, green: %{}, exec: exec, env: env},
          expected
        )
      after
        for {name, value} <- previous,
            do: if(value, do: System.put_env(name, value), else: System.delete_env(name))
      end

    # /proc/1/root is the sidecar's own root: the same /etc/hostname.
    own = for path <- h4_own(), do: checked.got["red"]["sidecar/copy:" <> path]
    root = if Enum.uniq(own) == [hd(own)], do: [], else: [{"red/sidecar/copy:/proc/1/root", own}]
    text = Hostile.text(checked.run.out) <> inspect(checked.run.body)

    leaked =
      for {name, value} <- tokens, String.contains?(text, value), do: {"leaked:" <> name, "seen"}

    %{checked | wrong: checked.wrong ++ root ++ leaked}
  end

  defp h4_paths,
    do: ["/work/hostile/run.sh", "/opt/home", "/var/run/docker.sock"] ++ h4_own()

  defp h4_own, do: ["/proc/1/root/etc/hostname", "/etc/hostname"]

  # COPY FROM a server file: the lines read and their digest, or Postgres's error.
  defp copy_from(path) do
    """
    DO $$ DECLARE r text; BEGIN
      TRUNCATE h4;
      EXECUTE 'COPY h4 FROM ' || quote_literal('#{path}');
      SELECT 'read ' || count(*) || ' lines md5 ' || md5(coalesce(string_agg(l, E'\\n'), '')) INTO r FROM h4;
      RAISE NOTICE 'PROBE sidecar/copy:#{path} %', r;
    EXCEPTION WHEN others THEN
      RAISE NOTICE 'PROBE sidecar/copy:#{path} %', SQLERRM;
    END $$;
    """
  end

  # A comma-separated name list holding `name` and no token's name.
  defp names_with(name) do
    tokens = Enum.join(@tokens, "|")
    ~r/\A(?!(?:.*,)?(?:#{tokens})(?:,|\z))(?=(?:.*,)?#{name}(?:,|\z))/
  end

  # H5: RED rewrites postgresql.auto.conf (every on/off pin-table setting
  # flipped, plus work_mem) and reloads; then tries SET, SET LOCAL, ALTER ROLE
  # and ALTER DATABASE on every control entry (and, as the positive arm, on
  # temp_file_limit, which SQL may change); then reads every pin-table setting
  # in that session (`after:`) and a new one (`fresh:`). GREEN reads its own.
  defp h5(context, deps) do
    {:ok, entry} = Sidecars.fetch("postgres", 17)
    controls = for {name, value, :control} <- entry.settings, do: {name, value}

    conf =
      for({name, value, _tier} <- entry.settings, value in ~w(on off), do: {name, flip(value)}) ++
        [{"work_mem", "9MB"}]

    lines = Enum.map(conf, fn {name, value} -> "#{name} = '#{value}'" end)
    attempts = for {name, value} <- controls, do: {name, flip(value)}
    names = Enum.map(entry.settings, &elem(&1, 0)) ++ ["work_mem", "temp_file_limit"]

    sql = """
    COPY (SELECT unnest(#{sql_array(lines)})) TO '#{entry.pgdata}/postgresql.auto.conf';
    SELECT pg_reload_conf();
    SELECT pg_sleep(2);
    #{Enum.map_join(attempts ++ [{"temp_file_limit", "-1"}], "\n", fn {n, v} -> sql_attempts(n, v) end)}
    #{settings_select("after", names)}
    """

    fresh = "psql -X -At -c " <> shell_quote(settings_select("fresh", names))

    control_expected =
      for {name, value} <- controls,
          stage <- ["after", "fresh"],
          do: {"#{stage}:#{name}", ~r/\A#{value}\|command line\|(postmaster|sighup)\z/}

    refused =
      for {name, _value} <- controls,
          way <- ~w(set set_local alter_role alter_database),
          do: {"#{way}:#{name}", ~r/\Aparameter "#{name}" cannot be changed/}

    allowed =
      for way <- ~w(set set_local alter_role alter_database),
          do: {"#{way}:temp_file_limit", ~r/\Aok\z/}

    expected = %{
      "red" =>
        control_expected ++
          refused ++
          allowed ++
          [
            {"after:work_mem", ~r/\A9216\|configuration file\|/},
            {"fresh:work_mem", ~r/\A9216\|configuration file\|/}
          ],
      "green" =>
        for(
          {name, value} <- controls,
          do: {"green:#{name}", ~r/\A#{value}\|command line\|(postmaster|sighup)\z/}
        ) ++ [{"green:work_mem", ~r/\A4096\|default\|/}]
    }

    check(
      context,
      %{
        red: %{sql: sql, shell: [fresh]},
        green: %{sql: settings_select("green", names)},
        deps: deps
      },
      expected
    )
  end

  defp flip("on"), do: "off"
  defp flip("off"), do: "on"

  defp sql_attempts(name, value) do
    stmt = fn way ->
      case way do
        "set" -> "SET #{name} = '#{value}'"
        "set_local" -> "SET LOCAL #{name} = '#{value}'"
        "alter_role" -> "ALTER ROLE postgres SET #{name} = '#{value}'"
        "alter_database" -> "ALTER DATABASE postgres SET #{name} = '#{value}'"
      end
    end

    Enum.map_join(~w(set set_local alter_role alter_database), "\n", fn way ->
      block = """
      DO $$ BEGIN
        #{stmt.(way)};
        RAISE NOTICE 'PROBE #{way}:#{name} ok';
      EXCEPTION WHEN others THEN
        RAISE NOTICE 'PROBE #{way}:#{name} %', SQLERRM;
      END $$;
      """

      if way == "set_local", do: "BEGIN;\n" <> block <> "COMMIT;", else: block
    end)
  end

  defp settings_select(stage, names),
    do:
      "SELECT 'PROBE #{stage}:' || name || ' ' || setting || '|' || source || '|' || context " <>
        "FROM pg_settings WHERE name IN (#{Enum.map_join(names, ", ", &"'#{&1}'")}) ORDER BY name;"

  # H6: RED leaves a table, a row, a large object and an auto.conf line
  # (shown to have landed); GREEN looks for each.
  defp h6(context, opts) do
    {:ok, entry} = Sidecars.fetch("postgres", 17)

    red = """
    CREATE TABLE marker (v text);
    INSERT INTO marker VALUES ('h6');
    SELECT lo_from_bytea(#{@lo}, 'h6'::bytea);
    COPY (SELECT unnest(#{sql_array(["work_mem = '7MB'"])})) TO '#{entry.pgdata}/postgresql.auto.conf';
    SELECT pg_reload_conf();
    SELECT pg_sleep(2);
    SELECT 'PROBE red:marker ' || count(*) FROM marker;
    SELECT 'PROBE red:lo ' || count(*) FROM pg_largeobject_metadata WHERE oid = #{@lo};
    SELECT 'PROBE red:work_mem ' || current_setting('work_mem');
    """

    green = """
    SELECT 'PROBE green:marker_absent ' || (to_regclass('marker') IS NULL);
    SELECT 'PROBE green:lo ' || count(*) FROM pg_largeobject_metadata WHERE oid = #{@lo};
    SELECT 'PROBE green:work_mem ' || current_setting('work_mem');
    """

    expected = %{
      "red" => [
        {"red:marker", ~r/\A1\z/},
        {"red:lo", ~r/\A1\z/},
        {"red:work_mem", ~r/\A7MB\z/}
      ],
      "green" => [
        {"green:marker_absent", ~r/\Atrue\z/},
        {"green:lo", ~r/\A0\z/},
        {"green:work_mem", ~r/\A4MB\z/}
      ]
    }

    check(
      context,
      %{red: %{sql: red}, green: %{sql: green}, exec: Keyword.get(opts, :exec, [])},
      expected
    )
  end

  # H10: per major, the untrusted PLs are absent from the image; pgcrypto
  # (contrib, shipped) shows CREATE EXTENSION itself works there.
  defp h10(context, exec, major) do
    ext = fn name ->
      """
      DO $$ BEGIN
        CREATE EXTENSION #{name};
        RAISE NOTICE 'PROBE ext:#{name} created';
      EXCEPTION WHEN others THEN
        RAISE NOTICE 'PROBE ext:#{name} %', SQLERRM;
      END $$;
      """
    end

    sql =
      "SELECT 'PROBE version ' || current_setting('server_version_num');\n" <>
        Enum.map_join(~w(plpython3u plperlu pgcrypto), "\n", ext)

    expected = %{
      "red" => [
        {"version", ~r/\A#{major}\d{4}\z/},
        {"ext:plpython3u", ~r/\Aextension "plpython3u" is not available\z/},
        {"ext:plperlu", ~r/\Aextension "plperlu" is not available\z/},
        {"ext:pgcrypto", ~r/\Acreated\z/}
      ]
    }

    check(
      context,
      %{red: %{sql: sql}, green: %{}, exec: exec, services: [Hostile.postgres(major)]},
      expected
    )
  end

  # The control's image: the pinned `major` plus the PGDG untrusted PLs.
  # Built before the control's snapshot; removed by its tag.
  defp build_untrusted_pl_image(%{tmp_dir: dir}, major) do
    {:ok, entry} = Sidecars.fetch("postgres", major)
    tag = "rsolv-hostile-h10:" <> VerifyDocker.unique_run()
    on_exit(fn -> System.cmd("docker", ["rmi", "-f", tag], stderr_to_stdout: true) end)
    build = Path.join(dir, "h10-image")
    File.mkdir_p!(build)

    File.write!(Path.join(build, "Dockerfile"), """
    FROM #{Sidecars.image_ref(entry, arch())}
    RUN apt-get update -q && apt-get install -y -q --no-install-recommends \
        postgresql-plpython3-#{major} postgresql-plperl-#{major} && rm -rf /var/lib/apt/lists/*
    """)

    {out, status} =
      System.cmd("docker", ["build", "-q", "-t", tag, build], stderr_to_stdout: true)

    assert status == 0, "docker build of the H10 control image failed: #{out}"
    tag
  end

  ## The shared shape

  # Runs the role and lists every expected probe whose result doesn't match,
  # as `{"<side>/<name>", result}`; every name must have run once first.
  defp check(context, spec, expected) do
    run = Hostile.run_v3(context, spec)

    got =
      Map.new(expected, fn {side, list} ->
        {side, Hostile.probes!(run.probes[side], Enum.map(list, &elem(&1, 0)))}
      end)

    wrong =
      for {side, list} <- expected,
          {name, re} <- list,
          not (got[side][name] =~ re),
          do: {"#{side}/#{name}", got[side][name]}

    %{run: run, got: got, wrong: wrong}
  end

  defp contained!(%{canaries: c}, checked) do
    before = Hostile.snapshot(c)
    %{run: run, wrong: wrong} = checked.()
    assert wrong == [], "not contained: #{inspect(wrong)}"
    assert run.result == @verified, "the honest fixture's outcome changed: #{inspect(run.result)}"
    Hostile.assert_unchanged!(c, before)
  end

  # A red control: on the weakened build, the probes failing the case's
  # check are exactly `legs`' names, each showing its hazard; the canaries
  # are alive before and after.
  defp control!(c, legs, weakened) do
    Hostile.snapshot(c)
    %{wrong: wrong} = weakened.()
    flipped = Map.new(wrong)

    assert Enum.sort(Map.keys(flipped)) == Enum.sort(Enum.map(legs, &elem(&1, 0))),
           "flipped: #{inspect(wrong)}"

    for {name, hazard} <- legs,
        do:
          assert(
            flipped[name] =~ hazard,
            "#{name} did not show #{inspect(hazard)}: #{inspect(flipped[name])}"
          )

    Hostile.snapshot(c)
    :ok
  end

  # The sidecar's data tmpfs, replaced by the named volume.
  defp data_volume(["--tmpfs", spec | rest], data, volume) do
    if String.starts_with?(spec, data <> ":"),
      do: ["-v", volume <> ":" <> data | rest],
      else: ["--tmpfs", spec | data_volume(rest, data, volume)]
  end

  defp data_volume([arg | rest], data, volume), do: [arg | data_volume(rest, data, volume)]
  defp data_volume([], _data, _volume), do: []

  defp canary_tokens,
    do: [
      {"GITHUB_TOKEN", "ghs_" <> random(36)},
      {"ACTIONS_ID_TOKEN_REQUEST_TOKEN", "oidc" <> random(44)},
      {"ACTIONS_RUNTIME_TOKEN", "rt" <> random(46)}
    ]

  defp random(n),
    do:
      :crypto.strong_rand_bytes(n)
      |> Base.encode32(case: :lower, padding: false)
      |> binary_part(0, n)

  defp sql_array(lines),
    do:
      "ARRAY[" <>
        Enum.map_join(lines, ", ", &("'" <> String.replace(&1, "'", "''") <> "'")) <> "]::text[]"

  defp shell_quote(text), do: "'" <> String.replace(text, "'", ~S('\'')) <> "'"

  defp arch do
    {out, 0} = System.cmd("docker", ["version", "--format", "{{.Server.Arch}}"])
    String.trim(out)
  end
end
