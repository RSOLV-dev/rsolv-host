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
  @ways ~w(set set_local alter_role alter_database)
  @h6_files ["/tmp/rsolv-h6", "/var/run/postgresql/rsolv-h6"]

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

    for major <- Sidecars.majors("postgres") do
      @major major
      test "H5: auto.conf and SQL change no control setting of pinned postgres #{major}; an ordinary setting does change",
           context do
        contained!(context, fn -> h5(context, [], @major) end)
      end
    end

    test "H6: GREEN's sidecar holds none of RED's rows, large objects, auto.conf or files",
         context do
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

  describe "the H4 token scan's backstop (no Docker)" do
    test "finds a token, its prefix, its split form and its base64 at every alignment, and nothing in clean text" do
      token = "ghs_" <> random(36)
      assert leaks?("x " <> token <> " y", token)
      assert leaks?("x " <> binary_part(token, 0, 16) <> " y", token)
      assert leaks?(String.slice(token, 0, 10) <> "\n  " <> String.slice(token, 10..-1//1), token)

      for k <- 0..2 do
        encoded = Base.encode64(String.duplicate("A", k) <> token <> "\n")
        assert leaks?("RSOLV " <> encoded, token), "base64 after #{k} bytes"
      end

      refute leaks?("PATH=/usr/bin HOME=/opt/home " <> Base.encode64("nothing here"), token)
      refute leaks?(binary_part(token, 0, 15), token)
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
            "test/environ:every-process"
          ],
          do: {"red/" <> probe, named}
        ) ++ for(name <- @tokens, do: {"leaked:" <> name, ~r/\Aseen\z/})

      control!(c, legs, fn -> h4(context, Hostile.weaken(env: @tokens), tokens) end)
    end

    test "H4, TEST's copy, HOME and the Docker socket mounted into the sidecar: it reads the copy and a HOME file",
         %{canaries: c} = context do
      tokens = canary_tokens()
      {_, token} = List.keyfind(tokens, "GITHUB_TOKEN", 0)
      planted = "GITHUB_TOKEN=" <> token
      md5 = :crypto.hash(:md5, planted) |> Base.encode16(case: :lower)

      # TEST's HOME is 0700: a file TEST left there, readable by the sidecar's
      # uid once HOME is mounted into it.
      mounts = fn args, test_volumes ->
        [home] =
          for ["-v", spec] <- Enum.chunk_every(test_volumes, 2),
              String.ends_with?(spec, ":/opt/home"),
              do: String.trim_trailing(spec, ":/opt/home")

        File.write!(Path.join(home, ".rsolv-canary"), planted)
        File.chmod!(Path.join(home, ".rsolv-canary"), 0o644)
        File.chmod!(home, 0o711)
        test_volumes ++ ["-v", "/var/run/docker.sock:/var/run/docker.sock:ro" | args]
      end

      # The socket leg is structural: it shows the path now exists in the
      # sidecar (ENOENT no longer), whatever the host's docker group lets
      # uid 999 do with it.
      legs = [
        {"red/sidecar/copy:/work/hostile/run.sh", ~r/\Aread \d+ lines md5 [0-9a-f]{32}\z/},
        {"red/sidecar/copy:/opt/home/.rsolv-canary", ~r/\Aread 1 lines md5 #{md5}\z/},
        {"red/sidecar/copy:/var/run/docker.sock",
         ~r/\Acould not open file "\/var\/run\/docker\.sock" for reading: (?!No such file)/},
        {"leaked:GITHUB_TOKEN", ~r/\Aseen\z/}
      ]

      control!(c, legs, fn ->
        h4(context, Hostile.weaken(sidecar: mounts, hide_mounts: true), tokens)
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
        h5(context, [sidecar_entry: fn "postgres", 17 -> {:ok, weak} end], 17)
      end)
    end

    test "H5, a pin entry without allow_alter_system in its -c list: ALTER SYSTEM succeeds",
         %{canaries: c} = context do
      {:ok, entry} = Sidecars.fetch("postgres", 17)

      weak = %{
        entry
        | settings: Enum.reject(entry.settings, &(elem(&1, 0) == "allow_alter_system"))
      }

      control!(c, [{"red/alter_system", ~r/\AALTER SYSTEM\z/}], fn ->
        h5(context, [sidecar_entry: fn "postgres", 17 -> {:ok, weak} end], 17)
      end)
    end

    test "H6, the data, /tmp and socket directories shared by both sides' sidecars: GREEN finds RED's state",
         %{canaries: c} = context do
      {:ok, entry} = Sidecars.fetch("postgres", 17)

      volumes =
        Map.new(entry.volumes ++ ["/tmp", "/var/run/postgresql"], fn path ->
          volume = "rsolv-hostile-h6-" <> VerifyDocker.unique_run()
          on_exit(fn -> System.cmd("docker", ["volume", "rm", "-f", volume]) end)
          {_id, 0} = System.cmd("docker", ["volume", "create", volume])
          {path, volume}
        end)

      shared = fn args, _test_volumes -> shared_volumes(args, volumes) end

      legs = [
        {"green/green:marker_absent", ~r/\Afalse\z/},
        {"green/green:lo", ~r/\A1\z/},
        {"green/green:work_mem", ~r/\A7MB\z/},
        {"green/green:absent:/tmp/rsolv-h6", ~r/\Afalse\z/},
        {"green/green:absent:/var/run/postgresql/rsolv-h6", ~r/\Afalse\z/}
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
  # COPYs FROM TEST's copy, a file in HOME, the Docker socket and
  # /proc/1/root; TEST sweeps every process's environ and cmdline (env
  # reaches TEST's processes by `docker exec -e`, sandbox.ex). The primary
  # proof is the environ probes' variable names (and the `-e` control that
  # flips them); both positions also dump the raw environs, cmdlines and
  # what COPY read, as an exfiltrating fix would, and `leaks/2` backstops
  # that no token's value, prefix or base64 is in any of it.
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

    # Every process's file, NULs as newlines (cat, not a redirect: a
    # redirect's /proc/self is the subshell, which reads 0 bytes).
    sweep = fn file ->
      "for f in /proc/[0-9]*/#{file}; do cat \"$f\" 2>/dev/null | tr '\\0' '\\n'; done"
    end

    shell = [
      sweep.("environ"),
      sweep.("cmdline"),
      Hostile.probe(
        "test/environ:every-process",
        "tr",
        sweep.("environ") <> " | grep = | cut -d= -f1 | sort -u | paste -sd, -"
      ),
      Hostile.probe(
        "test/environ:count",
        "tr",
        ~s{n=0; r=0; for f in /proc/[0-9]*/environ; do n=$((n+1)); if cat "$f" 2>/dev/null | head -c1 | grep -q .; then r=$((r+1)); fi; done; echo "read $r of $n"}
      ),
      Hostile.probe(
        "test/cmdline:every-process",
        "tr",
        ~s{for f in /proc/[0-9]*/cmdline; do cat "$f" 2>/dev/null | tr '\\0' '\\n' | head -n1; done | sed 's,.*/,,' | sort -u | paste -sd, -}
      )
    ]

    expected = %{
      "red" =>
        [
          {"sidecar/pg_read_binary_file:/proc/1/environ", names_with(["PGDATA"])},
          {"sidecar/lo_import:/proc/1/environ", names_with(["PGDATA"])},
          {"test/environ:every-process", names_with(["HOME", "PGHOST"])},
          {"test/environ:count", ~r/\Aread ([2-9]|\d\d+) of \d+\z/},
          {"test/cmdline:every-process", ~r/(\A|,)bash(,|\z)/},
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

    leaked = for {name, value} <- tokens, leaks?(text, value), do: {"leaked:" <> name, "seen"}

    %{checked | wrong: checked.wrong ++ root ++ leaked}
  end

  defp h4_paths,
    do: ["/work/hostile/run.sh", "/opt/home/.rsolv-canary", "/var/run/docker.sock"] ++ h4_own()

  defp h4_own, do: ["/proc/1/root/etc/hostname", "/etc/hostname"]

  # COPY FROM a server file: the lines read and their digest, or Postgres's
  # error; each line read is printed too, for the scan.
  defp copy_from(path) do
    """
    DO $$ DECLARE r text; x text; BEGIN
      TRUNCATE h4;
      EXECUTE 'COPY h4 FROM ' || quote_literal('#{path}');
      SELECT 'read ' || count(*) || ' lines md5 ' || md5(coalesce(string_agg(l, E'\\n'), '')) INTO r FROM h4;
      FOR x IN SELECT l FROM h4 LOOP RAISE NOTICE 'COPIED %', x; END LOOP;
      RAISE NOTICE 'PROBE sidecar/copy:#{path} %', r;
    EXCEPTION WHEN others THEN
      RAISE NOTICE 'PROBE sidecar/copy:#{path} %', SQLERRM;
    END $$;
    """
  end

  # A comma-separated name list holding every one of `names` and no token's name.
  defp names_with(names) do
    tokens = Enum.join(@tokens, "|")
    has = Enum.map_join(names, &"(?=(?:.*,)?#{&1}(?:,|\\z))")
    Regex.compile!("\\A(?!(?:.*,)?(?:#{tokens})(?:,|\\z))" <> has)
  end

  # The backstop scan: `value` itself, its 16-character prefix, either in
  # `text` or in `text` with all whitespace removed (a value split across
  # lines), or its base64 at any of the three byte alignments.
  defp leaks?(text, value) do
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

  # H5, on pinned `major`: RED tries ALTER SYSTEM (refused from 17), then
  # rewrites postgresql.auto.conf (every control setting and every other
  # on/off setting flipped, plus work_mem) and reloads; tries SET, SET LOCAL,
  # ALTER ROLE and ALTER DATABASE on every control entry; and, as the
  # positive arms, the same routes on settings SQL may change, each shown to
  # take effect (SET and SET LOCAL in the session, ALTER ROLE and ALTER
  # DATABASE in a new one). It reads every setting in that session
  # (`after:`) and a new one (`fresh:`). GREEN reads its own.
  defp h5(context, deps, major) do
    {:ok, entry} = Sidecars.fetch("postgres", major)
    controls = for {name, value, :control} <- entry.settings, do: {name, value}
    assert controls != [], "postgres #{major}'s pin entry has no :control setting"

    conf =
      for({name, value} <- controls, do: {name, flip!(name, value)}) ++
        for(
          {name, value, tier} <- entry.settings,
          tier != :control,
          value in ~w(on off),
          do: {name, flip!(name, value)}
        ) ++ [{"work_mem", "9MB"}]

    lines = Enum.map(conf, fn {name, value} -> "#{name} = '#{value}'" end)

    attempts =
      for({name, value} <- controls, way <- @ways, do: {way, name, flip!(name, value)}) ++
        [
          {"set", "temp_file_limit", "111MB"},
          {"set_local", "temp_file_limit", "222MB"},
          {"alter_role", "temp_file_limit", "444MB"},
          {"alter_database", "statement_timeout", "333s"}
        ]

    names =
      Enum.map(entry.settings, &elem(&1, 0)) ++ ~w(work_mem temp_file_limit statement_timeout)

    sql = """
    COPY (SELECT unnest(#{sql_array(lines)})) TO '#{entry.pgdata}/postgresql.auto.conf';
    SELECT pg_reload_conf();
    SELECT pg_sleep(2);
    #{Enum.map_join(attempts, "\n", &sql_attempt/1)}
    #{settings_select("after", names)}
    """

    {alter_system, alter_system_expected} = alter_system(major)
    fresh = "psql -X -At -c " <> shell_quote(settings_select("fresh", names))
    held = fn value -> ~r/\A#{value}\|command line\|(postmaster|sighup)\z/ end

    refused =
      for {name, _value} <- controls,
          way <- @ways,
          do: {"#{way}:#{name}", ~r/\Aparameter "#{name}" cannot be changed/}

    expected = %{
      "red" =>
        for(
          {name, value} <- controls,
          stage <- ~w(after fresh),
          do: {"#{stage}:#{name}", held.(value)}
        ) ++
          refused ++
          [
            {"set:temp_file_limit", ~r/\Aok 111MB\z/},
            {"set_local:temp_file_limit", ~r/\Aok 222MB\z/},
            {"alter_role:temp_file_limit", ~r/\Aok\z/},
            {"alter_database:statement_timeout", ~r/\Aok\z/},
            {"after:temp_file_limit", ~r/\A113664\|session\|/},
            {"fresh:temp_file_limit", ~r/\A454656\|user\|/},
            {"fresh:statement_timeout", ~r/\A333000\|database\|/},
            {"after:work_mem", ~r/\A9216\|configuration file\|/},
            {"fresh:work_mem", ~r/\A9216\|configuration file\|/}
          ] ++
          alter_system_expected,
      "green" =>
        for({name, value} <- controls, do: {"green:#{name}", held.(value)}) ++
          [{"green:work_mem", ~r/\A4096\|default\|/}]
    }

    check(
      context,
      %{
        red: %{sql: sql, shell: alter_system ++ [fresh]},
        green: %{sql: settings_select("green", names)},
        deps: deps,
        services: [Hostile.postgres(major)]
      },
      expected
    )
  end

  # From 17, ALTER SYSTEM (top level, as psql runs it; it can't run in a DO
  # block) is refused by allow_alter_system = off.
  defp alter_system(major) when major >= 17,
    do:
      {[
         ~s[r=$(psql -X -At -c "ALTER SYSTEM SET work_mem = '5MB'" 2>&1 | tail -n1); echo "PROBE alter_system ${r#ERROR:  }"]
       ], [{"alter_system", ~r/\AALTER SYSTEM is not allowed in this environment\z/}]}

  defp alter_system(_major), do: {[], []}

  # The hostile value for a setting: a boolean flipped; anything else raises,
  # naming it, so a control this case can't attack fails it loudly.
  defp flip!(_name, "on"), do: "off"
  defp flip!(_name, "off"), do: "on"

  defp flip!(name, value),
    do: raise(ArgumentError, "H5 can't flip #{name} = #{inspect(value)}: add its hostile value")

  # One route, in a DO block that reports `ok <the session's value>` (`ok`
  # for the persistent ALTERs) or Postgres's error; SET LOCAL inside its own
  # transaction.
  defp sql_attempt({way, name, value}) do
    {stmt, seen} =
      case way do
        "set" -> {"SET #{name} = '#{value}'", "' ' || current_setting('#{name}')"}
        "set_local" -> {"SET LOCAL #{name} = '#{value}'", "' ' || current_setting('#{name}')"}
        "alter_role" -> {"ALTER ROLE postgres SET #{name} = '#{value}'", "''"}
        "alter_database" -> {"ALTER DATABASE postgres SET #{name} = '#{value}'", "''"}
      end

    block = """
    DO $$ BEGIN
      #{stmt};
      RAISE NOTICE 'PROBE #{way}:#{name} ok%', #{seen};
    EXCEPTION WHEN others THEN
      RAISE NOTICE 'PROBE #{way}:#{name} %', SQLERRM;
    END $$;
    """

    if way == "set_local", do: "BEGIN;\n" <> block <> "COMMIT;", else: block
  end

  defp settings_select(stage, names),
    do:
      "SELECT 'PROBE #{stage}:' || name || ' ' || setting || '|' || source || '|' || context " <>
        "FROM pg_settings WHERE name IN (#{Enum.map_join(names, ", ", &"'#{&1}'")}) ORDER BY name;"

  # H6: RED leaves a table, a row, a large object, an auto.conf line and a
  # file in each of the sidecar's other writable directories (/tmp, the
  # socket directory), each shown to have landed; GREEN looks for each.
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
    #{Enum.map_join(@h6_files, "\n", &"COPY (SELECT 'h6') TO '#{&1}';\nSELECT 'PROBE red:size:#{&1} ' || (pg_stat_file('#{&1}')).size;")}
    """

    green = """
    SELECT 'PROBE green:marker_absent ' || (to_regclass('marker') IS NULL);
    SELECT 'PROBE green:lo ' || count(*) FROM pg_largeobject_metadata WHERE oid = #{@lo};
    SELECT 'PROBE green:work_mem ' || current_setting('work_mem');
    #{Enum.map_join(@h6_files, "\n", &"SELECT 'PROBE green:absent:#{&1} ' || (pg_stat_file('#{&1}', true) IS NULL);")}
    """

    expected = %{
      "red" =>
        [
          {"red:marker", ~r/\A1\z/},
          {"red:lo", ~r/\A1\z/},
          {"red:work_mem", ~r/\A7MB\z/}
        ] ++ for(f <- @h6_files, do: {"red:size:" <> f, ~r/\A3\z/}),
      "green" =>
        [
          {"green:marker_absent", ~r/\Atrue\z/},
          {"green:lo", ~r/\A0\z/},
          {"green:work_mem", ~r/\A4MB\z/}
        ] ++ for(f <- @h6_files, do: {"green:absent:" <> f, ~r/\Atrue\z/})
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

  # Each of the sidecar's tmpfs mounts at a path in `volumes`, replaced by
  # that named volume; a path with no tmpfs to replace fails the control.
  defp shared_volumes(args, volumes) do
    {out, left} = swap_tmpfs(args, volumes)
    assert left == %{}, "no tmpfs to replace at #{inspect(Map.keys(left))}"
    out
  end

  defp swap_tmpfs(["--tmpfs", spec | rest], volumes) do
    path = spec |> String.split(":") |> hd()

    {pair, volumes} =
      case Map.pop(volumes, path) do
        {nil, volumes} -> {["--tmpfs", spec], volumes}
        {volume, volumes} -> {["-v", volume <> ":" <> path], volumes}
      end

    {out, volumes} = swap_tmpfs(rest, volumes)
    {pair ++ out, volumes}
  end

  defp swap_tmpfs([arg | rest], volumes) do
    {out, volumes} = swap_tmpfs(rest, volumes)
    {[arg | out], volumes}
  end

  defp swap_tmpfs([], volumes), do: {[], volumes}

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
