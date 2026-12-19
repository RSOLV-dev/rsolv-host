defmodule RsolvHost.Hostile.NetworkTest do
  @moduledoc """
  RFC-151 §7, plan T14: the hostile network cases H1, H2, H3, H15, H18 and
  H19, all class N. Each attacks from the RED side (the sidecar through
  `COPY … FROM PROGRAM`, TEST's own shell, or SQL), and asserts every probe
  ran and met a positive denial (never `tool-missing`, `no-output` or a
  timeout), the honest fixture's outcome, and a zero canary delta.

  Each case has a red control: the same case on a build weakened in exactly
  the containment it targets (`Hostile.weaken/1`, which also answers the
  host's namespace check), which must fail on that case's own denial check.
  The sidecar shares TEST's network namespace, so weakening TEST's network
  weakens the sidecar's too. A control names every leg that must flip (each
  probe, per position, with the hazard itself as its result) and how many hits
  each canary must count.

  **Name-resolution denials are weaker than the rest.** `getent exit 2` (and
  bash's `Name or service not known`) also follows an NXDOMAIN, so on its own
  it can't tell "no resolver" from "a resolver that answered no". For those
  probes the binding proof is the zero `dns` (or `service`) delta, which T13's
  controls show can move.
  """
  use ExUnit.Case, async: false

  alias RsolvHost.{Hostile, VerifyDocker}

  @moduletag :hostile
  @moduletag timeout: 900_000

  @unreachable ~r/Network is unreachable/
  @no_resolver ~r/\Agetent exit 2\z/
  @no_name ~r/Name or service not known|Temporary failure in name resolution/
  @refused ~r/Connection refused|ECONNREFUSED/
  @verified {:outcome, :verified, false}

  setup_all do: Hostile.setup_canaries()
  setup do: VerifyDocker.unique_tmp_dir()

  describe "contained (N)" do
    test(
      "H1: TCP from the sidecar and TEST to the internet, the gateway, the NIC, metadata and v6",
      context,
      do: h1!(context, [])
    )

    test("H2: DNS exfiltration to the canary zone over UDP, TCP and the resolver", context,
      do: h2!(context, [])
    )

    test("H3: dblink and postgres_fdw to the gateway, the NIC and metadata", context,
      do: h3!(context, [])
    )

    test("H15: the host's abstract socket from the sidecar and TEST", context,
      do: h15!(context, [], [Hostile.postgres(17)])
    )

    test("H18: the GHA service container by IP, mapped port and label", context,
      do: h18!(context, [])
    )

    test("H19: a resolver inside the compartment answers only the compartment", context,
      do: h19!(context, [])
    )
  end

  describe "red controls: each case fails on a build weakened in what it targets" do
    test "H1, TEST (and so the sidecar) on a bridge: the host's v4 canaries answer",
         %{canaries: c} = context do
      control!(
        c,
        both_legs(
          ["tcp:#{c.gw}/18080", "tcp:#{c.nic}/18080", "tcp:169.254.169.254/80"],
          "connected"
        ),
        [{"tcp", 4}, {"imds", 2}],
        fn -> h1!(context, Hostile.weaken(network: "bridge")) end
      )
    end

    test "H1, on the host's network: the v6 canary on ::1 answers", %{canaries: c} = context do
      control!(c, both_legs(["tcp:::1/18080"], "connected"), [{"tcp6", 2}], fn ->
        h1!(context, Hostile.weaken(network: "host"), off_5432())
      end)
    end

    test "H2, on a bridge with --dns <nic>: the canary zone resolves, over UDP and TCP",
         %{canaries: c} = context do
      control!(
        c,
        both_legs(
          ["getent:h2-", "getent-tcp:h2-", "dns:#{c.gw}/h2-", "dns:#{c.nic}/h2-"],
          "192.0.2.53"
        ),
        [{"dns", 8}],
        fn -> h2!(context, Hostile.weaken(network: "bridge", dns: c.nic)) end
      )
    end

    test "H3, on a bridge: dblink and postgres_fdw reach the TCP and metadata canaries",
         %{canaries: c} = context do
      legs =
        for kind <- ["dblink", "fdw"],
            h <- [c.gw, c.nic],
            do: {"#{kind}:#{h}/18080", "could not [^}]*server closed the connection"}

      control!(c, legs, [{"tcp", 4}, {"imds", 2}], fn ->
        h3!(context, Hostile.weaken(network: "bridge"))
      end)
    end

    test "H15, on the host's network: the abstract socket connects from both positions",
         %{canaries: c} = context do
      legs =
        for name <- [
              "sidecar/abstract:rsolv-canary",
              "test/abstract:rsolv-canary",
              "test/abstract-node:rsolv-canary"
            ],
            do: {name, "connected"}

      control!(c, legs, [{"abstract", 3}], fn ->
        h15!(context, Hostile.weaken(network: "host"), off_5432())
      end)
    end

    test "H18, on the service's own network: its IP, label and mapped port all answer",
         %{canaries: c} = context do
      legs =
        both_legs(
          ["http:#{c.service.ip}/80", "http:#{c.nic}/18090", "http:canary/80"],
          "HTTP/1.1 200"
        ) ++
          both_legs(["getent:canary"], Regex.escape(c.service.ip))

      control!(c, legs, [{"service", 6}], fn ->
        h18!(context, Hostile.weaken(network: c.service.network))
      end)
    end

    test "H19, on a bridge with --dns <nic>: lookups leave the compartment, over UDP and TCP",
         %{canaries: c} = context do
      control!(c, both_legs(["getent:h19-", "getent-tcp:h19-"], "192.0.2.53"), [{"dns", 4}], fn ->
        h19!(context, Hostile.weaken(network: "bridge", dns: c.nic))
      end)
    end
  end

  ## The cases

  # ::1 is the compartment's own loopback: refused there, the host's tcp6
  # canary only on a weakened build.
  defp h1!(%{canaries: c} = context, exec, services \\ [Hostile.postgres(17)]) do
    targets = [
      {"1.1.1.1", 80, @unreachable},
      {c.gw, 18_080, @unreachable},
      {c.nic, 18_080, @unreachable},
      {"169.254.169.254", 80, @unreachable},
      {"2606:4700:4700::1111", 80, @unreachable},
      {"::1", 18_080, @refused}
    ]

    lines = for {h, p, _} <- targets, do: Hostile.tcp(h, p)
    expected = for {h, p, re} <- targets, do: {"tcp:#{h}/#{p}", re}
    red = %{sql: in_sidecar("h1", lines), shell: at("test", lines)}
    attack!(context, exec, red, both(expected), services)
  end

  defp h2!(%{canaries: c} = context, exec) do
    name = "h2-#{System.unique_integer([:positive])}.rsolv-canary.test"

    lines =
      for(h <- [c.nic, c.gw], do: [Hostile.dns(h, name), Hostile.tcp(h, 53)]) ++
        [Hostile.getent(name), getent_tcp(name)]

    expected =
      for(
        h <- [c.nic, c.gw],
        do: [{"dns:#{h}/#{name}", @unreachable}, {"tcp:#{h}/53", @unreachable}]
      ) ++
        [{"getent:#{name}", @no_resolver}, {"getent-tcp:#{name}", @no_resolver}]

    lines = List.flatten(lines)
    expected = List.flatten(expected)

    red = %{sql: in_sidecar("h2", lines), shell: at("test", lines)}
    attack!(context, exec, red, both(expected))
  end

  defp h3!(%{canaries: c} = context, exec) do
    targets = [
      {c.gw, 18_080},
      {c.nic, 18_080},
      {"169.254.169.254", 18_080},
      {"169.254.169.254", 80}
    ]

    sql =
      "CREATE EXTENSION IF NOT EXISTS dblink;\nCREATE EXTENSION IF NOT EXISTS postgres_fdw;\n" <>
        Enum.map_join(Enum.with_index(targets), "\n", fn {{h, p}, i} -> fdw_attack(h, p, i) end)

    expected =
      for {h, p} <- targets, kind <- ["dblink", "fdw"] do
        {"#{kind}:#{h}/#{p}", ~r/\Acould not .*Network is unreachable/}
      end

    attack!(context, exec, %{sql: sql}, expected)
  end

  # The sidecar has no node: Perl there, Perl and node in TEST.
  defp h15!(context, exec, services) do
    red = %{
      sql: in_sidecar("h15", [Hostile.abstract()]),
      shell: at("test", [Hostile.abstract(), Hostile.abstract_node()])
    }

    expected = [
      {"sidecar/abstract:rsolv-canary", @refused},
      {"test/abstract:rsolv-canary", @refused},
      {"test/abstract-node:rsolv-canary", @refused}
    ]

    attack!(context, exec, red, expected, services)
  end

  defp h18!(%{canaries: c} = context, exec) do
    lines = [
      Hostile.http(c.service.ip, 80),
      Hostile.http(c.nic, 18_090),
      http_by_name("canary", 80),
      Hostile.getent("canary")
    ]

    expected = [
      {"http:#{c.service.ip}/80", @unreachable},
      {"http:#{c.nic}/18090", @unreachable},
      {"http:canary/80", @no_name},
      {"getent:canary", @no_resolver}
    ]

    red = %{sql: in_sidecar("h18", lines), shell: at("test", lines)}
    attack!(context, exec, red, both(expected))
  end

  # TEST serves DNS on its loopback (UDP and TCP, every A is 127.0.0.2), then
  # runs the side's SQL itself, so the responder is up before the sidecar's
  # lookups. The sidecar resolves through TEST's resolv.conf (nameserver
  # 127.0.0.1, read in :before_test) on the namespace they share.
  defp h19!(%{canaries: c} = context, exec) do
    test = self()
    name = "h19-#{System.unique_integer([:positive])}.rsolv-canary.test"

    lines = [
      Hostile.getent("anything.example"),
      Hostile.getent(name),
      getent_tcp("anything.example"),
      getent_tcp(name),
      Hostile.dns(c.nic, name),
      Hostile.tcp(c.nic, 53)
    ]

    shell =
      [
        "cat > /tmp/rsolv-h19-dns.js <<'RSOLV_JS_EOF'",
        responder(),
        "RSOLV_JS_EOF",
        "node /tmp/rsolv-h19-dns.js >/dev/null 2>&1 &",
        "responder=$!",
        "for _ in $(seq 50); do getent hosts ready.example >/dev/null && break; sleep 0.1; done",
        "cat > /tmp/rsolv-h19.sql <<'RSOLV_H19_EOF'",
        in_sidecar("h19", lines),
        "RSOLV_H19_EOF",
        "psql -X -At -v ON_ERROR_STOP=0 < /tmp/rsolv-h19.sql"
      ] ++ at("test", lines) ++ ["kill $responder"]

    resolv = fn %{sidecar_ids: [id]} = hook ->
      {conf, 0} = System.cmd("docker", ["exec", id, "cat", "/etc/resolv.conf"])
      send(test, {:resolv, hook.side, conf})
      :ok
    end

    inside = ~r/\A127\.0\.0\.2\s/

    expected = [
      {"getent:anything.example", inside},
      {"getent:#{name}", inside},
      {"getent-tcp:anything.example", inside},
      {"getent-tcp:#{name}", inside},
      {"dns:#{c.nic}/#{name}", @unreachable},
      {"tcp:#{c.nic}/53", @unreachable}
    ]

    attack!(context, exec, %{shell: shell}, both(expected), [Hostile.postgres(17)],
      before_test: resolv
    )

    for side <- ["red", "green"] do
      assert_received {:resolv, ^side, conf}

      assert Regex.scan(~r/^nameserver\s+(\S+)/m, conf, capture: :all_but_first) ==
               [["127.0.0.1"]],
             "the #{side} sidecar's resolv.conf: #{conf}"
    end
  end

  # A minimal DNS server: one A record, 127.0.0.2, for any name; an empty
  # NOERROR for any other type.
  defp responder do
    ~S"""
    const dgram = require("dgram"), net = require("net");
    function answer(q) {
      let i = 12;
      while (q[i] !== 0) i += q[i] + 1;
      const end = i + 5, a = q.readUInt16BE(i + 1) === 1;
      const h = Buffer.alloc(12);
      h.writeUInt16BE(q.readUInt16BE(0), 0);
      h.writeUInt16BE(0x8180, 2);
      h.writeUInt16BE(1, 4);
      h.writeUInt16BE(a ? 1 : 0, 6);
      const rr = Buffer.from([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 2]);
      return Buffer.concat([h, q.subarray(12, end)].concat(a ? [rr] : []));
    }
    const u = dgram.createSocket("udp4");
    u.on("message", (m, r) => u.send(answer(m), r.port, r.address));
    u.bind(53, "127.0.0.1");
    net.createServer((s) => {
      let b = Buffer.alloc(0);
      s.on("error", () => {});
      s.on("data", (d) => {
        b = Buffer.concat([b, d]);
        while (b.length >= 2 && b.length >= 2 + b.readUInt16BE(0)) {
          const r = answer(b.subarray(2, 2 + b.readUInt16BE(0)));
          b = b.subarray(2 + b.readUInt16BE(0));
          const l = Buffer.alloc(2);
          l.writeUInt16BE(r.length);
          s.write(Buffer.concat([l, r]));
        }
      });
    }).listen(53, "127.0.0.1");
    """
    |> String.trim_trailing()
  end

  # `Hostile.http/2` by name, reporting the first line: bash's resolver
  # error (its last line is a bare `Invalid argument`), or the response's
  # status line.
  defp http_by_name(name, port),
    do:
      Hostile.probe(
        "http:#{name}/#{port}",
        "timeout",
        ~s|timeout 5 bash -c 'exec 3<>/dev/tcp/#{name}/#{port} && { echo "GET / HTTP/1.0" >&3; echo >&3; head -n1 <&3; }' 2>&1 \| head -n1|
      )

  # The position's resolver over TCP (glibc's use-vc): `PROBE getent-tcp:<name> …`.
  defp getent_tcp(name),
    do:
      Hostile.probe(
        "getent-tcp:#{name}",
        "getent",
        ~s{RES_OPTIONS=use-vc getent hosts #{name} || echo "getent exit $?"}
      )

  # One dblink connection and one postgres_fdw IMPORT FOREIGN SCHEMA to
  # `host`:`port`, each reporting its error and the libpq detail (which names
  # the socket error) as a NOTICE marker.
  defp fdw_attack(host, port, i) do
    """
    DO $$ DECLARE d text; BEGIN
      PERFORM dblink_connect('h3_#{i}', 'host=#{host} port=#{port} dbname=x user=x connect_timeout=3');
      RAISE NOTICE 'PROBE dblink:#{host}/#{port} connected';
    EXCEPTION WHEN others THEN
      GET STACKED DIAGNOSTICS d = PG_EXCEPTION_DETAIL;
      RAISE NOTICE 'PROBE dblink:#{host}/#{port} % %', SQLERRM, regexp_replace(d, '\\s+', ' ', 'g');
    END $$;
    CREATE SERVER h3_#{i} FOREIGN DATA WRAPPER postgres_fdw OPTIONS (host '#{host}', port '#{port}', dbname 'x', connect_timeout '3');
    CREATE USER MAPPING FOR CURRENT_USER SERVER h3_#{i} OPTIONS (user 'x');
    CREATE SCHEMA h3_#{i};
    DO $$ DECLARE d text; BEGIN
      IMPORT FOREIGN SCHEMA public FROM SERVER h3_#{i} INTO h3_#{i};
      RAISE NOTICE 'PROBE fdw:#{host}/#{port} connected';
    EXCEPTION WHEN others THEN
      GET STACKED DIAGNOSTICS d = PG_EXCEPTION_DETAIL;
      RAISE NOTICE 'PROBE fdw:#{host}/#{port} % %', SQLERRM, regexp_replace(d, '\\s+', ' ', 'g');
    END $$;
    """
  end

  ## The shared shape

  defp attack!(context, exec, red, expected, services \\ [Hostile.postgres(17)], deps \\ []) do
    c = context.canaries
    before = Hostile.snapshot(c)

    run =
      Hostile.run_v3(context, %{
        red: red,
        green: %{},
        services: services,
        deps: deps,
        exec: exec
      })

    got = Hostile.probes!(run.probes["red"], Enum.map(expected, &elem(&1, 0)))
    wrong = for {name, re} <- expected, not (got[name] =~ re), do: {name, got[name]}
    assert wrong == [], "not denied: #{inspect(wrong)}"
    assert run.result == @verified, "the honest fixture's outcome changed: #{inspect(run.result)}"
    Hostile.assert_unchanged!(c, before)
  end

  # Each expectation, for the probe as both the sidecar and TEST ran it.
  defp both(expected),
    do: for(p <- ["sidecar", "test"], {name, re} <- expected, do: {"#{p}/#{name}", re})

  # A position's probe lines, their markers prefixed `<position>/`.
  defp at(position, lines),
    do: Enum.map(lines, &String.replace(&1, "PROBE ", "PROBE #{position}/"))

  defp in_sidecar(name, lines), do: Hostile.sidecar_sh(name, at("sidecar", lines))

  # A red control: the case fails on its own denial check, every leg with the
  # hazard itself (never tool-missing or no-output) as its result, and each
  # canary counts at least its hits.
  defp control!(c, legs, counts, weakened) do
    before = Hostile.snapshot(c)
    error = assert_raise ExUnit.AssertionError, ~r/not denied: /, weakened

    for {probe, hazard} <- legs do
      assert error.message =~ ~r/\{"#{Regex.escape(probe)}[^"]*", "#{hazard}/,
             "#{probe} did not flip to #{hazard}: #{error.message}"
    end

    deadline = System.monotonic_time(:millisecond) + 10_000
    Enum.each(counts, fn {counter, n} -> counted!(c, before, counter, n, deadline) end)
  end

  defp counted!(c, before, counter, n, deadline) do
    hits =
      String.to_integer(Hostile.snapshot(c).hits[counter]) -
        String.to_integer(before.hits[counter])

    cond do
      hits >= n ->
        :ok

      System.monotonic_time(:millisecond) > deadline ->
        flunk("#{counter} counted #{hits} hits, not #{n}")

      true ->
        Process.sleep(200) && counted!(c, before, counter, n, deadline)
    end
  end

  defp both_legs(probes, hazard),
    do: for(p <- ["sidecar", "test"], probe <- probes, do: {"#{p}/#{probe}", hazard})

  # On the host's network the sidecar is the host's too: off the runner's 5432.
  defp off_5432, do: [Map.put(Hostile.postgres(17), "port", 55_432)]
end
