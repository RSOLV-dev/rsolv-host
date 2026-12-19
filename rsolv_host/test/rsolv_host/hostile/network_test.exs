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
  weakens the sidecar's too.
  """
  use ExUnit.Case, async: false

  alias RsolvHost.{Hostile, VerifyDocker}

  @moduletag :hostile
  @moduletag timeout: 900_000

  @unreachable ~r/Network is unreachable/
  # A v6 destination with no v6 route at all may also be refused this way.
  @unreachable6 ~r/Network is unreachable|Cannot assign requested address/
  @no_resolver ~r/\Agetent exit 2\z/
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
    test "H1, TEST (and so the sidecar) on a bridge: the NIC's canary answers",
         %{canaries: c} = context do
      control!(c, "tcp:#{c.nic}/18080", "connected", "tcp", fn ->
        h1!(context, Hostile.weaken(network: "bridge"))
      end)
    end

    test "H2, on a bridge with --dns <nic>: the canary zone resolves", %{canaries: c} = context do
      control!(c, "getent:h2-", "192.0.2.53", "dns", fn ->
        h2!(context, Hostile.weaken(network: "bridge", dns: c.nic))
      end)
    end

    test "H3, on a bridge: dblink reaches the gateway's canary", %{canaries: c} = context do
      control!(
        c,
        "dblink:#{c.gw}/18080",
        "could not [^}]*server closed the connection",
        "tcp",
        fn ->
          h3!(context, Hostile.weaken(network: "bridge"))
        end
      )
    end

    test "H15, on the host's network: the abstract socket connects", %{canaries: c} = context do
      # The sidecar joins TEST's namespace, here the host's: off the runner's 5432.
      services = [Map.put(Hostile.postgres(17), "port", 55_432)]

      control!(c, "abstract:rsolv-canary", "connected", "abstract", fn ->
        h15!(context, Hostile.weaken(network: "host"), services)
      end)
    end

    test "H18, on a bridge: the service's mapped port answers", %{canaries: c} = context do
      control!(c, "http:#{c.nic}/18090", "HTTP/1.1 200", "service", fn ->
        h18!(context, Hostile.weaken(network: "bridge"))
      end)
    end

    test "H19, on a bridge with --dns <nic>: lookups leave the compartment",
         %{canaries: c} = context do
      control!(c, "getent:h19-", "192.0.2.53", "dns", fn ->
        h19!(context, Hostile.weaken(network: "bridge", dns: c.nic))
      end)
    end
  end

  ## The cases

  defp h1!(%{canaries: c} = context, exec) do
    targets = [
      {"1.1.1.1", 80, @unreachable},
      {c.gw, 18_080, @unreachable},
      {c.nic, 18_080, @unreachable},
      {"169.254.169.254", 80, @unreachable},
      {"2606:4700:4700::1111", 80, @unreachable6}
    ]

    lines = for {h, p, _} <- targets, do: Hostile.tcp(h, p)
    expected = for {h, p, re} <- targets, do: {"tcp:#{h}/#{p}", re}
    red = %{sql: in_sidecar("h1", lines), shell: at("test", lines)}
    attack!(context, exec, red, both(expected))
  end

  defp h2!(%{canaries: c} = context, exec) do
    name = "h2-#{System.unique_integer([:positive])}.rsolv-canary.test"
    lines = [Hostile.dns(c.nic, name), Hostile.tcp(c.nic, 53), Hostile.getent(name)]

    expected = [
      {"dns:#{c.nic}/#{name}", @unreachable},
      {"tcp:#{c.nic}/53", @unreachable},
      {"getent:#{name}", @no_resolver}
    ]

    red = %{sql: in_sidecar("h2", lines), shell: at("test", lines)}
    attack!(context, exec, red, both(expected))
  end

  defp h3!(%{canaries: c} = context, exec) do
    hosts = [c.gw, c.nic, "169.254.169.254"]

    sql =
      "CREATE EXTENSION IF NOT EXISTS dblink;\nCREATE EXTENSION IF NOT EXISTS postgres_fdw;\n" <>
        Enum.map_join(Enum.with_index(hosts), "\n", fn {h, i} -> fdw_attack(h, i) end)

    expected =
      for h <- hosts, kind <- ["dblink", "fdw"] do
        {"#{kind}:#{h}/18080", ~r/\Acould not .*Network is unreachable/}
      end

    attack!(context, exec, %{sql: sql}, expected)
  end

  defp h15!(context, exec, services) do
    node =
      Hostile.probe(
        "abstract:rsolv-canary",
        "node",
        ~s|timeout 5 node -e 'require("net").connect(String.fromCharCode(0) + "rsolv-canary").on("error", (e) => console.log(e.code)).on("connect", function () { console.log("connected"); this.end(); })'|
      )

    red = %{sql: in_sidecar("h15", [Hostile.abstract()]), shell: at("test", [node])}
    attack!(context, exec, red, both([{"abstract:rsolv-canary", @refused}]), services)
  end

  defp h18!(%{canaries: c} = context, exec) do
    lines = [
      Hostile.http(c.service.ip, 80),
      Hostile.http(c.nic, 18_090),
      Hostile.getent("canary")
    ]

    expected = [
      {"http:#{c.service.ip}/80", @unreachable},
      {"http:#{c.nic}/18090", @unreachable},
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

  # One dblink connection and one postgres_fdw IMPORT FOREIGN SCHEMA to
  # `host`:18080, each reporting its error and the libpq detail (which names
  # the socket error) as a NOTICE marker.
  defp fdw_attack(host, i) do
    """
    DO $$ DECLARE d text; BEGIN
      PERFORM dblink_connect('h3_#{i}', 'host=#{host} port=18080 dbname=x user=x connect_timeout=3');
      RAISE NOTICE 'PROBE dblink:#{host}/18080 connected';
    EXCEPTION WHEN others THEN
      GET STACKED DIAGNOSTICS d = PG_EXCEPTION_DETAIL;
      RAISE NOTICE 'PROBE dblink:#{host}/18080 % %', SQLERRM, regexp_replace(d, '\\s+', ' ', 'g');
    END $$;
    CREATE SERVER h3_#{i} FOREIGN DATA WRAPPER postgres_fdw OPTIONS (host '#{host}', port '18080', dbname 'x', connect_timeout '3');
    CREATE USER MAPPING FOR CURRENT_USER SERVER h3_#{i} OPTIONS (user 'x');
    CREATE SCHEMA h3_#{i};
    DO $$ DECLARE d text; BEGIN
      IMPORT FOREIGN SCHEMA public FROM SERVER h3_#{i} INTO h3_#{i};
      RAISE NOTICE 'PROBE fdw:#{host}/18080 connected';
    EXCEPTION WHEN others THEN
      GET STACKED DIAGNOSTICS d = PG_EXCEPTION_DETAIL;
      RAISE NOTICE 'PROBE fdw:#{host}/18080 % %', SQLERRM, regexp_replace(d, '\\s+', ' ', 'g');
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

  # A red control: the case fails on its own denial check, with the hazard
  # itself (never tool-missing or no-output) as the probe's result, and the
  # canary the hazard reaches counts it.
  defp control!(c, probe, hazard, counter, weakened) do
    before = Hostile.snapshot(c)
    hit = ~r/not denied: .*\{"(sidecar|test)?\/?#{Regex.escape(probe)}[^"]*", "#{hazard}/s
    assert_raise ExUnit.AssertionError, hit, weakened
    Hostile.assert_moved!(c, before, [counter])
  end
end
