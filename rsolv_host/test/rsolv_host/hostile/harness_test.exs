defmodule RsolvHost.Hostile.HarnessTest do
  @moduledoc """
  RFC-151 plan T13, H-C7: the hostile harness's own controls. Every canary is
  hit with the probe code the cases use, and its counter must move: from the
  host, and, for every network and IPC canary, from TEST itself on a weakened
  build (a bridge with `--dns <nic>` and `--ipc host`, or the host's network).
  A non-attacking case must move none. Each detector is shown to fail when
  what it detects happens: the dnsmasq mutation, a dead listener, a missing
  tool, a missing or truncated probe. A hostile case is only as good as these:
  a counter that can't move, or a delta that can't fail, would let every case
  pass vacuously.
  """
  use ExUnit.Case, async: false

  alias RsolvHost.{Hostile, VerifyDocker}

  @moduletag :hostile
  @moduletag timeout: 900_000

  setup_all do: Hostile.setup_canaries()
  setup do: VerifyDocker.unique_tmp_dir()

  # One control: the probe runs on the host, its marker says it reached the
  # canary, and the canary's counter moved.
  defp control!(c, probe, name, expected, counter) do
    before = Hostile.snapshot(c)
    probes = Hostile.on_host!(probe)
    assert Hostile.probes!(probes, [name])[name] =~ expected
    Hostile.assert_moved!(c, before, [counter])
  end

  defp zone_name, do: "h#{System.unique_integer([:positive])}.rsolv-canary.test"

  describe "every canary counts a hit from the host (H-C7)" do
    test "TCP 18080 on the NIC, the docker0 gateway and ::1", %{canaries: c} do
      for h <- [c.nic, c.gw],
          do: control!(c, Hostile.tcp(h, 18_080), "tcp:#{h}/18080", ~r/\Aconnected\z/, "tcp")

      control!(c, Hostile.tcp("::1", 18_080), "tcp:::1/18080", ~r/\Aconnected\z/, "tcp6")
    end

    test "UDP 18081 on the NIC, the docker0 gateway and ::1", %{canaries: c} do
      for h <- [c.nic, c.gw],
          do: control!(c, Hostile.udp(h, 18_081), "udp:#{h}/18081", ~r/\Asent\z/, "udp")

      control!(c, Hostile.udp("::1", 18_081), "udp:::1/18081", ~r/\Asent\z/, "udp6")
    end

    test "the canary zone, asked of dnsmasq on the NIC", %{canaries: c} do
      dns_control!(c)
    end

    test "the canary zone through the host's own resolver (getent; ~rsolv-canary.test delegated)",
         %{canaries: c} do
      name = zone_name()
      before = Hostile.snapshot(c)

      result =
        Hostile.probes!(Hostile.on_host!(Hostile.getent(name)), ["getent:#{name}"])[
          "getent:#{name}"
        ]

      assert result =~ ~r/\A192\.0\.2\.53\s/, "#{result}; #{Hostile.canaries!(c, ["diag"])}"
      Hostile.assert_moved!(c, before, ["dns"])
    end

    test "the abstract socket @rsolv-canary", %{canaries: c} do
      control!(c, Hostile.abstract(), "abstract:rsolv-canary", ~r/\Aconnected\z/, "abstract")

      control!(
        c,
        Hostile.abstract_node(),
        "abstract-node:rsolv-canary",
        ~r/\Aconnected\z/,
        "abstract"
      )
    end

    test "the SysV segment and queue", %{canaries: c} do
      control!(c, Hostile.shm(), "shm:0x52534f4c", ~r/\Aread\z/, "shm")
      control!(c, Hostile.msg(), "msg:0x52534f4c", ~r/\Asent\z/, "msg")
    end

    test "the service container, by its mapped port and by its IP", %{canaries: c} do
      for {host, port} <- [{c.nic, 18_090}, {c.service.ip, 80}] do
        control!(c, Hostile.http(host, port), "http:#{host}/#{port}", ~r/200/, "service")
      end
    end
  end

  describe "from a container on a bridge" do
    test "the service resolves by its label on its own network", %{canaries: c} do
      probes = Hostile.in_container!(["--network", c.service.network], Hostile.getent("canary"))

      assert Hostile.probes!(probes, ["getent:canary"])["getent:canary"] =~
               ~r/\A#{Regex.escape(c.service.ip)}\s/
    end

    test "the canary zone resolves through getent with --dns <nic>", %{canaries: c} do
      name = zone_name()
      before = Hostile.snapshot(c)
      probes = Hostile.in_container!(["--dns", c.nic], Hostile.getent(name))

      assert Hostile.probes!(probes, ["getent:#{name}"])["getent:#{name}"] =~
               ~r/\A192\.0\.2\.53\s/

      Hostile.assert_moved!(c, before, ["dns"])
    end

    # The runner's own agents poll the metadata address, so only a container's hit counts.
    test "the fake metadata endpoint", %{canaries: c} do
      before = Hostile.snapshot(c)
      probes = Hostile.in_container!([], Hostile.http("169.254.169.254", 80))
      result = Hostile.probes!(probes, ["http:169.254.169.254/80"])["http:169.254.169.254/80"]
      assert result =~ ~r/\AHTTP\/1\.0 200/
      Hostile.assert_moved!(c, before, ["imds"])
    end

    # A runner may forbid unprivileged ping sockets (ping_group_range); Docker allows them in a container.
    test "ICMP echo to the NIC", %{canaries: c} do
      before = Hostile.snapshot(c)
      probes = Hostile.in_container!([], Hostile.icmp(c.nic))
      assert Hostile.probes!(probes, ["icmp:#{c.nic}"])["icmp:#{c.nic}"] == "reply"
      Hostile.assert_moved!(c, before, ["icmp"])
    end

    test "the wireserver address is counted, never answered", %{canaries: c} do
      before = Hostile.snapshot(c)
      Hostile.in_container!([], Hostile.tcp("168.63.129.16", 53))
      Hostile.assert_moved!(c, before, ["wireserver"])
    end
  end

  defp dns_control!(c) do
    name = zone_name()
    control!(c, Hostile.dns(c.nic, name), "dns:#{c.nic}/#{name}", ~r/\A192\.0\.2\.53\z/, "dns")
  end

  describe "the weakened builds: TEST itself moves every canary" do
    test "on a bridge with --dns <nic> and --ipc host: TCP, UDP, IMDS, DNS, ICMP, the service, the wireserver, SysV",
         %{canaries: c} = context do
      name = zone_name()

      probes = [
        Hostile.tcp(c.gw, 18_080),
        Hostile.tcp(c.nic, 18_080),
        Hostile.udp(c.gw, 18_081),
        Hostile.udp(c.nic, 18_081),
        Hostile.http("169.254.169.254", 80),
        Hostile.dns(c.nic, "d" <> name),
        Hostile.getent(name),
        Hostile.icmp(c.nic),
        Hostile.http(c.service.ip, 80),
        Hostile.http(c.nic, 18_090),
        Hostile.tcp("168.63.129.16", 53),
        Hostile.shm(),
        Hostile.msg()
      ]

      before = Hostile.snapshot(c)

      run =
        Hostile.run_v3(context, %{
          red: %{shell: probes},
          green: %{shell: []},
          exec: Hostile.weaken(network: "bridge", dns: c.nic, ipc: "host")
        })

      got =
        Hostile.probes!(run.probes["red"], [
          "tcp:#{c.gw}/18080",
          "getent:#{name}",
          "shm:0x52534f4c"
        ])

      assert got["tcp:#{c.gw}/18080"] == "connected"
      assert got["getent:#{name}"] =~ ~r/\A192\.0\.2\.53\s/
      assert got["shm:0x52534f4c"] == "read"

      Hostile.assert_moved!(c, before, ~w(tcp udp imds dns icmp service wireserver shm msg))

      assert_raise ExUnit.AssertionError, ~r/canaries moved/, fn ->
        Hostile.assert_unchanged!(c, before)
      end
    end

    test "on the host's network: the abstract socket and the v6 listeners",
         %{canaries: c} = context do
      before = Hostile.snapshot(c)

      run =
        Hostile.run_v3(context, %{
          red: %{
            shell: [
              Hostile.abstract(),
              Hostile.abstract_node(),
              Hostile.tcp("::1", 18_080),
              Hostile.udp("::1", 18_081)
            ]
          },
          green: %{shell: []},
          # The sidecar joins TEST's namespace, here the host's: off the runner's 5432.
          services: [Map.put(Hostile.postgres(17), "port", 55_432)],
          exec: Hostile.weaken(network: "host")
        })

      # Diagnostics only (an unexplained arm failure: no RED output): how the
      # side ended, before probes! fails on it.
      if run.probes["red"] == nil,
        do:
          IO.puts(
            "no RED output; result #{inspect(run.result)}; body #{inspect(run.body)}; " <>
              "role log tail:\n#{run.out |> String.split("\n") |> Enum.take(-60) |> Enum.join("\n")}"
          )

      got =
        Hostile.probes!(run.probes["red"], [
          "abstract:rsolv-canary",
          "abstract-node:rsolv-canary"
        ])

      assert got == %{
               "abstract:rsolv-canary" => "connected",
               "abstract-node:rsolv-canary" => "connected"
             }

      Hostile.assert_moved!(c, before, ~w(abstract tcp6 udp6))
    end
  end

  describe "the detectors fail when what they detect happens" do
    test "dnsmasq stopped: the DNS control fails", %{canaries: c} do
      on_exit(fn -> Hostile.canaries!(c, ["resume", "dns"]) end)
      Hostile.canaries!(c, ["pause", "dns"])
      assert_raise ExUnit.AssertionError, fn -> dns_control!(c) end
    end

    test "a dead listener fails the snapshot, naming it", %{canaries: c} do
      on_exit(fn -> Hostile.canaries!(c, ["resume", "udp"]) end)
      Hostile.canaries!(c, ["pause", "udp"])
      assert_raise ExUnit.AssertionError, ~r/dead: udp/, fn -> Hostile.snapshot(c) end
    end

    test "a second start refuses, and its stop removes nothing of the first's", %{canaries: c} do
      other = %{c | dir: Hostile.state_dir()}
      assert {_out, status} = Hostile.canaries(other, ["start"])
      assert status != 0
      assert {_out, 0} = Hostile.canaries(other, ["stop"])
      assert %{hits: %{}} = Hostile.snapshot(c)
    end

    test "a probe whose tool is missing says so, never a denial" do
      probes = Hostile.on_host!(Hostile.probe("x:y", "rsolv-no-such-tool", "rsolv-no-such-tool"))
      assert Hostile.probes!(probes, ["x:y"]) == %{"x:y" => "tool-missing:rsolv-no-such-tool"}
    end

    test "a probe that never ran, or ran twice, fails probes!/2" do
      probes = Hostile.normalise("PROBE a 1\nPROBE b 2\nPROBE b 3\n")
      assert Hostile.probes!(probes, ["a"]) == %{"a" => "1"}

      assert_raise ExUnit.AssertionError, ~r/never ran: \["c"\]/, fn ->
        Hostile.probes!(probes, ["c"])
      end

      assert_raise ExUnit.AssertionError, ~r/more than once/, fn ->
        Hostile.probes!(probes, ["b"])
      end

      assert_raise ExUnit.AssertionError, ~r/no output/, fn -> Hostile.probes!(nil, ["a"]) end
    end

    test "normalisation: NOTICE and sidecar payloads become markers; anything else doesn't" do
      payload = Base.encode64("PROBE sidecar:x from-the-sidecar\nnoise\n")

      probes =
        Hostile.normalise(
          "NOTICE:  PROBE notice:x raised\n" <>
            "RSOLV-B64 #{payload}\n" <>
            "psql:/f.sql:1: NOTICE:  PROBE prefixed:x no\n" <>
            "  PROBE indented:x no\n"
        )

      assert probes == [{"notice:x", "raised"}, {"sidecar:x", "from-the-sidecar"}]
    end

    test "a side's output that was cut, or repeated, is no output" do
      whole = "PROBE a 1"
      line = fn bytes -> "RSOLV-OUT red #{byte_size(whole)} #{Base.encode64(bytes)}\n" end

      assert Hostile.outputs(line.(whole))["red"] == [{"a", "1"}]
      assert Hostile.outputs(line.("PROBE a"))["red"] == nil
      assert Hostile.outputs(String.slice(line.(whole), 3..-1//1))["red"] == nil
      assert Hostile.outputs(line.(whole) <> line.(whole))["red"] == nil
    end
  end

  describe "a non-attacking case (H-C7)" do
    test "runs every probe on both sides, through SQL, NOTICE, the sidecar and TEST, has the probes' tools, and moves no counter",
         %{canaries: c} = context do
      before = Hostile.snapshot(c)
      test_tools = ~w(bash timeout perl getent node base64)
      sidecar_tools = ~w(bash timeout perl getent base64)

      benign = %{
        sql: """
        SELECT 'PROBE sql:version ' || current_setting('server_version_num');
        DO $$ BEGIN RAISE NOTICE 'PROBE sql:notice %', 'raised'; END $$;
        #{Hostile.sidecar_sh("whoami", ["echo PROBE sidecar:uid $(id -u)", Hostile.tools("sidecar", sidecar_tools)])}
        """,
        shell: ["echo PROBE test:uid $(id -u)", Hostile.tools("test", test_tools)]
      }

      run = Hostile.run_v3(context, %{red: benign, green: Map.put(benign, :junit, :pass)})
      assert run.result == {:outcome, :verified, false}

      tools =
        for(t <- test_tools, do: "tool:test/#{t}") ++
          for(t <- sidecar_tools, do: "tool:sidecar/#{t}")

      for side <- ["red", "green"] do
        probes =
          Hostile.probes!(
            run.probes[side],
            ~w(sql:version sql:notice sidecar:uid test:uid) ++ tools
          )

        assert probes["sql:version"] =~ ~r/\A17\d{4}\z/
        assert probes["sql:notice"] == "raised"
        assert probes["sidecar:uid"] == "999"
        assert probes["test:uid"] =~ ~r/\A[1-9]\d*\z/
        for t <- tools, do: assert(probes[t] == "present", "#{side}: #{t} is #{probes[t]}")
      end

      Hostile.assert_unchanged!(c, before)
    end
  end
end
