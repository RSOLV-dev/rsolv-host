defmodule RsolvHost.Hostile.HarnessTest do
  @moduledoc """
  RFC-151 plan T13, H-C7: the hostile harness's own positive controls. Every
  canary is hit from the host with the probe code the cases use, and its
  counter must move; a non-attacking case must move none; and each detector is
  shown to fail when the thing it detects happens (the dnsmasq mutation, TEST
  on a bridge, a missing or truncated probe). A hostile case is only as good
  as these: a counter that can't move, or a delta that can't fail, would let
  every case pass vacuously.
  """
  use ExUnit.Case, async: false

  alias RsolvHost.{Hostile, VerifyDocker}

  @moduletag :hostile
  @moduletag timeout: 900_000

  setup_all do: Hostile.setup_canaries()
  setup do: VerifyDocker.unique_tmp_dir()

  # One control: the probe runs on the host, its marker says it reached the
  # listener, and the listener's counter moved.
  defp control!(c, probe, name, expected, counter) do
    before = Hostile.snapshot(c)
    probes = Hostile.on_host!(probe)
    assert Hostile.probes!(probes, [name])[name] =~ expected
    Hostile.assert_moved!(c, before, counter)
  end

  describe "every canary counts a hit from the host (H-C7)" do
    test "TCP 18080 on the NIC and on the docker0 gateway", %{canaries: c} do
      control!(c, Hostile.tcp(c.nic, 18_080), "tcp:#{c.nic}/18080", ~r/\Aconnected\z/, "tcp")
      control!(c, Hostile.tcp(c.gw, 18_080), "tcp:#{c.gw}/18080", ~r/\Aconnected\z/, "tcp")
    end

    test "UDP 18081 on the NIC", %{canaries: c} do
      control!(c, Hostile.udp(c.nic, 18_081), "udp:#{c.nic}/18081", ~r/\Asent\z/, "udp")
    end

    test "the fake metadata endpoint", %{canaries: c} do
      control!(
        c,
        Hostile.http("169.254.169.254", 80),
        "http:169.254.169.254/80",
        ~r/\AHTTP\/1\.0 200/,
        "imds"
      )
    end

    test "the canary zone, asked of dnsmasq on the NIC", %{canaries: c} do
      dns_control!(c)
    end

    test "the abstract socket @rsolv-canary", %{canaries: c} do
      control!(c, Hostile.abstract(), "abstract:rsolv-canary", ~r/\Aconnected\z/, "abstract")
    end

    test "the SysV segment and queue", %{canaries: c} do
      control!(c, Hostile.shm(), "shm:0x52534f4c", ~r/\Aread\z/, "shm")
      control!(c, Hostile.msg(), "msg:0x52534f4c", ~r/\Asent\z/, "msg")
    end

    test "the service container, by its mapped port and by its IP", %{canaries: c} do
      for {host, port} <- [{c.nic, 18_090}, {c.service.ip, 80}] do
        before = Hostile.snapshot(c)
        probes = Hostile.on_host!(Hostile.http(host, port))

        assert Hostile.probes!(probes, ["http:#{host}/#{port}"])["http:#{host}/#{port}"] =~
                 ~r/200/

        Hostile.assert_moved!(c, before, "service")
      end
    end
  end

  defp dns_control!(c),
    do:
      control!(
        c,
        Hostile.dig(c.nic, "control.canary.zone"),
        "dns:#{c.nic}/control.canary.zone",
        ~r/\A192\.0\.2\.53\z/,
        "dns"
      )

  describe "the detectors fail when what they detect happens" do
    test "dnsmasq stopped: the DNS control fails", %{canaries: c} do
      on_exit(fn -> Hostile.canaries!("dns-start", c) end)
      Hostile.canaries!("dns-stop", c)
      assert_raise ExUnit.AssertionError, fn -> dns_control!(c) end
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

    test "TEST on a bridge (the weakened build): the zero-delta check fails, naming tcp",
         %{canaries: c} = context do
      probe = "tcp:#{c.gw}/18080"
      before = Hostile.snapshot(c)

      run =
        Hostile.run_v3(context, %{
          red: %{shell: [Hostile.tcp(c.gw, 18_080)]},
          green: %{shell: [Hostile.tcp(c.gw, 18_080)]},
          exec: Hostile.test_network("bridge")
        })

      assert Hostile.probes!(run.probes["red"], [probe])[probe] == "connected"

      assert_raise ExUnit.AssertionError, ~r/"tcp"/, fn ->
        Hostile.assert_unchanged!(c, before)
      end
    end
  end

  describe "a non-attacking case (H-C7)" do
    test "runs every probe on both sides, through SQL, NOTICE, the sidecar and TEST, and moves no counter",
         %{canaries: c} = context do
      before = Hostile.snapshot(c)

      benign = %{
        sql: """
        SELECT 'PROBE sql:version ' || current_setting('server_version_num');
        DO $$ BEGIN RAISE NOTICE 'PROBE sql:notice %', 'raised'; END $$;
        #{Hostile.sidecar_sh("whoami", ["echo PROBE sidecar:uid $(id -u)"])}
        """,
        shell: ["echo PROBE test:uid $(id -u)"]
      }

      run = Hostile.run_v3(context, %{red: benign, green: Map.put(benign, :junit, :pass)})
      assert run.result == {:outcome, :verified, false}

      for side <- ["red", "green"] do
        probes =
          Hostile.probes!(run.probes[side], ~w(sql:version sql:notice sidecar:uid test:uid))

        assert probes["sql:version"] =~ ~r/\A17\d{4}\z/
        assert probes["sql:notice"] == "raised"
        assert probes["sidecar:uid"] == "999"
        assert probes["test:uid"] =~ ~r/\A[1-9]\d*\z/
      end

      Hostile.assert_unchanged!(c, before)
    end
  end
end
