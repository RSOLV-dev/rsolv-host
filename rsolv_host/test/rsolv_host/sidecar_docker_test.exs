defmodule RsolvHost.SidecarDockerTest do
  # RsolvHost.Sidecar against the real daemon, on the mirror's pinned digests.
  # TEST is started here with the flags T9 gives it on a sidecar plan
  # (--network none, --ipc private, --add-host per alias); the pinned image
  # stands in for the sandbox image, since it carries psql.
  use ExUnit.Case, async: false

  alias RsolvCore.Sidecars
  alias RsolvHost.{Sandbox, Sidecar}

  @moduletag :docker
  @moduletag timeout: 900_000

  defmodule Recording do
    @moduledoc false
    # RsolvHost.Exec, telling the calling process every docker answer.
    def run(executable, args, opts) do
      result = RsolvHost.Exec.run(executable, args, opts)
      send(self(), {:exec, args, result})
      result
    end
  end

  defp arch do
    case :erlang.system_info(:system_architecture) |> List.to_string() do
      "x86_64" <> _ -> "amd64"
      "aarch64" <> _ -> "arm64"
    end
  end

  defp docker(args), do: System.cmd("docker", args, stderr_to_stdout: true)

  defp volumes, do: docker(["volume", "ls", "-q"]) |> elem(0) |> String.split("\n", trim: true)

  defp gone?(id) do
    {out, status} = docker(["inspect", "--type", "container", "--format", "{{.Id}}", id])
    status != 0 and out =~ "No such"
  end

  # The stand-in image declares VOLUMEs too: each gets a tmpfs, so TEST leaves no volume.
  defp start_test(name, ref, volumes) do
    {out, 0} =
      docker(
        ["run", "-d", "--name", name, "--network", "none", "--dns", "127.0.0.1"] ++
          Enum.flat_map(volumes, &["--tmpfs", &1]) ++
          ["--ipc", "private", "--read-only", "--add-host", "postgres:127.0.0.1"] ++
          ["--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--log-driver", "none"] ++
          ["--entrypoint", "sleep", ref, "86400"]
      )

    out |> String.split("\n", trim: true) |> List.last()
  end

  for major <- [17, 18] do
    test "Postgres #{major}: pulled by digest, sealed in TEST's namespace, ready, evidenced, torn down" do
      major = unquote(major)
      {:ok, e} = Sidecars.fetch("postgres", major)
      arch = arch()
      {:ok, ref} = Sidecar.image_ref(e, arch)

      svc = %{
        kind: "postgres",
        major: e.major,
        user: "postgres",
        db: nil,
        port: 5433,
        aliases: ["postgres"]
      }

      run = RsolvHost.VerifyDocker.unique_run()
      before = volumes()

      assert Sidecar.pull(svc, e, arch, RsolvHost.Exec) == :ok

      test_name = "rsolv-t8-#{run}-test"
      sidecar_name = test_name <> "-svc-postgres"
      # Registered before anything is made: both names are unique to this test,
      # so a failed run or assertion anywhere below leaves nothing behind.
      on_exit(fn -> docker(["rm", "-f", "-v", sidecar_name, test_name]) end)

      test_id = start_test(test_name, ref, e.volumes)
      assert {"[]\n", 0} = docker(["inspect", "--format", "{{json .Mounts}}", test_id])
      {:ok, created} = Agent.start_link(fn -> [] end)

      started = System.monotonic_time(:millisecond)

      assert {:ok, id, evidence} =
               Sidecar.start(svc, %{
                 exec: Recording,
                 entry: e,
                 name: sidecar_name,
                 test_id: test_id,
                 labels: %{"rsolv.run" => run},
                 arch: arch,
                 created: created,
                 deadline: started + 120_000
               })

      assert System.monotonic_time(:millisecond) - started < 60_000
      assert Agent.get(created, & &1) == [{:sidecar, id}]

      ns = "{{.HostConfig.PidMode}}|{{.HostConfig.IpcMode}}|{{.HostConfig.NetworkMode}}"

      assert_received {:exec, ["inspect", "--format", ^ns, ^test_id],
                       {:ok, %{status: 0, output: "|private|none\n"}}}

      sidecar_ns = "|private|container:#{test_id}\n"

      assert_received {:exec, ["inspect", "--format", ^ns, ^id],
                       {:ok, %{status: 0, output: ^sidecar_ns}}}

      assert_received {:exec, ["inspect", "--format", "{{json .Mounts}}", ^id],
                       {:ok, %{status: 0, output: "[]\n"}}}

      assert %{"kind" => "postgres", "major" => ^major, "server_version_num" => version} =
               evidence

      assert String.starts_with?(version, Integer.to_string(major))
      assert evidence["digest"] == e.digests[arch]
      assert evidence["image_id"] =~ ~r/\Asha256:[0-9a-f]{64}\z/
      assert evidence["settings_sha256"] =~ ~r/\A[0-9a-f]{64}\z/
      assert evidence["extensions_sha256"] =~ ~r/\A[0-9a-f]{64}\z/

      # The alias reaches the sidecar through TEST's own loopback.
      assert {"1\n", 0} =
               docker([
                 "exec",
                 test_id,
                 "psql",
                 "-h",
                 "postgres",
                 "-p",
                 "5433",
                 "-U",
                 "postgres",
                 "-At",
                 "-c",
                 "SELECT 1"
               ])

      assert Sidecar.after_exec(%{exec: RsolvHost.Exec, test_id: test_id, sidecar_ids: [id]}) ==
               :ok

      # Real docker answers stay inside after_exec/1's grammar when the sidecar dies.
      {_, 0} = docker(["kill", "-s", "KILL", id])

      assert Sidecar.after_exec(%{exec: RsolvHost.Exec, test_id: test_id, sidecar_ids: [id]}) ==
               {:died, {:sidecar, :died}}

      {_, 0} = docker(["rm", "-f", "-v", id])

      sbx = %Sandbox{
        container: test_name,
        exec: RsolvHost.Exec,
        ids: %{sandbox: test_id}
      }

      assert Sandbox.stop_confirmed(sbx, :stdio, nil) == :ok
      assert gone?(id) and gone?(test_id)
      assert volumes() -- before == []
    end
  end
end
