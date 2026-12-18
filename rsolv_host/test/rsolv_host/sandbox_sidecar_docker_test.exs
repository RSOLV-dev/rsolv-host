defmodule RsolvHost.SandboxSidecarDockerTest do
  # T9 against the real daemon: TEST started by Sandbox.start/1 with a service
  # (the argv run_args/1 builds), a sealed sidecar in its namespace, then
  # stop_confirmed/3. The mirror's pinned Postgres 17 stands in for the sandbox
  # image: it carries psql and timeout, and its VOLUME gives TEST an anonymous
  # volume, which only `rm -v` removes.
  use ExUnit.Case, async: false

  alias RsolvCore.Sidecars
  alias RsolvHost.{Exec, Sandbox, Sidecar}

  @moduletag :docker
  @moduletag :tmp_dir
  @moduletag timeout: 900_000

  setup do: RsolvHost.VerifyDocker.unique_tmp_dir()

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

  test "TEST with a sidecar runs at the D5 budget, reaches it by alias, and teardown leaves nothing",
       %{tmp_dir: dir} do
    {:ok, e} = Sidecars.fetch("postgres", 17)
    arch = arch()
    {:ok, ref} = Sidecar.image_ref(e, arch)
    svc = %{kind: "postgres", major: 17, user: "postgres", db: nil, port: 5432, aliases: ["db"]}

    name = "rsolv-t9-#{RsolvHost.VerifyDocker.unique_run()}-test"
    sidecar_name = name <> "-svc-postgres"
    # Registered before anything is made: both names are unique to this test.
    on_exit(fn -> docker(["rm", "-f", "-v", sidecar_name, name]) end)

    assert Sidecar.pull(svc, e, arch, Exec) == :ok
    before = volumes()
    copy = Path.join(dir, "work")
    File.mkdir_p!(copy)

    {:ok, sbx} =
      Sandbox.start(
        name: name,
        copy_dir: copy,
        runner_temp: dir,
        image: ref,
        egress: :none,
        read_only: true,
        services: [svc],
        exec: Exec
      )

    test_id = sbx.ids.sandbox
    host = "{{.HostConfig.Memory}} {{.HostConfig.MemorySwap}} {{.HostConfig.OomScoreAdj}}"
    mib = Sandbox.sidecar_test_memory_mib() * 1024 * 1024
    assert {"#{mib} #{mib} 1000\n", 0} == docker(["inspect", "--format", host, test_id])
    {mounts, 0} = docker(["inspect", "--format", "{{range .Mounts}}{{.Name}} {{end}}", test_id])
    assert [anonymous] = String.split(mounts)
    assert volumes() -- before == [anonymous]
    # Removed by name if teardown leaves it (a failed run, or a mutation dropping -v).
    on_exit(fn -> docker(["volume", "rm", anonymous]) end)

    assert {:ok, id, _evidence} =
             Sidecar.start(svc, %{
               exec: Exec,
               entry: e,
               name: sidecar_name,
               test_id: test_id,
               labels: sbx.labels,
               arch: arch,
               created: nil,
               deadline: System.monotonic_time(:millisecond) + 120_000
             })

    sbx = Sandbox.record_sidecar(sbx, sidecar_name, id)
    psql = ["psql", "-h", "db", "-U", "postgres", "-At", "-c", "SELECT 1"]
    assert {:ok, %{status: 0, output: "1\n"}} = Sandbox.exec(sbx, psql, timeout_ms: 30_000)

    assert Sandbox.stop_confirmed(sbx, :stdio, nil) == :ok
    assert gone?(id) and gone?(test_id)
    assert volumes() -- before == []
    refute File.exists?(sbx.home)
  end
end
