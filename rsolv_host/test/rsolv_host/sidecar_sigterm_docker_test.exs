defmodule RsolvHost.SidecarSigtermDockerTest do
  # RFC-151 T10 blocker (review #30): a job the runner stops with SIGTERM must
  # leave no sidecar's anonymous volume, whether the VM recorded the sidecar's
  # ID or only its labels can find it. The pinned image declares a VOLUME, and
  # these containers have no tmpfs on it, so each has an anonymous volume: the
  # stand-in for one that slipped past the `.Mounts` check.
  use ExUnit.Case, async: false

  alias RsolvHost.{KilledVm, Sidecar}

  @moduletag :docker
  @moduletag timeout: 900_000

  defp arch do
    case :erlang.system_info(:system_architecture) |> List.to_string() do
      "x86_64" <> _ -> "amd64"
      "aarch64" <> _ -> "arm64"
    end
  end

  defp docker(args), do: System.cmd("docker", args, stderr_to_stdout: true)

  defp volumes(name) do
    {out, 0} = docker(["inspect", "--format", "{{range .Mounts}}{{.Name}} {{end}}", name])
    String.split(out, " ", trim: true) |> Enum.map(&String.trim/1) |> Enum.reject(&(&1 == ""))
  end

  defp volume?(volume), do: match?({_, 0}, docker(["volume", "inspect", volume]))

  test "the trap removes a recorded and a labelled-only sidecar with their anonymous volumes" do
    {:ok, entry} = RsolvCore.Sidecars.fetch("postgres", 17)
    {:ok, ref} = Sidecar.image_ref(entry, arch())
    run = RsolvHost.VerifyDocker.unique_run()
    recorded = "rsolv-test-sigterm-recorded-#{run}"
    labelled = "rsolv-test-sigterm-labelled-#{run}"

    on_exit(fn -> docker(["rm", "-f", "-v", recorded, labelled]) end)

    {_, 0} = docker(["pull", "--platform", "linux/" <> arch(), ref])

    ours = %{
      "rsolv.repo" => "acme/app",
      "rsolv.run" => run,
      "rsolv.issue" => "7",
      "rsolv.attempt" => "1",
      "rsolv.instance" => "0123456789abcdef"
    }

    script = """
    labels = #{inspect(ours)}
    {:ok, trap} = RsolvHost.Sandbox.trap_sigterm(labels, RsolvHost.Exec)
    flags = for {key, value} <- labels, arg <- ["--label", key <> "=" <> value], do: arg
    sleep = ["--entrypoint", "sleep", #{inspect(ref)}, "300"]

    {id, 0} = System.cmd("docker", ["run", "-d", "--name", #{inspect(recorded)} | flags] ++ sleep)
    Agent.update(trap.created, &[{:sidecar, String.trim(id)} | &1])
    {_, 0} = System.cmd("docker", ["run", "-d", "--name", #{inspect(labelled)} | flags] ++ sleep)

    IO.puts("ready " <> System.pid())
    Process.sleep(:infinity)
    """

    port = KilledVm.start(script)
    pid = KilledVm.ready(port)

    made = volumes(recorded) ++ volumes(labelled)
    on_exit(fn -> docker(["volume", "rm", "-f" | made]) end)

    # The positive control: each has an anonymous volume to lose.
    assert [_] = volumes(recorded)
    assert [_] = volumes(labelled)
    assert Enum.all?(made, &volume?/1)

    {_, 0} = System.cmd("kill", ["-TERM", pid])
    assert {4, _output} = KilledVm.exited(port)

    refute KilledVm.alive?(recorded)
    refute KilledVm.alive?(labelled)
    for volume <- made, do: refute(volume?(volume), volume)
  end
end
