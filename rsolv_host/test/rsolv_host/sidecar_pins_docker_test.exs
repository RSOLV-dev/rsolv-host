defmodule RsolvHost.SidecarPinsDockerTest do
  # Every pinned major starts with its pin-table `-c` list, and each setting
  # takes the table's value from the command line. An unknown `-c` stops the
  # server, so a row that doesn't exist on some major fails here.
  use ExUnit.Case, async: true

  alias RsolvCore.Sidecars

  @moduletag :docker
  @moduletag timeout: 600_000

  # The mirror (D2) preserves digests; until it publishes (T6) the same
  # digest is pulled from Docker Hub.
  @source "docker.io/library/postgres"

  defp arch do
    case :erlang.system_info(:system_architecture) |> List.to_string() do
      "x86_64" <> _ -> "amd64"
      "aarch64" <> _ -> "arm64"
    end
  end

  defp docker(args), do: System.cmd("docker", args, stderr_to_stdout: true)

  defp ready?(name, tries) do
    case docker(["exec", name, "pg_isready", "-h", "127.0.0.1", "-q"]) do
      {_, 0} -> true
      _ when tries > 0 -> Process.sleep(1000) && ready?(name, tries - 1)
      _ -> false
    end
  end

  # With archive_mode=off the server shows an empty archive_command this way.
  defp shown("archive_command", ""), do: "(disabled)"
  defp shown(_name, value), do: value

  for major <- Sidecars.majors("postgres") do
    test "Postgres #{major} starts with its -c settings, each from the command line" do
      {:ok, e} = Sidecars.fetch("postgres", unquote(major))
      ref = @source <> "@" <> e.digests[arch()]
      name = "rsolv-test-pins-#{e.major}-#{RsolvHost.VerifyDocker.unique_run()}"
      on_exit(fn -> docker(["rm", "-f", "-v", name]) end)

      tmpfs =
        Enum.flat_map(e.volumes, &["--tmpfs", &1 <> ":rw,nosuid,nodev,size=512m,mode=1777"])

      c = Enum.flat_map(e.settings, fn {k, v, _tier} -> ["-c", k <> "=" <> v] end)

      {_, 0} =
        docker(
          ["run", "-d", "--name", name, "--user", "#{e.uid}:#{e.uid}", "--read-only"] ++
            tmpfs ++
            ["--tmpfs", "/var/run/postgresql:rw,size=1m,mode=1777", "--tmpfs", "/tmp:rw,size=64m"] ++
            [
              "-e",
              "PGDATA=" <> e.pgdata,
              "-e",
              "POSTGRES_HOST_AUTH_METHOD=trust",
              ref,
              "postgres"
            ] ++
            c
        )

      assert ready?(name, 60), elem(docker(["logs", name]), 0)

      names = Enum.map_join(e.settings, ",", fn {k, _, _} -> "'#{k}'" end)

      {out, 0} =
        docker([
          "exec",
          name,
          "psql",
          "-h",
          "127.0.0.1",
          "-U",
          "postgres",
          "-At",
          "-F",
          "|",
          "-c",
          "select name, current_setting(name), source from pg_settings where name in (#{names}) order by name"
        ])

      expected =
        e.settings
        |> Enum.map(fn {k, v, _} -> "#{k}|#{shown(k, v)}|command line" end)
        |> Enum.sort()

      assert out |> String.split("\n", trim: true) |> Enum.sort() == expected
    end
  end
end
