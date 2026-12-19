defmodule RsolvHost.SidecarClientsDockerTest do
  @moduledoc """
  RFC-151 row S1, host half: the pinned sandbox image's PGDG clients against
  every pinned Postgres major, on the real daemon. TEST is the pinned sandbox
  image started by `Sandbox.start/1`, each exec runs under the host-derived env
  (`Sidecar.test_path/2` then `Sidecar.test_env/2`), and the sidecar comes
  from the pin table.

  `test/fixtures/postgres/pg16_alpine_structure.sql` is a Rails-shaped schema
  dumped by `postgres:16-alpine`'s own `pg_dump`. Regenerate it with:

      id=$(docker run -d -e POSTGRES_HOST_AUTH_METHOD=trust \\
        postgres:16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93)
      until docker exec $id pg_isready -U postgres -h 127.0.0.1 -q; do sleep 1; done
      docker exec -i $id psql -U postgres -h 127.0.0.1 -v ON_ERROR_STOP=1 -q <<'SQL'
      CREATE TABLE users (id bigserial PRIMARY KEY, email varchar NOT NULL, created_at timestamp(6) NOT NULL);
      CREATE UNIQUE INDEX index_users_on_email ON users (email);
      CREATE TABLE posts (id bigserial PRIMARY KEY, user_id bigint NOT NULL REFERENCES users (id), body text);
      CREATE INDEX index_posts_on_user_id ON posts (user_id);
      CREATE TABLE schema_migrations (version varchar PRIMARY KEY);
      SQL
      docker exec $id pg_dump -U postgres -h 127.0.0.1 -s > test/fixtures/postgres/pg16_alpine_structure.sql
      docker rm -f -v $id
  """
  use ExUnit.Case, async: false

  alias RsolvCore.Sidecars
  alias RsolvHost.{Exec, Sandbox, Sidecar, VerifyDocker}

  @moduletag :docker
  @moduletag timeout: 900_000

  @alpine_dump Path.expand("../fixtures/postgres/pg16_alpine_structure.sql", __DIR__)
  @external_resource @alpine_dump
  @wrapped ~w(psql pg_dump pg_restore createdb dropdb)
  @newest Enum.max(Sidecars.majors("postgres"))

  setup do: VerifyDocker.unique_tmp_dir()

  defp arch do
    case :erlang.system_info(:system_architecture) |> List.to_string() do
      "x86_64" <> _ -> "amd64"
      "aarch64" <> _ -> "arm64"
    end
  end

  defp docker(args), do: System.cmd("docker", args, stderr_to_stdout: true)

  # Every line must be `psql (PostgreSQL) <major>.<minor> [(<build>)]` from <dir>'s own psql,
  # with <dir> the major it reports; anything else fails the test, never drops out.
  defp client_major(line) do
    assert [_, dir, major] =
             Regex.run(
               ~r{\A/usr/lib/postgresql/(\d+)/bin/psql: psql \(PostgreSQL\) (\d+)\.\d+(?: \([^()]*\))?\z},
               line
             ),
           "not a client version line: #{inspect(line)}"

    assert dir == major
    String.to_integer(major)
  end

  test "the pinned sandbox image's psql client majors are exactly the pin table's" do
    image = VerifyDocker.sandbox_image()
    {_, 0} = docker(["pull", "-q", image])

    {dirs, 0} =
      docker([
        "run",
        "--rm",
        "--network",
        "none",
        "--entrypoint",
        "ls",
        image,
        "/usr/lib/postgresql"
      ])

    # Each client runs: a directory without a working psql is not a client.
    script =
      ~S(for d in /usr/lib/postgresql/*; do printf '%s: ' "$d/bin/psql"; "$d/bin/psql" --version || exit 1; done)

    {versions, 0} =
      docker(["run", "--rm", "--network", "none", "--entrypoint", "sh", image, "-c", script])

    majors =
      versions |> String.split("\n", trim: true) |> Enum.map(&client_major/1) |> Enum.sort()

    assert dirs |> String.split("\n", trim: true) |> Enum.map(&String.to_integer/1) |> Enum.sort() ==
             majors

    assert majors == Sidecars.majors("postgres")
  end

  for major <- Sidecars.majors("postgres") do
    test "Postgres #{major}: the sandbox's clients round-trip a schema and pick the server's major",
         %{tmp_dir: dir} do
      major = unquote(major)
      {sbx, env} = start(major, dir)

      # Rails' db:schema:dump / db:schema:load with structure.sql (Phase 0 §8: client 18 vs 15, 16).
      ok!(sbx, env, ["psql", "-v", "ON_ERROR_STOP=1", "-c", "CREATE TABLE t(id int)"])
      ok!(sbx, env, ["pg_dump", "-s", "-f", "/tmp/s.sql"])

      ok!(sbx, env, [
        "psql",
        "-v",
        "ON_ERROR_STOP=1",
        "-d",
        "template1",
        "-c",
        "CREATE DATABASE r"
      ])

      ok!(sbx, env, ["psql", "-v", "ON_ERROR_STOP=1", "-d", "r", "-f", "/tmp/s.sql"])
      assert ok!(sbx, env, ["psql", "-At", "-d", "r", "-c", "SELECT to_regclass('t')"]) == "t\n"

      # The archive format, restored into a database made first.
      ok!(sbx, env, ["pg_dump", "-Fc", "-f", "/tmp/a.dump"])
      ok!(sbx, env, ["createdb", "-h", "127.0.0.1", "r2"])
      ok!(sbx, env, ["pg_restore", "-h", "127.0.0.1", "-d", "r2", "/tmp/a.dump"])
      assert ok!(sbx, env, ["psql", "-At", "-d", "r2", "-c", "SELECT to_regclass('t')"]) == "t\n"

      for tool <- @wrapped do
        # The guarantee: the PATH prepend makes a bare name run the server's major.
        assert_client(ok!(sbx, env, [tool, "--version"]), tool, major)

        # The RFC §3.4 residual: pg_wrapper reads PGCLUSTER only when PGHOST is
        # unset, and always runs the newest psql, so under the host env every
        # /usr/bin entry point runs the newest client, whatever the server.
        assert_client(ok!(sbx, env, ["/usr/bin/" <> tool, "--version"]), tool, @newest)
      end

      ok!(sbx, env, ["/usr/bin/createdb", "-h", "127.0.0.1", "x"])
      ok!(sbx, env, ["/usr/bin/dropdb", "-h", "127.0.0.1", "x"])

      if major == 16 do
        # Alpine's pg_dump to the Debian pin (its \restrict lines included).
        ok!(sbx, env, ["createdb", "-h", "127.0.0.1", "alpine"])

        ok!(sbx, env, ["psql", "-v", "ON_ERROR_STOP=1", "-d", "alpine", "-f", "/work/alpine.sql"])

        assert ok!(sbx, env, ["psql", "-At", "-d", "alpine", "-c", "SELECT count(*) FROM posts"]) ==
                 "0\n"
      end
    end
  end

  # TEST (the pinned sandbox) with one sidecar of `major`, and the env every exec gets.
  defp start(major, dir) do
    {:ok, e} = Sidecars.fetch("postgres", major)
    arch = arch()

    svc = %{
      kind: "postgres",
      major: major,
      user: "postgres",
      db: nil,
      port: 5432,
      aliases: ["db"]
    }

    name = "rsolv-t12-#{VerifyDocker.unique_run()}-test"
    sidecar_name = name <> "-svc-postgres"
    # Registered before anything is made: both names are unique to this test.
    on_exit(fn -> docker(["rm", "-f", "-v", sidecar_name, name]) end)

    {_, 0} = docker(["pull", "-q", VerifyDocker.sandbox_image()])
    assert Sidecar.pull(svc, e, arch, Exec) == :ok
    copy = Path.join(dir, "work")
    File.mkdir_p!(copy)
    # TEST's /work: Sandbox.exec's stdin stays open, so a file psql reads to EOF goes here.
    File.cp!(@alpine_dump, Path.join(copy, "alpine.sql"))

    {:ok, sbx} =
      Sandbox.start(
        name: name,
        copy_dir: copy,
        runner_temp: dir,
        image: VerifyDocker.sandbox_image(),
        egress: :none,
        read_only: true,
        services: [svc],
        exec: Exec
      )

    assert {:ok, id, _evidence} =
             Sidecar.start(svc, %{
               exec: Exec,
               entry: e,
               name: sidecar_name,
               test_id: sbx.ids.sandbox,
               labels: sbx.labels,
               arch: arch,
               created: nil,
               deadline: System.monotonic_time(:millisecond) + 120_000
             })

    sbx = Sandbox.record_sidecar(sbx, sidecar_name, id)
    {:ok, path} = Sidecar.test_path(Exec, sbx.ids.sandbox)
    {sbx, Sidecar.test_env(svc, path)}
  end

  defp assert_client(out, tool, major) do
    assert out =~ ~r/\A#{tool} \(PostgreSQL\) #{major}\.\d+(?: \([^()\n]*\))?\n\z/,
           "#{tool} --version, expected client #{major}: #{inspect(out)}"
  end

  defp ok!(sbx, env, argv, opts \\ []) do
    result = Sandbox.exec(sbx, argv, [env: env, timeout_ms: 60_000] ++ opts)

    assert {:ok, %{status: 0, output: out}} = result,
           "#{Enum.join(argv, " ")}: #{inspect(result)}"

    out
  end
end
