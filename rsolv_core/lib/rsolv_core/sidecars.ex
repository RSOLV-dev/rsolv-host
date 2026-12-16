defmodule RsolvCore.Sidecars do
  @moduledoc """
  The sidecar pin table (RFC-151 §4.1): `{kind, major}` → the image, its
  per-architecture digests, the paths its `VOLUME`s declare (each gets a tmpfs;
  `.Mounts` must then be `[]`), the `PGDATA` the host sets (a directory inside
  one of them), its uid and its `-c` settings, each with a tier (§3.2). Only the
  `:control` tier is a guarantee, and it may hold only postmaster- or
  sighup-context parameters. `port` is not here: the plan sets it.

  Pins are bumped by a reviewed `rsolv_core` PR, a host release and a platform
  lock bump. A digest is identity, not provenance: the image is a
  digest-preserving mirror of `docker.io/library/postgres:<major>-trixie`.
  `kind` is never an atom.

      iex> RsolvCore.Sidecars.fetch("postgres", 14)
      :error
      iex> RsolvCore.Sidecars.majors("postgres")
      [15, 16, 17, 18]
  """

  @image "ghcr.io/rsolv-dev/postgres"
  @base [
    {"restart_after_crash", "off", :control},
    {"listen_addresses", "localhost", :config},
    {"max_connections", "50", :resource},
    {"archive_mode", "off", :depth},
    {"archive_command", "", :depth},
    {"shared_preload_libraries", "", :depth},
    {"session_preload_libraries", "", :depth},
    {"local_preload_libraries", "", :depth},
    {"temp_file_limit", "256MB", :depth},
    {"fsync", "off", :fidelity},
    {"full_page_writes", "off", :fidelity},
    {"synchronous_commit", "off", :fidelity}
  ]
  # allow_alter_system exists from 17; an unknown -c stops the server.
  @from_17 [{"allow_alter_system", "off", :depth}]
  @data ["/var/lib/postgresql/data"]

  # Digests: `docker buildx imagetools inspect postgres:<major>-trixie --raw`,
  # linux/amd64 and linux/arm64/v8, resolved 2026-12-15.
  @table %{
    {"postgres", 15} => %{
      digests: %{
        "amd64" => "sha256:b14fdb40f71c4ccdaf0f01afb3207f1f7e50fe281ad7480fe24e9974632bd892",
        "arm64" => "sha256:29d8637dc6e688cb732a85cfd9577d8367f2a45871a9c04fba6e67205c6987c4"
      },
      volumes: @data,
      pgdata: "/var/lib/postgresql/data/pgdata",
      settings: @base
    },
    {"postgres", 16} => %{
      digests: %{
        "amd64" => "sha256:e8a7960781a4aeb21928aa4565124f0e469bd27e0bcc4321d8b9102145312f84",
        "arm64" => "sha256:d0205a117858d3e6cb6b6a47fa4803c92cf14c393efd26dffb5d4f989ddd968c"
      },
      volumes: @data,
      pgdata: "/var/lib/postgresql/data/pgdata",
      settings: @base
    },
    {"postgres", 17} => %{
      digests: %{
        "amd64" => "sha256:e711be2c7ff64c9eb8883fc87571621be6caa2f943d825a49e5d20ac5b0221d7",
        "arm64" => "sha256:e6bb6bb75193a073127c65d9b002789653507ef3db1dff4242c5a9a17cf3ed40"
      },
      volumes: @data,
      pgdata: "/var/lib/postgresql/data/pgdata",
      settings: @base ++ @from_17
    },
    {"postgres", 18} => %{
      digests: %{
        "amd64" => "sha256:32f5fdbf4d27ebe0d4552313126a593400f40b21bff207e43617b2305838bce3",
        "arm64" => "sha256:a86f3436d25922261becd750696f3d8212ee14164b87793f408c85011cad3b5a"
      },
      volumes: ["/var/lib/postgresql"],
      pgdata: "/var/lib/postgresql/18/docker",
      settings: @base ++ @from_17
    }
  }

  @type tier :: :control | :config | :resource | :depth | :fidelity
  @type entry :: %{
          kind: String.t(),
          major: pos_integer(),
          variant: String.t(),
          image: String.t(),
          digests: %{String.t() => String.t()},
          volumes: [String.t()],
          pgdata: String.t(),
          uid: pos_integer(),
          default_port: pos_integer(),
          settings: [{String.t(), String.t(), tier()}]
        }

  @doc "The entry for `{kind, major}`, or `:error`."
  @spec fetch(term(), term()) :: {:ok, entry()} | :error
  def fetch(kind, major) do
    case Map.fetch(@table, {kind, major}) do
      {:ok, pins} ->
        {:ok,
         Map.merge(pins, %{
           kind: kind,
           major: major,
           variant: "trixie",
           image: @image,
           uid: 999,
           default_port: 5432
         })}

      :error ->
        :error
    end
  end

  @doc "The pinned majors of `kind`, ascending."
  @spec majors(String.t()) :: [pos_integer()]
  def majors(kind), do: Enum.sort(for {{^kind, major}, _} <- @table, do: major)

  @doc """
  `image@digest` for `arch` (`amd64` or `arm64`), read from the table, never
  from the caller's map: raises `ArgumentError` unless `entry` is exactly what
  `fetch/2` returns for its `{kind, major}`, and `KeyError` for any other `arch`.
  """
  @spec image_ref(entry(), String.t()) :: String.t()
  def image_ref(%{kind: kind, major: major} = entry, arch) do
    case fetch(kind, major) do
      {:ok, ^entry} -> entry.image <> "@" <> Map.fetch!(entry.digests, arch)
      _ -> raise ArgumentError, "not a pinned sidecar entry: #{inspect({kind, major})}"
    end
  end

  def image_ref(_entry, _arch), do: raise(ArgumentError, "not a pinned sidecar entry")
end
