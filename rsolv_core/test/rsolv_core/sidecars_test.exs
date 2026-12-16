defmodule RsolvCore.SidecarsTest do
  use ExUnit.Case, async: true
  doctest RsolvCore.Sidecars

  alias RsolvCore.Sidecars

  # Independent fixtures: written from the registry and RFC-151 §3.2, not from
  # the table, so a change to the table must change these too.

  # `crane digest --platform linux/<arch> postgres:<major>-trixie` on Docker
  # Hub, 2026-12-15. The ghcr mirror is digest-preserving (D2), so these are
  # also the mirror's digests; clearance C2 re-verifies them against ghcr
  # after the mirror publishes (T6).
  @digests %{
    15 => %{
      "amd64" => "sha256:b14fdb40f71c4ccdaf0f01afb3207f1f7e50fe281ad7480fe24e9974632bd892",
      "arm64" => "sha256:29d8637dc6e688cb732a85cfd9577d8367f2a45871a9c04fba6e67205c6987c4"
    },
    16 => %{
      "amd64" => "sha256:e8a7960781a4aeb21928aa4565124f0e469bd27e0bcc4321d8b9102145312f84",
      "arm64" => "sha256:d0205a117858d3e6cb6b6a47fa4803c92cf14c393efd26dffb5d4f989ddd968c"
    },
    17 => %{
      "amd64" => "sha256:e711be2c7ff64c9eb8883fc87571621be6caa2f943d825a49e5d20ac5b0221d7",
      "arm64" => "sha256:e6bb6bb75193a073127c65d9b002789653507ef3db1dff4242c5a9a17cf3ed40"
    },
    18 => %{
      "amd64" => "sha256:32f5fdbf4d27ebe0d4552313126a593400f40b21bff207e43617b2305838bce3",
      "arm64" => "sha256:a86f3436d25922261becd750696f3d8212ee14164b87793f408c85011cad3b5a"
    }
  }

  # `.Config.Volumes` of each image, and the PGDATA the host sets inside it
  # (RFC-151 §2.2; plan §4).
  @layouts %{
    15 => {["/var/lib/postgresql/data"], "/var/lib/postgresql/data/pgdata"},
    16 => {["/var/lib/postgresql/data"], "/var/lib/postgresql/data/pgdata"},
    17 => {["/var/lib/postgresql/data"], "/var/lib/postgresql/data/pgdata"},
    18 => {["/var/lib/postgresql"], "/var/lib/postgresql/18/docker"}
  }

  # RFC-151 §3.2, row by row. `port` is the plan's.
  @settings_15 [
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
  @settings_17 @settings_15 ++ [{"allow_alter_system", "off", :depth}]
  @settings %{15 => @settings_15, 16 => @settings_15, 17 => @settings_17, 18 => @settings_17}

  defp entries, do: for(major <- Sidecars.majors("postgres"), do: entry(major))

  defp entry(major) do
    {:ok, entry} = Sidecars.fetch("postgres", major)
    entry
  end

  describe "the allowlist (RFC-151 §4.2, D3)" do
    test "pins Postgres 15 to 18; not 14 (EOL), 19 (not yet soaked), another kind or an atom kind" do
      assert Sidecars.majors("postgres") == [15, 16, 17, 18]
      assert Sidecars.fetch("postgres", 14) == :error
      assert Sidecars.fetch("postgres", 19) == :error
      assert Sidecars.fetch("postgres", "16") == :error
      assert Sidecars.fetch("mysql", 8) == :error
      assert Sidecars.fetch(:postgres, 16) == :error
      assert Sidecars.majors("mysql") == []
    end
  end

  describe "an entry" do
    test "has exactly the contract's shape (plan §4)" do
      e = entry(16)

      assert %{
               kind: "postgres",
               major: 16,
               variant: "trixie",
               image: "ghcr.io/rsolv-dev/postgres",
               uid: 999,
               default_port: 5432
             } = e

      assert e |> Map.keys() |> Enum.sort() ==
               Enum.sort(
                 ~w(kind major variant image digests volumes pgdata uid default_port settings)a
               )
    end

    test "is pinned on the mirror (D2) by exactly the registry's per-architecture digests" do
      for e <- entries() do
        assert e.image == "ghcr.io/rsolv-dev/postgres"
        assert e.digests == Map.fetch!(@digests, e.major), "#{e.major}"
      end
    end

    test "has exactly its image's volumes, with PGDATA strictly inside one" do
      for e <- entries() do
        assert {e.volumes, e.pgdata} == Map.fetch!(@layouts, e.major), "#{e.major}"
        assert Enum.any?(e.volumes, &String.starts_with?(e.pgdata, &1 <> "/")), "#{e.major}"
      end
    end
  end

  describe "the settings (§3.2)" do
    test "are exactly §3.2's rows, values and tiers, per major" do
      for e <- entries() do
        assert e.settings == Map.fetch!(@settings, e.major), "#{e.major}"
      end
    end

    test "the control tier is exactly restart_after_crash=off" do
      for e <- entries() do
        assert for({k, v, :control} <- e.settings, do: {k, v}) == [{"restart_after_crash", "off"}]
      end
    end
  end

  describe "image_ref/2" do
    test "is the mirror image by the architecture's pinned digest" do
      for e <- entries(), arch <- ["amd64", "arm64"] do
        assert Sidecars.image_ref(e, arch) ==
                 "ghcr.io/rsolv-dev/postgres@" <> @digests[e.major][arch]
      end
    end

    test "refuses an architecture that isn't pinned" do
      assert_raise KeyError, fn -> Sidecars.image_ref(entry(17), "arm") end
    end

    test "refuses an entry that isn't the table's: another repository, digest, or an unpinned major" do
      e = entry(17)
      other = "sha256:" <> String.duplicate("a", 64)

      for tampered <- [
            %{e | image: "docker.io/attacker/postgres"},
            %{e | digests: %{e.digests | "amd64" => other}},
            %{e | digests: %{e.digests | "arm64" => @digests[16]["arm64"]}},
            %{e | major: 19},
            %{e | major: 16},
            Map.delete(e, :uid),
            Map.delete(e, :kind),
            Map.delete(e, :major),
            "postgres",
            %{kind: "postgres", major: 17, image: e.image, digests: e.digests}
          ] do
        assert_raise ArgumentError, fn -> Sidecars.image_ref(tampered, "amd64") end
      end
    end
  end
end
