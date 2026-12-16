defmodule RsolvCore.SidecarsTest do
  use ExUnit.Case, async: true
  doctest RsolvCore.Sidecars

  alias RsolvCore.Sidecars

  @tiers [:control, :config, :resource, :depth, :fidelity]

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
               volumes: ["/var/lib/postgresql/data"],
               pgdata: "/var/lib/postgresql/data/pgdata",
               uid: 999,
               default_port: 5432
             } = e

      assert e |> Map.keys() |> Enum.sort() ==
               Enum.sort(
                 ~w(kind major variant image digests volumes pgdata uid default_port settings)a
               )
    end

    test "is pinned by a real per-architecture digest on the mirror (D2)" do
      for e <- entries() do
        assert e.image == "ghcr.io/rsolv-dev/postgres"
        assert e.digests |> Map.keys() |> Enum.sort() == ["amd64", "arm64"]

        for {_arch, d} <- e.digests do
          assert d =~ ~r/\Asha256:[0-9a-f]{64}\z/
          refute d == "sha256:" <> String.duplicate("0", 64)
        end
      end

      digests = Enum.flat_map(entries(), &Map.values(&1.digests))
      assert Enum.uniq(digests) == digests
    end

    test "puts its data directory strictly inside a declared volume, on 18's moved layout too" do
      assert entry(17).volumes == ["/var/lib/postgresql/data"]
      assert entry(18).volumes == ["/var/lib/postgresql"]
      assert entry(18).pgdata == "/var/lib/postgresql/18/docker"

      for e <- entries() do
        assert Enum.any?(e.volumes, &String.starts_with?(e.pgdata, &1 <> "/")), "#{e.major}"
      end
    end
  end

  describe "the settings (§3.2)" do
    test "the control tier is exactly restart_after_crash=off, and every tier is known" do
      for e <- entries() do
        assert for({k, v, :control} <- e.settings, do: {k, v}) == [{"restart_after_crash", "off"}]
        assert Enum.all?(e.settings, fn {_k, _v, tier} -> tier in @tiers end)
      end
    end

    test "allow_alter_system is passed only from 17, where it exists (an unknown -c stops the server)" do
      for e <- entries() do
        assert {"allow_alter_system", "off", :depth} in e.settings == e.major >= 17, "#{e.major}"
      end
    end

    test "never name a setting twice, and leave port to the plan" do
      for e <- entries() do
        names = Enum.map(e.settings, &elem(&1, 0))
        assert Enum.uniq(names) == names
        refute "port" in names
      end
    end
  end

  describe "image_ref/2" do
    test "is the mirror image by the architecture's digest" do
      for e <- entries(), arch <- ["amd64", "arm64"] do
        assert Sidecars.image_ref(e, arch) == "ghcr.io/rsolv-dev/postgres@" <> e.digests[arch]
      end
    end

    test "refuses an architecture that isn't pinned" do
      assert_raise KeyError, fn -> Sidecars.image_ref(entry(17), "arm") end
    end
  end
end
