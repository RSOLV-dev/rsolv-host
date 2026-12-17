defmodule RsolvCore.SidecarMirrorTest do
  # The mirror workflow (RFC-151 D2, plan T6) holds the pins literally, so its
  # privileged job runs no BEAM. These tests hold the printer to the table and
  # the workflow's copy lines and attest steps to the printer.
  use ExUnit.Case, async: true

  import ExUnit.CaptureIO

  @printer Path.expand("../../../rsolv_host/scripts/sidecar-pins.exs", __DIR__)
  @workflow Path.expand("../../../.github/workflows/sidecar-mirror.yml", __DIR__)

  # Written from the registry, not from the table (see sidecars_test.exs).
  @expected [
    {"15", "amd64", "sha256:b14fdb40f71c4ccdaf0f01afb3207f1f7e50fe281ad7480fe24e9974632bd892"},
    {"15", "arm64", "sha256:29d8637dc6e688cb732a85cfd9577d8367f2a45871a9c04fba6e67205c6987c4"},
    {"16", "amd64", "sha256:e8a7960781a4aeb21928aa4565124f0e469bd27e0bcc4321d8b9102145312f84"},
    {"16", "arm64", "sha256:d0205a117858d3e6cb6b6a47fa4803c92cf14c393efd26dffb5d4f989ddd968c"},
    {"17", "amd64", "sha256:e711be2c7ff64c9eb8883fc87571621be6caa2f943d825a49e5d20ac5b0221d7"},
    {"17", "arm64", "sha256:e6bb6bb75193a073127c65d9b002789653507ef3db1dff4242c5a9a17cf3ed40"},
    {"18", "amd64", "sha256:32f5fdbf4d27ebe0d4552313126a593400f40b21bff207e43617b2305838bce3"},
    {"18", "arm64", "sha256:a86f3436d25922261becd750696f3d8212ee14164b87793f408c85011cad3b5a"}
  ]

  @attest_step ~r|\n +uses: actions/attest-build-provenance@[0-9a-f]{40} # v[0-9.]+\n +with:\n +subject-name: (\S+)\n +subject-digest: (\S+)\n +push-to-registry: true\n +create-storage-record: false\n|

  # Every crane subcommand that writes to a registry.
  @crane_write ~r/\bcrane\s+(?:index\s+append|copy|cp|push|append|mutate|tag|delete|rebase|flatten)\b[^\n]*/

  defp printed do
    capture_io(fn -> Code.eval_file(@printer) end)
    |> String.split("\n", trim: true)
    |> Enum.map(&String.split(&1, " "))
  end

  # The workflow without its full-line comments, so prose can't trip or satisfy a check.
  defp workflow, do: Regex.replace(~r/^ *#.*\n/m, File.read!(@workflow), "")

  describe "the pin printer" do
    test "prints exactly the 8 pinned images, Docker Hub source to the ghcr mirror, digest unchanged" do
      expected =
        for {major, arch, digest} <- @expected do
          [
            "postgres",
            major,
            arch,
            "docker.io/library/postgres@" <> digest,
            "ghcr.io/rsolv-dev/postgres@" <> digest
          ]
        end

      assert printed() == expected
    end
  end

  describe "the sidecar-mirror workflow" do
    test "copies exactly the printed source→mirror pairs, in order, through one crane copy" do
      copied =
        Regex.scan(~r/^ +copy (\S+) (\S+)$/m, workflow(), capture: :all_but_first)

      assert copied == Enum.map(printed(), fn [_, _, _, src, dst] -> [src, dst] end)
      assert Regex.scan(@crane_write, workflow()) == [[~s(crane copy "$1" "$2")]]
    end

    test "has one attest step per printed mirror ref, in order, and no other attest step" do
      yaml = workflow()

      attested =
        Regex.scan(@attest_step, yaml, capture: :all_but_first)
        |> Enum.map(fn [name, digest] -> name <> "@" <> digest end)

      assert length(Regex.scan(~r/attest-build-provenance@/, yaml)) == length(attested)
      assert attested == Enum.map(printed(), &List.last/1)
    end

    test "no step can be skipped or allowed to fail: the only if: is the job's main-only guard" do
      yaml = workflow()

      assert Regex.scan(~r/^.*(?<![\w-])["']?if["']?\s*:.*$/m, yaml) ==
               [["    if: github.ref == 'refs/heads/main'"]]

      # Anywhere, any quoting: a bare substring is stricter than a key match.
      refute yaml =~ ~r/continue-on-error/i
    end

    test "the privileged job runs no BEAM and no repository code" do
      refute workflow() =~ ~r/setup-beam|\bmix\b|actions\/checkout/
    end
  end
end
