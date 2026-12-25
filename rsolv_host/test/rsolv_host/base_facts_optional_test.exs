defmodule RsolvHost.BaseFactsOptionalTest do
  # RFC-151 §5.2, plan T10c and §9 A9: the platform marks workflow probes
  # `optional`, and the reader drops them (all or none), with the ancestors
  # and `.gitattributes` no remaining path needs, only when its content budget
  # would otherwise fail. Required paths are never dropped. The dropped read
  # is exported for the platform's end-to-end test (T24), which decodes it
  # against `paths -- (optional -- Map.keys(json["paths"]))`.
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias RsolvCore.{BaseFacts, CanonicalJson, ChangeSet}
  alias RsolvHost.{BaseFactsReader, Exec}
  alias RsolvHost.Roles.Verify

  @fixtures Path.expand("../fixtures", __DIR__)
  @exported Path.join(@fixtures, "exported/base_facts_optional_dropped.json")
  @exported_answer Path.join(@fixtures, "exported/base_facts_optional_dropped_answer.json")

  # The host's raw content budget (`BaseFactsReader`, about 5.25 MiB) and the
  # platform's canonical base facts cap (`Rsolv.Runners.Verify`).
  @budget div(7 * 1024 * 1024 * 3, 4)
  @platform_cap 7 * 1024 * 1024
  @max_blob 5 * 1024 * 1024

  # The platform's verify fixture (`Rsolv.VerifyFixtures`): its patches fix
  # `app/render.py` and add `tests/test_xss.py`.
  @render "def render(x):\n    return eval(x)\n"
  @touched ["app/render.py", "tests/test_xss.py"]
  @workflows for n <- 1..8, do: ".github/workflows/w#{n}.yml"

  @base_probes Path.join(@fixtures, "base_probes.json")
  @external_resource @base_probes
  @probes @base_probes |> File.read!() |> JSON.decode!()
  @paths (@probes ++ @touched ++ @workflows) |> Enum.uniq() |> Enum.sort()

  @lock """
  GEM
    remote: https://rubygems.org/
    specs:
      pg (1.5.9)
      railties (8.1.0)

  PLATFORMS
    ruby

  DEPENDENCIES
    pg (~> 1.5)
    railties (~> 8.1.0)

  BUNDLED WITH
     2.6.9
  """

  @database """
  test:
    adapter: postgresql
    host: postgres
    database: app_test
  """

  @workflow """
  name: CI
  on: [push]
  jobs:
    test:
      runs-on: ubuntu-latest
      services:
        postgres:
          image: postgres:16
      steps:
        - run: bundle exec rspec
  """

  # One padding line (`#`), so the blob compresses to almost nothing in git
  # and splits into few lines wherever it is read.
  defp padded(text, bytes),
    do: text <> "#" <> String.duplicate("x", bytes - byte_size(text) - 2) <> "\n"

  defp mib(tenths), do: div(tenths * 1024 * 1024, 10)

  # Fixed identity and dates, so the base SHA, and with it the export, is the
  # same on every run.
  defp git(dir, args) do
    env =
      [{"GIT_CONFIG_GLOBAL", "/dev/null"}, {"GIT_CONFIG_NOSYSTEM", "1"}] ++
        for role <- ~w(AUTHOR COMMITTER),
            {key, value} <- [
              {"NAME", "t"},
              {"EMAIL", "t@example.com"},
              {"DATE", "1700000000 +0000"}
            ],
            do: {"GIT_#{role}_#{key}", value}

    {out, 0} = System.cmd("git", args, cd: dir, env: env, stderr_to_stdout: true)
    String.trim(out)
  end

  defp repo(dir, name, files) do
    checkout = Path.join(dir, name)

    for {path, bytes} <- files do
      full = Path.join(checkout, path)
      File.mkdir_p!(Path.dirname(full))
      File.write!(full, bytes)
    end

    git(checkout, ["init", "-q"])
    git(checkout, ["add", "-A"])
    git(checkout, ["commit", "-q", "-m", name])
    {checkout, git(checkout, ["rev-parse", "HEAD"])}
  end

  # Required content 5.2 MiB (under the budget); with the eight 60 KiB
  # workflows (480 KiB, inside T24's pre-transport bound) 5.68 MiB, over it.
  defp files(extra \\ %{}) do
    workflows = Map.new(@workflows, &{&1, padded(@workflow, 60 * 1024)})

    %{
      "Gemfile.lock" => padded(@lock, mib(49)),
      "config/database.yml" => padded(@database, mib(3)),
      "app/render.py" => @render,
      ".gitattributes" => "* text=auto\n",
      ".github/.gitattributes" => "*.yml text\n",
      ".github/workflows/.gitattributes" => "*.yml linguist-detectable\n"
    }
    |> Map.merge(workflows)
    |> Map.merge(extra)
  end

  defp read(checkout, base, paths, opts),
    do: BaseFactsReader.read(checkout, base, paths, [exec: Exec] ++ opts)

  # The platform's own pretty JSON (rsolv-platform `Rsolv.ExportedFixture`).
  defp pretty(term),
    do:
      [term |> JSON.encode!() |> :json.decode() |> :json.format(), "\n"] |> IO.iodata_to_binary()

  # The platform copies these files; on a difference one is rewritten here
  # and the test fails, so the change is committed deliberately.
  defp assert_exported(path, term) do
    expected = pretty(term)

    unless File.read(path) == {:ok, expected} do
      File.mkdir_p!(Path.dirname(path))
      File.write!(path, expected)
      flunk("#{path} was stale and has been rewritten; review and commit it")
    end
  end

  # The platform's decode (T24 `requested/5`): the answer's paths less the
  # optional ones the base facts lack.
  defp platform_decode(json, base, paths, optional),
    do: BaseFacts.decode(json, base, paths -- (optional -- Map.keys(json["paths"])))

  setup do: RsolvHost.VerifyDocker.unique_tmp_dir()

  test "the fixture's required content is under the budget, and with its workflows over it" do
    sizes = Map.new(files(), fn {path, bytes} -> {path, byte_size(bytes)} end)
    required = sizes |> Map.drop(@workflows) |> Map.values() |> Enum.sum()

    assert required < @budget
    assert required + 8 * 60 * 1024 > @budget
  end

  describe "read/4 over its budget with optional workflow probes" do
    setup %{tmp_dir: dir} do
      {checkout, base} = repo(dir, "rails_pg", files())
      %{checkout: checkout, base: base}
    end

    test "drops every workflow with the ancestors and attributes no remaining path needs",
         %{checkout: checkout, base: base} do
      assert {:ok, facts} = read(checkout, base, @paths, optional: @workflows)

      for path <- [".github", ".github/workflows" | @workflows] do
        refute Map.has_key?(facts.paths, path), path
        refute Map.has_key?(facts.attributes, path), path
      end

      assert facts.paths["Gemfile.lock"].content == padded(@lock, mib(49))
      assert facts.paths["config/database.yml"].content == padded(@database, mib(3))
      assert facts.paths["app/render.py"].sha == ChangeSet.blob_sha(@render)
      assert facts.paths["tests/test_xss.py"] == %{type: :missing}
      assert Map.keys(facts.attributes) == [""]
    end

    test "covers exactly the required paths and their ancestors, as the platform decodes it",
         %{checkout: checkout, base: base} do
      {:ok, facts} = read(checkout, base, @paths, optional: @workflows)
      {:ok, required} = BaseFacts.required_paths(@paths -- @workflows)
      json = BaseFacts.to_json(facts)

      assert facts.paths |> Map.keys() |> Enum.sort() == required
      assert {:ok, ^facts} = platform_decode(json, base, @paths, @workflows)
    end

    test "with nothing optional, is base_facts_too_large, as before",
         %{checkout: checkout, base: base} do
      assert read(checkout, base, @paths, optional: []) == {:error, :base_facts_too_large}
      assert read(checkout, base, @paths, []) == {:error, :base_facts_too_large}
    end

    test "never drops a workflow that is also touched: still over, it is base_facts_too_large",
         %{checkout: checkout, base: base} do
      [touched | optional] = @workflows

      assert read(checkout, base, @paths, optional: optional) ==
               {:error, :base_facts_too_large}

      assert {:ok, _within} =
               read(checkout, base, @paths -- [touched], optional: optional)
    end

    test "is exported, with its answer, for the platform's end-to-end test (T24)",
         %{checkout: checkout, base: base} do
      {:ok, facts} = read(checkout, base, @paths, optional: @workflows)
      json = BaseFacts.to_json(facts)
      {:ok, canonical} = CanonicalJson.encode(json)

      assert byte_size(canonical) <= @platform_cap
      assert_exported(@exported, json)

      assert_exported(@exported_answer, %{
        "paths" => @paths,
        "touched" => @touched,
        "optional" => @workflows
      })
    end
  end

  test "drops nothing when even the required paths are over the budget", %{tmp_dir: dir} do
    {checkout, base} = repo(dir, "huge", files(%{"gems.locked" => padded(@lock, mib(49))}))

    assert read(checkout, base, @paths, optional: @workflows) == {:error, :base_facts_too_large}
    assert read(checkout, base, @paths, optional: []) == {:error, :base_facts_too_large}
  end

  test "within its budget, keeps the optional workflows", %{tmp_dir: dir} do
    {checkout, base} = repo(dir, "small", Map.drop(files(), ["Gemfile.lock"]))

    assert {:ok, facts} = read(checkout, base, @paths, optional: @workflows)
    assert facts.paths[".github"] == %{type: :tree}
    assert Map.has_key?(facts.attributes, ".github/workflows")
    for path <- @workflows, do: assert(%{type: :blob} = facts.paths[path])
  end

  test "read/4 refuses a maximal, duplicate-heavy request by its count, quickly", %{tmp_dir: dir} do
    paths = List.duplicate("a.txt", 4_000_000)
    read = fn -> BaseFactsReader.read(dir, String.duplicate("0", 40), paths, optional: paths) end

    {micros, result} = :timer.tc(read)
    assert result == {:error, :too_many_touched_paths}
    assert micros < 200_000, "#{micros} µs"
  end

  describe "read/4 refuses a malformed optional set before any git" do
    test "an optional path that isn't requested, or isn't a list of them", %{tmp_dir: dir} do
      for optional <- [[".github/workflows/other.yml"], ".github/workflows/w1.yml", [nil], [1]] do
        assert BaseFactsReader.read(dir, String.duplicate("0", 40), @paths,
                 exec: RsolvHost.FakeExec,
                 optional: optional
               ) == {:error, :invalid_touched_paths},
               inspect(optional)
      end
    end
  end

  # A lock of the per-blob maximum, 256 KiB under the budget, so whether the
  # read fits turns on how many of the eight 60 KiB workflows are requested
  # (four fit, five don't); small files in several
  # directories, some with their own `.gitattributes`.
  @small ~w(a/b/c.txt a/d.txt e.txt .github/x.yml .github/workflows/keep.yml nope/x)
  defp property_files,
    do: %{
      "Gemfile.lock" => padded(@lock, @max_blob),
      "a/b/c.txt" => "c\n",
      "a/d.txt" => "d\n",
      "a/.gitattributes" => "*.txt text\n",
      "e.txt" => "e\n",
      ".github/x.yml" => "x: 1\n",
      ".github/workflows/keep.yml" => "on: push\n"
    }

  defp subset(list),
    do: list |> Enum.map(fn _ -> boolean() end) |> fixed_list() |> map(&pick(list, &1))

  defp pick(list, flags), do: for({item, true} <- Enum.zip(list, flags), do: item)

  describe "read/4's drop, as a property" do
    setup %{tmp_dir: dir} do
      {checkout, base} =
        repo(
          dir,
          "property",
          files() |> Map.drop(["config/database.yml"]) |> Map.merge(property_files())
        )

      %{checkout: checkout, base: base}
    end

    # Hundreds of file operations through the one file server: about 3 s idle,
    # past ExUnit's 60 s default with every core busy.
    @tag timeout: 300_000
    property "dropping the optional paths is reading as if they were never requested",
             %{checkout: checkout, base: base} do
      check all(
              small <- subset(@small),
              optional <- subset(@workflows),
              required <- subset(@workflows -- optional),
              max_runs: 25
            ) do
        paths = Enum.sort(["Gemfile.lock" | small ++ optional ++ required])
        full = read(checkout, base, paths, [])
        result = read(checkout, base, paths, optional: optional)

        case full do
          {:ok, _facts} ->
            assert result == full

          {:error, :base_facts_too_large} ->
            assert result == read(checkout, base, paths -- optional, [])
        end

        with {:ok, facts} <- result do
          assert Enum.all?(optional, &is_map_key(facts.paths, &1)) or
                   not Enum.any?(optional, &is_map_key(facts.paths, &1))

          assert Enum.all?(paths -- optional, &is_map_key(facts.paths, &1))
          assert {:ok, ^facts} = platform_decode(BaseFacts.to_json(facts), base, paths, optional)
        end
      end
    end
  end

  describe "Verify.touched_answer/1, the role's check of the platform's answer" do
    @wf_a ".github/workflows/a.yml"
    @pool ~w(src/a.js Gemfile .github/x.yml .github/workflows/ci.yml .github/workflows/b.yaml)

    property "never raises, and answers ok or an error" do
      check all(v <- term(), max_runs: 500) do
        assert match?({:ok, _}, Verify.touched_answer(v)) or
                 match?({:error, _}, Verify.touched_answer(v))
      end
    end

    property "accepts exactly touched and optional within paths, optional workflows only, disjoint" do
      check all(
              paths <- subset(@pool),
              touched <- subset(@pool),
              optional <- subset(@pool)
            ) do
        answer = %{"paths" => paths, "touched" => touched, "optional" => optional}

        valid? =
          touched -- paths == [] and optional -- paths == [] and optional -- touched == optional and
            Enum.all?(optional, &String.starts_with?(&1, ".github/workflows/"))

        if valid?,
          do:
            assert(
              Verify.touched_answer(answer) ==
                {:ok, %{paths: paths, touched: touched, optional: optional}}
            ),
          else: assert(Verify.touched_answer(answer) == {:error, :invalid_touched_paths})
      end
    end

    # A 16 MiB response (`Platform.call/5`'s cap) holds about 4 million short
    # paths; list `--` over them would take hours. Counts come first. The
    # budget is seconds, not the count's ~100 ms: a loaded runner GCing 12
    # million list cells took 272 ms against an earlier 200 ms budget.
    test "refuses a maximal, duplicate-heavy, reversed answer by its count, quickly" do
      paths = List.duplicate(".github/workflows/ci.yml", 4_000_000)

      answer = %{
        "paths" => paths,
        "touched" => Enum.reverse(paths),
        "optional" => paths
      }

      {micros, result} = :timer.tc(fn -> Verify.touched_answer(answer) end)
      assert result == {:error, :too_many_touched_paths}
      assert micros < 2_000_000, "#{micros} µs"
    end

    test "refuses a large reversed answer of distinct paths by its count, quickly" do
      paths = for n <- 1..100_000, do: "src/f#{n}.js"
      answer = %{"paths" => paths, "touched" => Enum.reverse(paths)}

      {micros, result} = :timer.tc(fn -> Verify.touched_answer(answer) end)
      assert result == {:error, :too_many_touched_paths}
      assert micros < 2_000_000, "#{micros} µs"
    end

    test "refuses an answer at the path cap quickly, and any duplicate" do
      paths = for n <- 1..4_096, do: "src/f#{n}.js"
      wfs = for n <- 1..2_048, do: ".github/workflows/w#{n}.yml"
      answer = %{"paths" => paths ++ wfs, "touched" => Enum.reverse(paths)}

      {micros, result} =
        :timer.tc(fn -> Verify.touched_answer(Map.put(answer, "optional", Enum.reverse(wfs))) end)

      assert result == {:error, :too_many_touched_paths}
      assert micros < 200_000, "#{micros} µs"

      paths = Enum.take(paths, 2_048)
      answer = %{"paths" => paths ++ wfs, "touched" => Enum.reverse(paths), "optional" => wfs}
      {micros, result} = :timer.tc(fn -> Verify.touched_answer(answer) end)
      assert {:ok, %{optional: ^wfs}} = result
      assert micros < 200_000, "#{micros} µs"

      for dup <- [
            %{"paths" => ["a", "a"]},
            %{"paths" => ["a", "b"], "touched" => ["a", "a"]},
            %{"paths" => [@wf_a, "b"], "touched" => ["b"], "optional" => [@wf_a, @wf_a]}
          ] do
        assert Verify.touched_answer(dup) == {:error, :invalid_touched_paths}, inspect(dup)
      end
    end

    test "an answer before RFC-151 T24 (no touched, no optional) has every path touched" do
      assert Verify.touched_answer(%{"paths" => ["a", "b"], "work_attempt" => 1}) ==
               {:ok, %{paths: ["a", "b"], touched: ["a", "b"], optional: []}}
    end
  end
end
