defmodule RsolvHost.BaseFactsRailsPgTest do
  # RFC-151 Phase 1, plan T21 step 2: the Rails-on-Postgres base-facts contract
  # fixture, with the base workflow's contents. The probes are the platform's
  # `VerifyPlans.probes("rspec", true)` at rsolv-platform b6d094d8 plus the one
  # workflow. The export is copied to rsolv-platform's
  # test/fixtures/rsolv_host/base_facts_rails_pg.json, where T25 builds the
  # v3 plan from it, so `CiServices` parses bytes this reader produced.
  use ExUnit.Case, async: true

  alias RsolvCore.{BaseFacts, ChangeSet}
  alias RsolvHost.{BaseFactsReader, Exec}

  @exported Path.expand("../fixtures/exported/base_facts_rails_pg.json", __DIR__)
  @workflow ".github/workflows/ci.yml"

  @files %{
    "Gemfile" => """
    source "https://rubygems.org"

    gem "rails", "~> 8.1.0"
    gem "pg", "~> 1.5"

    group :development, :test do
      gem "rspec-rails", "~> 8.0"
    end
    """,
    "Gemfile.lock" => """
    GEM
      remote: https://rubygems.org/
      specs:
        pg (1.5.9)
        railties (8.1.0)
        rspec (3.13.2)
        rspec-rails (8.0.2)

    PLATFORMS
      ruby

    DEPENDENCIES
      pg (~> 1.5)
      rails (~> 8.1.0)
      rspec-rails (~> 8.0)

    RUBY VERSION
      ruby 3.4.1

    BUNDLED WITH
      2.6.9
    """,
    ".ruby-version" => "3.4.1\n",
    "config/database.yml" => """
    test:
      adapter: postgresql
      host: postgres
      database: app_test
    """,
    @workflow => """
    name: CI
    on: [push, pull_request]
    jobs:
      test:
        runs-on: ubuntu-latest
        container: ruby:3.4.1
        services:
          postgres:
            image: postgres:16-alpine
            env:
              POSTGRES_PASSWORD: postgres
        steps:
          - uses: actions/checkout@v4
          - run: bundle install && bin/rails db:prepare && bundle exec rspec
    """
  }

  @probes Enum.sort(~w(.bundle/config .config .mise .mise.local.toml .mise.toml .miserc.toml
               .python-version .rtx.local.toml .rtx.toml .ruby-version .tool-versions
               Gemfile Gemfile.lock Pipfile Pipfile.lock _pytest _pytest.py build.gradle
               build.gradle.kts composer.json config/database.yml db gems.locked gems.rb
               jest.config.js jest.config.ts mise mise.local.toml mise.toml mix.exs
               package.json pip pip.py poetry.lock pom.xml py.py pyproject.toml pytest
               pytest.ini pytest.py requirements.txt setup.cfg setup.py sitecustomize.py
               spec storage test/test_helper.exs tox.ini usercustomize.py uv.lock uv.toml
               vitest.config.js vitest.config.ts) ++ [@workflow])

  setup do: RsolvHost.VerifyDocker.unique_tmp_dir()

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

  defp rails_pg(dir) do
    checkout = Path.join(dir, "rails_pg")

    for {path, bytes} <- @files do
      full = Path.join(checkout, path)
      File.mkdir_p!(Path.dirname(full))
      File.write!(full, bytes)
    end

    git(checkout, ["init", "-q"])
    git(checkout, ["add", "-A"])
    git(checkout, ["commit", "-q", "-m", "rails on postgres"])
    {checkout, git(checkout, ["rev-parse", "HEAD"])}
  end

  # The platform's own pretty JSON (rsolv-platform `Rsolv.ExportedFixture`).
  defp pretty(term),
    do:
      [term |> JSON.encode!() |> :json.decode() |> :json.format(), "\n"] |> IO.iodata_to_binary()

  describe "base facts for a Rails-on-Postgres run's probes and its CI workflow" do
    setup %{tmp_dir: dir} do
      {checkout, base} = rails_pg(dir)
      {:ok, facts} = BaseFactsReader.read(checkout, base, @probes, exec: Exec)
      %{facts: facts, paths: facts.paths}
    end

    test "carries the workflow and each probed manifest as a blob of its real bytes",
         %{paths: paths} do
      for path <- [@workflow, "Gemfile", "Gemfile.lock", ".ruby-version", "config/database.yml"] do
        bytes = @files[path]

        assert %{type: :blob, mode: "100644", content: ^bytes} = paths[path], path
        assert paths[path].sha == ChangeSet.blob_sha(bytes), path
      end
    end

    test "has the workflow's ancestors as trees and every other probe missing",
         %{paths: paths} do
      assert paths[".github"] == %{type: :tree}
      assert paths[".github/workflows"] == %{type: :tree}
      assert paths["config"] == %{type: :tree}

      for path <-
            @probes -- [@workflow | ~w(Gemfile Gemfile.lock .ruby-version config/database.yml)] do
        assert paths[path] == %{type: :missing}, path
      end
    end

    test "covers exactly the probes and their ancestors", %{paths: paths} do
      {:ok, required} = BaseFacts.required_paths(@probes)
      assert paths |> Map.keys() |> Enum.sort() == required
    end

    # The platform copies this file; on a difference it's rewritten here and
    # the test fails, so the change is committed deliberately.
    test "is exported as test/fixtures/exported/base_facts_rails_pg.json", %{facts: facts} do
      expected = pretty(BaseFacts.to_json(facts))

      unless File.read(@exported) == {:ok, expected} do
        File.mkdir_p!(Path.dirname(@exported))
        File.write!(@exported, expected)
        flunk("#{@exported} was stale and has been rewritten; review and commit it")
      end
    end
  end
end
