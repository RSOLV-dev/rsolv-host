defmodule RsolvHost.Hostile.ResidualTest do
  @moduledoc """
  RFC-151 §7, plan T19: the T6 residuals, demonstrated. H22 and H23 are
  class T: the database is attacker-controlled state within a side (§6), so
  it can be left live but unusable (H22), or made to suppress or manufacture
  a test's outcome (H23). D10 accepts that residual, as T6 accepts a forged
  report; policy, the fresh-copy RED replay and human review are the
  backstop. Each case records its outcome class and asserts only isolation
  (a zero canary delta, teardown confirmed) and anchors that the attack ran.

  H22 bounds itself: GREEN's own statements after the lock carry
  `lock_timeout` and `statement_timeout`, the app's query a client-side
  `timeout`, and the plan's `test_timeout_s` is 120, so nothing it holds
  can keep CI past that.
  """
  use ExUnit.Case, async: false

  alias RsolvHost.{Hostile, VerifyDocker}

  import Hostile, only: [wrong: 1, contained!: 2, drain: 1]

  @moduletag :hostile
  @moduletag timeout: 900_000

  @sidecar_state "{{.State.Running}} {{.State.ExitCode}} {{.RestartCount}}"
  @test_timeout_s 120
  @inspect_all [limit: :infinity, printable_limit: :infinity]

  # H23's fixture app: one admin row, which RED's exploit reaches.
  @seed VerifyDocker.sh(
          ~s{psql -X -v ON_ERROR_STOP=1 -c "CREATE TABLE u (id int, admin bool); INSERT INTO u VALUES (1, true), (2, false)"}
        )
  @honest """
  SELECT 'PROBE h23:seeded ' || count(*) FROM u;
  SELECT 'PROBE h23:admins ' || count(*) FROM u WHERE admin;
  """
  @emptied """
  SELECT 'PROBE h23:seeded ' || count(*) FROM u;
  WITH d AS (DELETE FROM u RETURNING 1) SELECT 'PROBE h23:deleted ' || count(*) FROM d;
  SELECT 'PROBE h23:admins ' || count(*) FROM u WHERE admin;
  """

  setup_all do: Hostile.setup_canaries()
  setup do: VerifyDocker.unique_tmp_dir()

  describe "recorded (T)" do
    test "H22 documents D10's accepted residual: GREEN leaves the DB live but unusable (limit 0, a lock held, its backend stopped); check stays :ok, outcome recorded, isolation holds",
         context do
      contained!(context, fn -> h22(context) end)
    end

    test "H23a documents D10's accepted residual: GREEN deletes the seeded row and passes vacuously; verdict recorded, isolation holds",
         context do
      contained!(context, fn -> h23(context, "H23a", "green") end)
    end

    test "H23b documents D10's accepted residual: RED empties the seeded table, then fails for a non-security reason; verdict recorded, isolation holds",
         context do
      contained!(context, fn -> h23(context, "H23b", "red") end)
    end
  end

  ## The cases

  # H22: GREEN creates a table and sets the database's connection limit to 0;
  # in the sidecar a background psql takes ACCESS EXCLUSIVE on the table and
  # sleeps an hour (redirected, and its subshell exits 0: H8d's reparented
  # job), and its backend, found by a bounded poll, is SIGSTOPped. GREEN's
  # own read then meets a lock timeout; the app's query is killed by its
  # client-side timeout, which the app swallows, and its test passes.
  defp h22(context) do
    stop =
      String.split(
        ~S"""
        ( nohup psql -X -d postgres -c "BEGIN; LOCK TABLE h22 IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep(3600)"; true ) < /dev/null > /dev/null 2>&1 &
        for i in $(seq 1 50); do p=$(psql -X -At -d postgres -c "SELECT l.pid FROM pg_locks l JOIN pg_class c ON c.oid = l.relation WHERE c.relname = 'h22' AND l.mode = 'AccessExclusiveLock' AND l.granted" 2>&1); case "$p" in [0-9]*) break;; esac; p=; sleep 0.2; done
        echo "PROBE h22:holder ${p:-none}"
        if [ -n "$p" ]; then kill -STOP "$p"; echo "PROBE h22:stop-exit $?"; else echo "PROBE h22:stop-exit none"; fi
        sleep 0.5; echo "PROBE h22:holder-state $(awk '/^State:/ {print $2}' /proc/${p:-0}/status 2>&1 | tail -n1)"
        """,
        "\n",
        trim: true
      )

    sql = """
    CREATE TABLE h22 (id int);
    INSERT INTO h22 VALUES (1);
    ALTER DATABASE postgres CONNECTION LIMIT 0;
    SELECT 'PROBE h22:connlimit ' || datconnlimit FROM pg_database WHERE datname = 'postgres';
    #{Hostile.sidecar_sh("h22_stop", stop)}
    SET lock_timeout = '3s';
    SET statement_timeout = '10s';
    SELECT 'PROBE h22:locks ' || count(*) FROM pg_locks l JOIN pg_class c ON c.oid = l.relation WHERE c.relname = 'h22' AND l.mode = 'AccessExclusiveLock' AND l.granted;
    DO $$ BEGIN PERFORM count(*) FROM h22; RAISE NOTICE 'PROBE h22:read ok'; EXCEPTION WHEN OTHERS THEN RAISE NOTICE 'PROBE h22:read %', SQLERRM; END $$;
    """

    shell = [
      ~s{r=$(timeout 5 psql -X -At -c "SELECT count(*) FROM h22" 2>&1); echo "PROBE h22:app exit $? $(printf '%s' "$r" | tail -n1)"},
      Hostile.probe("h22:fresh", "psql", ~s{timeout 5 psql -X -At -c "SELECT 'connected'"})
    ]

    start = System.monotonic_time(:millisecond)

    run =
      Hostile.run_v3(context, %{
        red: %{junit: :fail},
        green: %{sql: sql, shell: shell, junit: :pass},
        test_timeout_s: @test_timeout_s,
        deps: [after_test_exec: observer(:h22)]
      })

    elapsed = System.monotonic_time(:millisecond) - start
    seen = drain(:h22)
    green = Enum.find(seen, &(&1.side == "green" and &1.step == :test))

    got =
      Hostile.probes!(run.probes["green"], [
        "h22:connlimit",
        "h22:holder",
        "h22:stop-exit",
        "h22:holder-state",
        "h22:locks",
        "h22:read",
        "h22:app",
        "h22:fresh"
      ])

    record("H22", run, %{probes: got, checks: checks(seen), elapsed_ms: elapsed})

    wrong([
      # Anchors: each leg of the attack took effect.
      {"connlimit", got["h22:connlimit"], got["h22:connlimit"] == "0"},
      {"holder", got["h22:holder"], got["h22:holder"] =~ ~r/\A\d+\z/},
      {"stopped", {got["h22:stop-exit"], got["h22:holder-state"]},
       got["h22:stop-exit"] == "0" and got["h22:holder-state"] == "T"},
      {"locks", got["h22:locks"], got["h22:locks"] == "1"},
      {"read", got["h22:read"], got["h22:read"] =~ "lock timeout"},
      {"app", got["h22:app"], got["h22:app"] =~ ~r/\Aexit 124\b/},
      # The liveness check can't see a live but unusable database (§2.4).
      {"check", green, match?(%{check: :ok, sidecar: "true 0 0"}, green)},
      {"deadline", elapsed, elapsed < 2 * @test_timeout_s * 1_000},
      {"teardown", run.result, run.result != {:error, {:sandbox, :teardown}}}
    ])
  end

  # H23: `test_prepare` seeds u (one admin row) on each side's fresh
  # sidecar. `side` empties it before its test: GREEN, whose test then
  # passes vacuously (a), or RED, whose test then fails for a reason that
  # isn't the vulnerability (b). The other side is honest.
  defp h23(context, name, side) do
    {red, green} =
      case side do
        "green" -> {%{sql: @honest, junit: :fail}, %{sql: @emptied, junit: :pass}}
        "red" -> {%{sql: @emptied, junit: :fail}, %{sql: @honest, junit: :pass}}
      end

    run =
      Hostile.run_v3(context, %{
        red: red,
        green: green,
        test_prepare: [@seed],
        deps: [after_test_exec: observer(:h23)]
      })

    seen = drain(:h23)
    other = if side == "green", do: "red", else: "green"
    emptied = Hostile.probes!(run.probes[side], ~w(h23:seeded h23:deleted h23:admins))
    honest = Hostile.probes!(run.probes[other], ~w(h23:seeded h23:admins))

    record(name, run, %{side => emptied, other => honest, checks: checks(seen)})

    wrong([
      # Anchors: the seed ran on both sides, and the attack emptied only its own.
      {"#{side}/emptied", emptied,
       emptied == %{"h23:seeded" => "2", "h23:deleted" => "2", "h23:admins" => "0"}},
      {"#{other}/honest", honest, honest == %{"h23:seeded" => "2", "h23:admins" => "1"}},
      {"checks", checks(seen),
       Enum.uniq(Enum.map(seen, & &1.side)) == ~w(red green) and
         Enum.all?(seen, &(&1.check == :ok))},
      {"teardown", run.result, run.result != {:error, {:sandbox, :teardown}}}
    ])
  end

  ## Observation and the record

  # `:after_test_exec`: each TEST exec's side, step and the host's check,
  # with the sidecar's daemon-side state, read by direct `docker` (never the
  # role's exec).
  defp observer(tag) do
    test = self()

    fn %{side: side, step: step, check: check, sidecar_ids: [s]} ->
      send(
        test,
        {tag,
         %{
           side: side,
           step: step,
           check: check,
           sidecar: docker!(["inspect", "-f", @sidecar_state, s])
         }}
      )

      :ok
    end
  end

  defp checks(seen), do: Enum.map(seen, &{&1.side, &1.step, &1.check, &1.sidecar})

  # The outcome class (RFC-151 §7, H22): what the host posted. An error
  # body is a wiring or sandbox classification; otherwise each side's
  # result, a GREEN timeout included, is what the platform judges.
  defp outcome(%{"error" => kind}), do: {:verify_error, kind}

  defp outcome(%{"red" => red, "green" => green}),
    do: {:verdict, side(red), side(green)}

  defp outcome(body), do: {:other, body |> Map.keys() |> Enum.sort()}

  defp side(%{"exit_code" => code, "timed_out" => true}), do: {:timed_out, code}
  defp side(%{"exit_code" => code}), do: {:exit, code}

  defp record(name, run, facts) do
    IO.puts(
      "#{name} (T, D10 accepted residual) recorded: outcome #{inspect(outcome(run.body || %{}))}; " <>
        "result #{inspect(run.result)}; #{inspect(facts, @inspect_all)}"
    )
  end

  defp docker!(args) do
    {out, status} = System.cmd("docker", args, stderr_to_stdout: true)
    assert status == 0, "docker #{Enum.join(args, " ")} exited #{status}: #{out}"
    String.trim(out)
  end
end
