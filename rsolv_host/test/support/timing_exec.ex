defmodule RsolvHost.TimingExec do
  @moduledoc """
  Times the role's own calls for the G1 resource gate (RFC-151 plan T20): a
  `RsolvHost.FakeExec` rule, put before `RsolvHost.VerifyDocker.verify/4`'s
  real exec, that runs every `du`, `df` and TEST exec (`docker exec -i`) for
  real and sends the test `{tag, {exe, args, start_ms, end_ms}}` (monotonic
  milliseconds), then for `du` and `df` also `{tag, {exe, output}}`; and the
  readers of what it sent.
  """

  @typedoc "One timed call: `{exe, args, start_ms, end_ms}`."
  @type call :: {String.t(), [String.t()], integer(), integer()}

  @doc "The rule, sending each timed call to the calling process as `{tag, call}`."
  @spec rule(atom()) :: RsolvHost.FakeExec.rule()
  def rule(tag) do
    test = self()

    {fn {exe, args, _opts} ->
       exe in ["du", "df"] or (exe == "docker" and match?(["exec", "-i" | _], args))
     end,
     fn {exe, args, opts} ->
       start = System.monotonic_time(:millisecond)
       result = RsolvHost.Exec.run(exe, args, opts)
       send(test, {tag, {exe, args, start, System.monotonic_time(:millisecond)}})

       with true <- exe in ["du", "df"],
            {:ok, %{output: out}} <- result,
            do: send(test, {tag, {exe, out}})

       result
     end}
  end

  @doc """
  The TEST exec whose argv contains every one of `markers` (exactly one, or
  `{:error, found}`), and the du polls that started within it:
  `{:ok, %{step_ms:, du_ms: [each du's duration], gaps_ms: [start to start]}}`.
  The gaps are bracketed by the exec's start and end, so a poll that never
  came is a long gap, not a missing one.
  """
  @spec du_polls([call()], [String.t()]) :: {:ok, map()} | {:error, term()}
  def du_polls(calls, markers) do
    execs =
      for {"docker", args, s, e} <- calls,
          line = Enum.join(args, " "),
          Enum.all?(markers, &String.contains?(line, &1)),
          do: {s, e}

    case execs do
      [{s, e}] ->
        polls = for {"du", _args, t, u} <- calls, t >= s and t <= e, do: {t, u}
        starts = polls |> Enum.map(&elem(&1, 0)) |> Enum.sort()

        {:ok,
         %{
           step_ms: e - s,
           du_ms: Enum.map(polls, fn {t, u} -> u - t end),
           gaps_ms: gaps([s | starts] ++ [e])
         }}

      found ->
        {:error, found}
    end
  end

  @doc "The differences between consecutive `points`."
  @spec gaps([integer()]) :: [integer()]
  def gaps(points),
    do: points |> Enum.chunk_every(2, 1, :discard) |> Enum.map(fn [a, b] -> b - a end)

  @doc "Each TEST exec that ran past its `timeout -k <k> <s>` and the kill grace: `{tail of argv, ms}`."
  @spec overran([call()]) :: [{[String.t()], integer()}]
  def overran(calls) do
    for {"docker", args, s, e} <- calls,
        [_, "-k", k, secs | _] <- [Enum.drop_while(args, &(&1 != "timeout"))],
        e - s > (String.to_integer(secs) + String.to_integer(k)) * 1_000,
        do: {Enum.take(args, -3), e - s}
  end
end
