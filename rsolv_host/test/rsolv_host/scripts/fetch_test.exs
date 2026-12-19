defmodule RsolvHost.Scripts.FetchTest do
  # Real curl against a real local server: a fake curl on PATH would ignore the
  # --retry flags that carry the retry, so it could not show they work.
  use ExUnit.Case, async: true

  alias RsolvHost.DripServer

  @fetch_sh Path.expand("../../../scripts/fetch.sh", __DIR__)
  @body %{"pinned" => "source"}

  @moduletag :tmp_dir
  @moduletag timeout: 120_000

  # Answers with `answers` in order, one per connection, then the last one forever.
  defp server(answers) do
    {:ok, calls} = Agent.start_link(fn -> 0 end)

    port =
      DripServer.start(fn _method, _path ->
        n = Agent.get_and_update(calls, &{&1, &1 + 1})
        Enum.at(answers, n, List.last(answers))
      end)

    {"http://127.0.0.1:#{port}/src.tgz", calls}
  end

  defp fetch(url, sha, file) do
    System.cmd(
      "bash",
      ["-c", ~s|set -euo pipefail; source "$0"; fetch "$1" "$2" "$3"|, @fetch_sh, url, sha, file],
      stderr_to_stdout: true
    )
  end

  defp sha256(binary), do: :crypto.hash(:sha256, binary) |> Base.encode16(case: :lower)

  describe "fetch/3 in scripts/fetch.sh" do
    test "when the first two connections drop, retries and verifies the third", %{tmp_dir: dir} do
      {url, calls} = server([{:hang, 0}, {:hang, 0}, {:json, 200, @body}])
      file = Path.join(dir, "src.tgz")

      {out, status} = fetch(url, sha256(JSON.encode!(@body)), file)

      assert status == 0, out
      assert out =~ "src.tgz: OK"
      assert Agent.get(calls, & &1) == 3
    end

    test "when the file arrives but its hash does not match, fails without retrying", %{
      tmp_dir: dir
    } do
      {url, calls} = server([{:json, 200, @body}])
      file = Path.join(dir, "src.tgz")

      {out, status} = fetch(url, sha256("something else"), file)

      assert status != 0
      assert out =~ "FAILED"
      assert Agent.get(calls, & &1) == 1
    end
  end
end
