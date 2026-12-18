defmodule RsolvHost.SidecarHostTest do
  use ExUnit.Case, async: true
  alias RsolvHost.SidecarHost

  describe "runc_admitted?/1 (RFC-151 §2.5 table)" do
    @table [
      {"1.2.7", false},
      {"1.2.8", true},
      {"1.3.0-rc.1", false},
      {"1.3.2", false},
      {"1.3.3", true},
      {"1.4.0-rc.2", false},
      {"1.4.0-rc.3", false},
      {"1.4.0", true},
      {"1.5.3", true},
      {"1.1.12", false},
      {"2.0.0", true},
      {"1.5.3+dirty", false},
      {"1.5.3-dev", false},
      {"v1.5.3", false},
      {"1.5", false},
      {"01.5.3", false},
      {"1.5.3\n", false},
      {"", false},
      {"garbage", false},
      {nil, false}
    ]

    for {version, admitted} <- @table do
      @version version
      @admitted admitted
      test "runc #{inspect(version)} is #{if admitted, do: "admitted", else: "refused"}" do
        assert SidecarHost.runc_admitted?(@version) == @admitted
      end
    end

    test "every version inside a GHSA affected range is refused" do
      %{"advisories" => advisories} =
        "test/fixtures/runc_ghsa.json" |> File.read!() |> JSON.decode!()

      candidates =
        ~w(1.0.0-rc3 1.0.0 1.0.3) ++
          for(p <- 0..12, do: "1.1.#{p}") ++
          for(p <- 0..7, do: "1.2.#{p}") ++
          ~w(1.3.0-rc.1 1.3.0-rc.2 1.3.0 1.3.1 1.3.2 1.4.0-rc.1 1.4.0-rc.2)

      vulnerable =
        for %{"ranges" => ranges} <- advisories,
            range <- ranges,
            v <- candidates,
            Version.match?(v, String.replace(range, ", ", " and "), allow_pre: true),
            do: v

      # Guards the guard: a range string that stopped matching would pass vacuously.
      assert MapSet.new(vulnerable) == MapSet.new(candidates)
      for v <- vulnerable, do: refute(SidecarHost.runc_admitted?(v), "#{v} is affected")
    end
  end
end
