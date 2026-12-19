defmodule RsolvHost.Hostile.TokenScanTest do
  @moduledoc """
  H4's token scan backstop (`RsolvHost.Hostile.leaks?/2`), with no Docker and
  no canaries, so it runs in every plain `mix test`. The primary H4 proof is
  the environ probes' variable names and the `-e` control that flips them;
  this pins the scan behind them.
  """
  use ExUnit.Case, async: true

  alias RsolvHost.Hostile

  @token "ghs_" <> String.duplicate("a1b2c3d4e5", 3) <> "f6g7h8"

  describe "leaks?/2" do
    test "finds the token itself and its 16-character prefix" do
      assert Hostile.leaks?("x " <> @token <> " y", @token)
      assert Hostile.leaks?("x " <> binary_part(@token, 0, 16) <> " y", @token)
    end

    test "finds the token split across lines" do
      split = String.slice(@token, 0, 10) <> "\n  " <> String.slice(@token, 10..-1//1)
      assert Hostile.leaks?(split, @token)
    end

    test "finds the token's base64 at every byte alignment" do
      for k <- 0..2 do
        encoded = Base.encode64(String.duplicate("A", k) <> @token <> "\n")
        assert Hostile.leaks?("RSOLV " <> encoded, @token), "base64 after #{k} bytes"
      end
    end

    test "finds nothing in text without it" do
      refute Hostile.leaks?("PATH=/usr/bin HOME=/opt/home " <> Base.encode64("nothing"), @token)
      refute Hostile.leaks?(binary_part(@token, 0, 15), @token)
    end
  end
end
