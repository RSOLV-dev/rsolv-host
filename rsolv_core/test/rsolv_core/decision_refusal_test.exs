defmodule RsolvCore.DecisionRefusalTest do
  use ExUnit.Case, async: true

  alias RsolvCore.Decision

  @now ~U[2026-12-24 12:10:00Z]
  @body "RSOLV could not confirm this finding."
  @expect %{
    "run_id" => 41,
    "repository_id" => 555,
    "issue" => 7,
    "publish_attempt" => 1,
    "check_run_id_publish" => 9001
  }

  setup do
    {public, secret} = :crypto.generate_key(:eddsa, :ed25519)

    {:ok, keys} =
      [
        %{
          kid: "k1",
          public_key: Base.url_encode64(public, padding: false),
          not_after: "2099-01-01"
        }
      ]
      |> JSON.encode!()
      |> Decision.parse_keys()

    %{secret: secret, keys: keys}
  end

  defp refusal(overrides \\ %{}) do
    Map.merge(
      %{
        "v" => 1,
        "kind" => "refusal",
        "kid" => "k1",
        "decision_id" => "r_1",
        "run_id" => 41,
        "repository_id" => 555,
        "issue" => 7,
        "publish_attempt" => 1,
        "check_run_id_publish" => 9001,
        "reason" => "sidecar_unsupported",
        "effects" => %{
          "labels" => ["rsolv:unconfirmed"],
          "comments" => [%{"issue" => 7, "body_sha256" => sha256(@body)}]
        },
        "issued_at" => "2026-12-24T12:00:00Z",
        "expires_at" => "2026-12-24T12:30:00Z"
      },
      overrides
    )
  end

  defp with_effects(changes),
    do: refusal(%{"effects" => Map.merge(refusal()["effects"], changes)})

  defp sha256(text), do: :sha256 |> :crypto.hash(text) |> Base.encode16(case: :lower)

  defp verify(envelope, context, opts \\ []) do
    envelope
    |> JSON.encode!()
    |> Decision.verify_refusal(context.keys,
      now: Keyword.get(opts, :now, @now),
      expect: Keyword.get(opts, :expect, @expect)
    )
  end

  describe "verify_refusal/3" do
    test "accepts a refusal the platform signed for this job", context do
      envelope = Decision.sign_refusal(refusal(), context.secret)

      assert {:ok, %{decision: decision, envelope: ^envelope}} = verify(envelope, context)
      assert decision == refusal()
    end
  end

  describe "verify_refusal/3 when the response is not a refusal" do
    test "answers :not_a_refusal for a decision without kind, so publish verifies it instead",
         context do
      envelope = Decision.sign(Map.delete(refusal(), "kind"), context.secret)
      assert verify(envelope, context) == {:error, :not_a_refusal}
    end

    test "refuses bytes that are not an envelope", context do
      assert Decision.verify_refusal("[]", context.keys, now: @now, expect: @expect) ==
               {:error, :malformed_decision}
    end
  end

  describe "verify_refusal/3 when the signature does not hold (forged or unsigned)" do
    test "refuses an unsigned refusal", context do
      assert verify(%{"decision" => refusal(), "signature" => ""}, context) ==
               {:error, :malformed_decision}
    end

    test "refuses a refusal signed by a key this workflow does not pin", context do
      {_public, other} = :crypto.generate_key(:eddsa, :ed25519)
      envelope = Decision.sign_refusal(refusal(), other)

      assert verify(envelope, context) == {:error, :bad_signature}
    end

    test "refuses a kid this workflow does not pin (another W's key)", context do
      envelope = Decision.sign_refusal(refusal(%{"kid" => "other-w"}), context.secret)
      assert verify(envelope, context) == {:error, :unknown_kid}
    end

    test "refuses a refusal signed in the publish decision's context", context do
      envelope = Decision.sign(refusal(), context.secret)
      assert verify(envelope, context) == {:error, :bad_signature}
    end

    for field <- ~w(reason effects issue run_id) do
      test "refuses #{field} changed after signing", context do
        envelope =
          refusal()
          |> Decision.sign_refusal(context.secret)
          |> put_in(["decision", unquote(field)], "tampered")

        assert verify(envelope, context) == {:error, :bad_signature}
      end
    end
  end

  describe "verify_refusal/3 when the refusal carries anything that writes code" do
    for {field, value} <- [
          {"change_set", []},
          {"red_paths", ["test/x_test.rb"]},
          {"branch", "rsolv/x"},
          {"base_sha", String.duplicate("a", 40)},
          {"target_branch", "main"}
        ] do
      test "refuses a signed #{field}", context do
        envelope =
          refusal(%{unquote(field) => unquote(Macro.escape(value))})
          |> Decision.sign_refusal(context.secret)

        assert verify(envelope, context) == {:error, :malformed_decision}
      end
    end

    for effect <- ~w(pr_title pr_body_sha256 red_commit_message fix_commit_message) do
      test "refuses a signed #{effect} effect", context do
        envelope =
          with_effects(%{unquote(effect) => "x"}) |> Decision.sign_refusal(context.secret)

        assert verify(envelope, context) == {:error, :malformed_decision}
      end
    end

    test "refuses a publish decision's v1 fields relabelled as a refusal", context do
      publish = Map.merge(refusal(), %{"verify_mode" => "job", "policy_version" => "p1"})
      envelope = Decision.sign_refusal(publish, context.secret)

      assert verify(envelope, context) == {:error, :malformed_decision}
    end
  end

  describe "verify_refusal/3 when the effects reach past this issue" do
    test "refuses a comment on another issue", context do
      envelope =
        with_effects(%{"comments" => [%{"issue" => 8, "body_sha256" => sha256(@body)}]})
        |> Decision.sign_refusal(context.secret)

      assert verify(envelope, context) == {:error, :malformed_decision}
    end

    test "refuses a label other than rsolv:unconfirmed", context do
      envelope =
        with_effects(%{"labels" => ["rsolv:unconfirmed", "rsolv:validated"]})
        |> Decision.sign_refusal(context.secret)

      assert verify(envelope, context) == {:error, :malformed_decision}
    end

    test "refuses a refusal with two comments, even both on its own issue", context do
      envelope =
        with_effects(%{
          "comments" => [
            %{"issue" => 7, "body_sha256" => sha256(@body)},
            %{"issue" => 7, "body_sha256" => sha256("second")}
          ]
        })
        |> Decision.sign_refusal(context.secret)

      assert verify(envelope, context) == {:error, :malformed_decision}
    end

    test "refuses a refusal without a comment", context do
      envelope = with_effects(%{"comments" => []}) |> Decision.sign_refusal(context.secret)
      assert verify(envelope, context) == {:error, :malformed_decision}
    end

    test "refuses a reason that is not a plain code", context do
      envelope = refusal(%{"reason" => "Sidecar!"}) |> Decision.sign_refusal(context.secret)
      assert verify(envelope, context) == {:error, :malformed_decision}
    end
  end

  describe "verify_refusal/3 binding (another issue, run, attempt or check run)" do
    for {field, other} <- [
          {"issue", 8},
          {"run_id", 42},
          {"repository_id", 556},
          {"publish_attempt", 2},
          {"check_run_id_publish", 1}
        ] do
      test "refuses a refusal bound to another #{field}", context do
        envelope =
          refusal(%{unquote(field) => unquote(other)})
          |> then(fn decision ->
            if unquote(field) == "issue",
              do:
                put_in(decision, ["effects", "comments"], [
                  %{"issue" => 8, "body_sha256" => sha256(@body)}
                ]),
              else: decision
          end)
          |> Decision.sign_refusal(context.secret)

        assert verify(envelope, context) == {:error, {:binding_mismatch, unquote(field)}}
      end
    end

    test "refuses an incomplete expected binding before reading the response", context do
      envelope = Decision.sign_refusal(refusal(), context.secret)

      assert verify(envelope, context, expect: Map.delete(@expect, "issue")) ==
               {:error, :invalid_binding}
    end
  end

  describe "verify_refusal/3 validity window" do
    test "refuses a refusal at its expiry", context do
      envelope = Decision.sign_refusal(refusal(), context.secret)
      assert verify(envelope, context, now: ~U[2026-12-24 12:30:00Z]) == {:error, :expired}
    end

    test "refuses a refusal valid for more than 30 minutes", context do
      envelope =
        refusal(%{"expires_at" => "2026-12-24T12:30:01Z"})
        |> Decision.sign_refusal(context.secret)

      assert verify(envelope, context) == {:error, :validity_too_long}
    end
  end

  describe "verify/3 (publish) given a refusal" do
    test "never accepts a signed refusal as a publish decision", context do
      envelope = Decision.sign_refusal(refusal(), context.secret)

      assert envelope
             |> JSON.encode!()
             |> Decision.verify(context.keys, now: @now, expect: @expect) ==
               {:error, :malformed_decision}
    end
  end
end
