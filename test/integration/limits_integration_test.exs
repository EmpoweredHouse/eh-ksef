defmodule EhKsef.LimitsIntegrationTest do
  @moduledoc """
  Limit reads against the real KSeF TEST environment.

  The offline suite proves we decode our own stubs, which is exactly what these three
  endpoints make easy to get wrong: every field is optional-looking, and a wrong guess
  decodes to `nil` rather than failing. Only the server can settle:

    * whether `GET /rate-limits` really answers with all twelve categories, or whether
      the twelve `required` names in the specification are aspirational. This library
      treats a missing one as an error, so a drift surfaces here rather than as a
      caller pacing against a number we invented;
    * whether `GET /limits/subject` populates `enrollment` and `certificate` at all.
      Both are nullable, and `nil` meaning *unknown* rather than *zero* is a decoding
      decision that a live body either vindicates or exposes;
    * whether the live figures match the Ministry's published table. Where they differ,
      the constants in `EhKsef.Limits` are the ones to distrust.

  Nothing here writes.
  """

  use EhKsef.IntegrationCase

  alias EhKsef.Limits
  alias EhKsef.Limits.{ApiRates, Context, Subject}

  @moduletag timeout: :timer.minutes(10)

  setup_all %{config: config, nip: nip} do
    {session, ^nip} = authenticate!(config, nip)

    {:ok, session: session}
  end

  describe "GET /limits/context" do
    test "reports positive caps for both session kinds", ctx do
      assert {:ok, %Context{} = limits} = Limits.context(ctx.config, ctx.session)

      for kind <- [limits.online_session, limits.batch_session] do
        assert kind.max_invoices > 0
        assert kind.max_invoice_size_mb > 0
        # An attachment cannot make the ceiling smaller.
        assert kind.max_invoice_with_attachment_size_mb >= kind.max_invoice_size_mb
      end
    end
  end

  describe "GET /limits/subject" do
    test "decodes, whether or not KSeF populates either ceiling", ctx do
      assert {:ok, %Subject{} = limits} = Limits.subject(ctx.config, ctx.session)

      # Both are nullable, so the assertion is on the decode rule, not on a number:
      # absent stays absent, present is a positive integer.
      for ceiling <- [limits.max_enrollments, limits.max_certificates] do
        assert is_nil(ceiling) or ceiling > 0
      end
    end

    test "agrees with the certificate endpoint where both report a ceiling", ctx do
      assert {:ok, subject} = Limits.subject(ctx.config, ctx.session)
      assert {:ok, certificates} = EhKsef.Certificates.limits(ctx.config, ctx.session)

      # The two endpoints describe the same ceiling from different angles. If they
      # disagree, the guidance in `EhKsef.Limits.Subject` about which to prefer is
      # wrong and needs rewriting rather than a test relaxing.
      if subject.max_certificates do
        assert certificates.certificate.limit == subject.max_certificates
      end
    end
  end

  describe "GET /rate-limits" do
    test "reports every documented category, and flags any we do not know", ctx do
      assert {:ok, %ApiRates{} = rates} = Limits.api_rates(ctx.config, ctx.session)

      for category <- ApiRates.categories() do
        assert {:ok, rate} = ApiRates.fetch(rates, category)
        assert rate.per_second > 0
        # The three windows are enforced together, so a per-hour figure below the
        # per-second one would make the smaller window unreachable.
        assert rate.per_minute >= rate.per_second
        assert rate.per_hour >= rate.per_minute
      end

      assert rates.unrecognized == [],
             "KSeF reports categories this library does not decode: " <>
               inspect(rates.unrecognized)
    end

    test "the live figures are worth comparing against the published table", ctx do
      assert {:ok, rates} = Limits.api_rates(ctx.config, ctx.session)
      # A POST, despite being a read: the filter set travels in the body. Looking it
      # up as a GET silently finds nothing, so assert the lookup before using it.
      assert {:ok, operation} = EhKsef.OpenAPI.fetch(:post, "/invoices/query/metadata")

      published = operation.rate_limit
      {:ok, live} = ApiRates.fetch(rates, :invoice_metadata)

      # Not an equality assertion: the point of the endpoint is that these may differ.
      # It is here so a divergence is visible in the integration run rather than
      # discovered as a 429 in someone's production.
      if published.per_second && published.per_second != live.per_second do
        IO.puts(
          "\n  note: /invoices/query/metadata is published at #{published.per_second}/s, " <>
            "live limit is #{live.per_second}/s"
        )
      end

      assert live.per_second > 0
    end
  end
end
