defmodule EhKsef.LimitsTest do
  use EhKsef.Case, async: true

  doctest EhKsef.Limits.ApiRates
  doctest EhKsef.Limits.Context
  doctest EhKsef.Limits.Rate
  doctest EhKsef.Limits.SessionLimits
  doctest EhKsef.Limits.Subject

  alias EhKsef.Limits
  alias EhKsef.Limits.ApiRates

  setup do
    {:ok, session: %EhKsef.Session{access_token: "access-token"}}
  end

  @rate %{"perSecond" => 10, "perMinute" => 30, "perHour" => 120}

  @wire_categories ~w(
    onlineSession batchSession invoiceSend invoiceStatus sessionList
    sessionInvoiceList sessionMisc invoiceMetadata invoiceExport
    invoiceExportStatus invoiceDownload other
  )

  defp rate_limits_body(overrides \\ %{}) do
    @wire_categories
    |> Map.new(&{&1, @rate})
    |> Map.merge(overrides)
  end

  defp session_body(overrides \\ %{}) do
    Map.merge(
      %{
        "maxInvoices" => 10_000,
        "maxInvoiceSizeInMB" => 1,
        "maxInvoiceWithAttachmentSizeInMB" => 6
      },
      overrides
    )
  end

  describe "context/2" do
    test "asks for the context limits and decodes both session kinds", ctx do
      stub_with(fn conn ->
        assert conn.method == "GET"
        assert conn.request_path == "/v2/limits/context"
        assert Conn.get_req_header(conn, "authorization") == ["Bearer access-token"]

        Req.Test.json(conn, %{
          "onlineSession" => session_body(),
          "batchSession" => session_body(%{"maxInvoices" => 50_000})
        })
      end)

      assert {:ok, limits} = Limits.context(ctx.config, ctx.session)
      assert limits.online_session.max_invoices == 10_000
      assert limits.online_session.max_invoice_size_mb == 1
      assert limits.online_session.max_invoice_with_attachment_size_mb == 6
      # The two differ in practice; a caller picking the wrong field paces against
      # the wrong cap, so both are decoded separately rather than shared.
      assert limits.batch_session.max_invoices == 50_000
    end

    test "fails loudly when a session kind is missing", ctx do
      stub_json(%{"onlineSession" => session_body()})

      assert {:error, %Error{kind: :api} = error} = Limits.context(ctx.config, ctx.session)
      assert error.message =~ "batchSession"
    end

    test "fails loudly when a cap is not an integer", ctx do
      stub_json(%{
        "onlineSession" => session_body(%{"maxInvoiceSizeInMB" => "1"}),
        "batchSession" => session_body()
      })

      assert {:error, %Error{kind: :api}} = Limits.context(ctx.config, ctx.session)
    end

    test "surfaces an HTTP failure as an error, not as absent limits", ctx do
      stub_json(%{"exception" => %{"exceptionDetailList" => []}}, status: 403)

      assert {:error, %Error{kind: :forbidden}} = Limits.context(ctx.config, ctx.session)
    end
  end

  describe "subject/2" do
    test "asks for the subject limits and flattens both ceilings", ctx do
      stub_with(fn conn ->
        assert conn.method == "GET"
        assert conn.request_path == "/v2/limits/subject"
        assert Conn.get_req_header(conn, "authorization") == ["Bearer access-token"]

        Req.Test.json(conn, %{
          "enrollment" => %{"maxEnrollments" => 10},
          "certificate" => %{"maxCertificates" => 3}
        })
      end)

      assert {:ok, limits} = Limits.subject(ctx.config, ctx.session)
      assert limits.max_enrollments == 10
      assert limits.max_certificates == 3
    end

    test "decodes a null section to nil rather than to zero", ctx do
      stub_json(%{"enrollment" => nil, "certificate" => %{"maxCertificates" => 3}})

      assert {:ok, limits} = Limits.subject(ctx.config, ctx.session)
      # nil means unknown. Zero would mean "may hold no certificates", which is a
      # different claim and would fail a limit check that should have been skipped.
      assert limits.max_enrollments == nil
      assert limits.max_certificates == 3
    end

    test "a ceiling that is not an integer decodes to nil, not to a string", ctx do
      stub_json(%{"enrollment" => %{"maxEnrollments" => "10"}, "certificate" => %{}})

      assert {:ok, limits} = Limits.subject(ctx.config, ctx.session)
      assert limits.max_enrollments == nil
      assert limits.max_certificates == nil
    end

    test "decodes an empty body without inventing numbers", ctx do
      stub_json(%{})

      assert {:ok, limits} = Limits.subject(ctx.config, ctx.session)
      assert limits.max_enrollments == nil
      assert limits.max_certificates == nil
    end
  end

  describe "api_rates/2" do
    test "asks for the rate limits and decodes every category", ctx do
      stub_with(fn conn ->
        assert conn.method == "GET"
        assert conn.request_path == "/v2/rate-limits"
        assert Conn.get_req_header(conn, "authorization") == ["Bearer access-token"]

        Req.Test.json(conn, rate_limits_body())
      end)

      assert {:ok, rates} = Limits.api_rates(ctx.config, ctx.session)

      for category <- ApiRates.categories() do
        assert {:ok, rate} = ApiRates.fetch(rates, category)
        assert rate.per_second == 10
        assert rate.per_minute == 30
        assert rate.per_hour == 120
      end

      assert rates.unrecognized == []
    end

    test "records a category KSeF added rather than dropping it", ctx do
      stub_json(rate_limits_body(%{"peppolQuery" => @rate, "attachmentSend" => @rate}))

      assert {:ok, rates} = Limits.api_rates(ctx.config, ctx.session)
      # Sorted, so the assertion does not depend on JSON key order.
      assert rates.unrecognized == ["attachmentSend", "peppolQuery"]
    end

    test "fails when a documented category is missing", ctx do
      body = Map.delete(rate_limits_body(), "invoiceExport")
      stub_json(body)

      assert {:error, %Error{kind: :api} = error} = Limits.api_rates(ctx.config, ctx.session)
      assert error.message =~ "invoiceExport"
    end

    test "says a category is present-but-wrong rather than missing", ctx do
      stub_json(rate_limits_body(%{"invoiceSend" => nil}))

      assert {:error, %Error{kind: :api} = error} = Limits.api_rates(ctx.config, ctx.session)
      # Reporting a `null` as "missing" sends the reader hunting for an absent key.
      assert error.message =~ "invoiceSend"
      refute error.message =~ "missing"
    end

    test "fails when a window is missing from a category", ctx do
      stub_json(rate_limits_body(%{"invoiceSend" => %{"perSecond" => 10}}))

      assert {:error, %Error{kind: :api}} = Limits.api_rates(ctx.config, ctx.session)
    end

    test "surfaces a rate-limited response as such", ctx do
      stub_json(%{"exception" => %{"exceptionDetailList" => []}}, status: 429)

      assert {:error, %Error{kind: :rate_limited}} = Limits.api_rates(ctx.config, ctx.session)
    end
  end

  describe "decoding a body that is not an object" do
    test "a non-map body is an error rather than an empty struct" do
      assert {:error, %Error{kind: :api}} = EhKsef.Limits.Subject.from_api("nope")
      assert {:error, %Error{kind: :api}} = EhKsef.Limits.ApiRates.from_api([])
      assert {:error, %Error{kind: :api}} = EhKsef.Limits.Context.from_api(nil)
    end

    test "a 200 carrying something other than JSON is an error, not absent limits", ctx do
      # The gov.pl edge answers HTML where JSON is expected. Decoding that to a
      # struct full of nils would report "no limits" for what is really an outage.
      stub_raw("<html>Request unsuccessful.</html>", content_type: "text/html")

      assert {:error, %Error{}} = Limits.context(ctx.config, ctx.session)
    end
  end

  describe "the categories line up with EhKsef.OpenAPI" do
    test "every group named in the endpoint table is one this struct decodes" do
      known = MapSet.new(@wire_categories)

      groups =
        EhKsef.OpenAPI.operations()
        |> Enum.map(& &1.rate_limit.group)
        |> Enum.reject(&is_nil/1)
        |> Enum.uniq()

      # `EhKsef.OpenAPI` says which category each endpoint is metered under, and
      # `ApiRates` says what each category allows. They are only useful together, so
      # a name appearing in one and not the other is a bug in whichever drifted.
      for group <- groups do
        assert MapSet.member?(known, group), "unknown rate limit group: #{inspect(group)}"
      end
    end

    test "the struct decodes exactly the twelve documented categories" do
      assert length(ApiRates.categories()) == length(@wire_categories)
    end

    test "the endpoints metered outside the twelve categories are the ones we cannot retry" do
      ungrouped =
        EhKsef.OpenAPI.operations()
        |> Enum.filter(&is_nil(&1.rate_limit.group))
        |> Enum.map(& &1.path)
        |> Enum.sort()

      # `GET /rate-limits` reports twelve categories and none of these. Every
      # authentication endpoint sits here, which is precisely where a 429 is fatal:
      # they consume single-use state, so this library never retries them. Their
      # limit is only ever knowable from `EhKsef.OpenAPI`, never from the live call.
      assert ungrouped == [
               "/auth/challenge",
               "/auth/ksef-token",
               "/auth/token/redeem",
               "/auth/token/refresh",
               "/auth/xades-signature",
               "/auth/{referenceNumber}",
               "/peppol/query",
               "/security/public-key-certificates"
             ]
    end
  end
end
