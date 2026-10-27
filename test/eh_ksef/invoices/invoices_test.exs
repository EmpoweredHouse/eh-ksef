defmodule EhKsef.InvoicesTest do
  use EhKsef.Case, async: true

  doctest EhKsef.Invoices.Export
  doctest EhKsef.Invoices.Metadata
  doctest EhKsef.Invoices.Page
  doctest EhKsef.Invoices.Query

  alias EhKsef.Invoices
  alias EhKsef.Invoices.{Export, Query}

  setup do
    filters =
      Query.new(
        subject_type: :subject2,
        date_from: ~U[2026-08-01 00:00:00Z],
        date_to: ~U[2026-08-31 23:59:59Z]
      )

    {:ok, session: %EhKsef.Session{access_token: "access-token"}, filters: filters}
  end

  defp invoice(ksef_number, storage_date) do
    %{
      "ksefNumber" => ksef_number,
      "invoiceNumber" => "FV/#{ksef_number}",
      "permanentStorageDate" => DateTime.to_iso8601(storage_date),
      "grossAmount" => 1230.0,
      "currency" => "PLN",
      "invoiceType" => "Vat"
    }
  end

  describe "filter vocabulary" do
    test ":seller and :buyer mean the same as KSeF's numbered subject types" do
      seller = Query.new(subject_type: :seller, date_from: ~U[2026-08-01 00:00:00Z])
      buyer = Query.new(subject_type: :buyer, date_from: ~U[2026-08-01 00:00:00Z])

      assert Query.to_params(seller)["subjectType"] == "Subject1"
      assert Query.to_params(buyer)["subjectType"] == "Subject2"

      # The numbered names stay valid; the aliases are for readers, not a migration.
      numbered = Query.new(subject_type: :subject1, date_from: ~U[2026-08-01 00:00:00Z])
      assert Query.to_params(numbered) == Query.to_params(seller)
    end

    test "a Date range covers the whole of both days" do
      filters =
        Query.new(subject_type: :buyer, date_from: ~D[2026-08-01], date_to: ~D[2026-08-31])

      params = Query.to_params(filters)

      assert params["dateRange"]["from"] == "2026-08-01T00:00:00Z"

      # Midnight as the end would silently exclude every invoice dated the 31st,
      # which is the whole reason a Date is not just passed straight through.
      assert params["dateRange"]["to"] =~ "2026-08-31T23:59:59"
    end

    test "a single-day Date range is not empty" do
      filters =
        Query.new(subject_type: :buyer, date_from: ~D[2026-08-15], date_to: ~D[2026-08-15])

      {from, to} = Query.range(filters)

      assert DateTime.compare(to, from) == :gt
      assert DateTime.diff(to, from, :second) > 86_000
    end

    test "still rejects a backwards Date range" do
      assert {:error, %EhKsef.Error{kind: :validation}} =
               Query.new_safe(
                 subject_type: :seller,
                 date_from: ~D[2026-09-10],
                 date_to: ~D[2026-09-01]
               )
    end

    test "rejects an unknown subject type rather than passing it through" do
      assert {:error, %NimbleOptions.ValidationError{key: :subject_type}} =
               Query.new_safe(subject_type: :vendor, date_from: ~U[2026-08-01 00:00:00Z])
    end
  end

  describe "get_and_parse/4" do
    @invoice_xml """
    <?xml version="1.0" encoding="UTF-8"?>
    <Faktura xmlns="http://crd.gov.pl/wzor/2023/06/29/12648/">
      <Fa>
        <KodWaluty>PLN</KodWaluty>
        <P_1>2026-09-01</P_1>
        <P_2>FV/2026/09/001</P_2>
        <P_15>1230.00</P_15>
      </Fa>
    </Faktura>
    """

    test "returns the XML alongside the parsed struct", ctx do
      stub_raw(@invoice_xml, content_type: "application/xml")

      assert {:ok, xml, invoice} =
               Invoices.get_and_parse(
                 ctx.config,
                 ctx.session,
                 "5265877635-20260901-01ABCDEF1234-7A"
               )

      assert invoice.number == "FV/2026/09/001"

      # The XML is the document KSeF issued; the struct covers the common path of a
      # schema with hundreds of optional elements. Returning only the struct would
      # quietly throw the document away.
      assert xml == @invoice_xml
    end

    test "surfaces a download failure without attempting to parse", ctx do
      stub_json(%{"title" => "Not Found"}, status: 404)

      assert {:error, %EhKsef.Error{kind: :not_found}} =
               Invoices.get_and_parse(ctx.config, ctx.session, "nope")
    end

    test "surfaces a parse failure as a parse failure", ctx do
      stub_raw("not xml at all", content_type: "application/xml")

      assert {:error, %EhKsef.Error{}} =
               Invoices.get_and_parse(
                 ctx.config,
                 ctx.session,
                 "5265877635-20260901-01ABCDEF1234-7A"
               )
    end
  end

  describe "Metadata.from_api/1's invoice type" do
    test "keeps a type this release does not know as KSeF's own word, and its code" do
      {:ok, known} = Invoices.Metadata.from_api(%{"ksefNumber" => "a", "invoiceType" => "KorZal"})

      {:ok, unknown} =
        Invoices.Metadata.from_api(%{"ksefNumber" => "b", "invoiceType" => "VatXyz"})

      {:ok, absent} = Invoices.Metadata.from_api(%{"ksefNumber" => "c"})

      assert {known.invoice_type, unknown.invoice_type, absent.invoice_type} ==
               {:advance_correction, {:unknown, "VatXyz"}, nil}

      assert Enum.map([known, unknown, absent], &Invoices.Metadata.invoice_type_code/1) ==
               ["KorZal", "VatXyz", nil]

      refute Invoices.Metadata.correction?(unknown)
      assert Invoices.Metadata.correction?(%{unknown | hash_of_corrected_invoice: "aGFzaA=="})
    end

    test "knows every kind KSeF's API declares, and the query's filter sends each" do
      declared =
        "priv/openapi/ksef-v2.json"
        |> File.read!()
        |> Jason.decode!()
        |> get_in(["components", "schemas", "InvoiceType", "enum"])

      assert Enum.sort(Map.values(Invoices.Metadata.invoice_type_codes())) == Enum.sort(declared)

      for {type, code} <- Invoices.Metadata.invoice_type_codes() do
        filters =
          Query.new(
            subject_type: :buyer,
            date_from: ~U[2026-08-01 00:00:00Z],
            invoice_types: [type]
          )

        assert %{"invoiceTypes" => [^code]} = Query.to_params(filters)
      end
    end
  end

  describe "query_metadata/4" do
    test "sends paging and the filter body", ctx do
      test_pid = self()

      stub_with(fn conn ->
        assert conn.request_path == "/v2/invoices/query/metadata"
        assert conn.query_string == "pageOffset=0&pageSize=25&sortOrder=Asc"

        {:ok, body, conn} = Conn.read_body(conn)
        send(test_pid, {:body, Jason.decode!(body)})

        Req.Test.json(conn, %{"invoices" => [], "hasMore" => false, "isTruncated" => false})
      end)

      assert {:ok, page} =
               Invoices.query_metadata(ctx.config, ctx.session, ctx.filters, page_size: 25)

      assert page.invoices == []

      assert_received {:body, body}
      assert body["subjectType"] == "Subject2"
      assert body["dateRange"]["dateType"] == "PermanentStorage"
      assert body["dateRange"]["from"] == "2026-08-01T00:00:00Z"
    end

    test "decodes invoices with Decimal amounts", ctx do
      stub_json(%{
        "invoices" => [invoice("5265877635-20260901-01ABCDEF1234-7A", ~U[2026-08-05 10:00:00Z])],
        "hasMore" => false,
        "isTruncated" => false
      })

      assert {:ok, page} = Invoices.query_metadata(ctx.config, ctx.session, ctx.filters)
      assert [metadata] = page.invoices
      assert %Decimal{} = metadata.gross_amount
      assert Decimal.equal?(metadata.gross_amount, Decimal.new("1230.0"))
    end

    test "accepts a keyword list instead of a Query struct", ctx do
      stub_json(%{"invoices" => [], "hasMore" => false})

      assert {:ok, _page} =
               Invoices.query_metadata(ctx.config, ctx.session,
                 subject_type: :subject1,
                 date_from: ~U[2026-08-01 00:00:00Z]
               )
    end

    test "rejects a backwards date range before making a request", ctx do
      # It cannot match anything, so catching it here saves a request and a
      # Polish error message.
      assert {:error, %EhKsef.Error{kind: :validation, message: message}} =
               EhKsef.Invoices.Query.new_safe(
                 subject_type: :subject1,
                 date_from: ~U[2026-09-01 00:00:00Z],
                 date_to: ~U[2026-08-01 00:00:00Z]
               )

      assert message =~ "is before date_from"
      _ = ctx
    end

    test "rejects an unknown invoice type before making a request", ctx do
      # Typed as a plain atom, an unknown type slipped through validation and blew
      # up with a KeyError while the request body was being built.
      assert {:error, %NimbleOptions.ValidationError{} = error} =
               EhKsef.Invoices.Query.new_safe(
                 subject_type: :subject1,
                 date_from: ~U[2026-08-01 00:00:00Z],
                 invoice_types: [:vat, :credit_note]
               )

      assert Exception.message(error) =~ "invoice_types"
      _ = ctx
    end

    test "rejects a page size outside the documented range", ctx do
      # pageSize on this endpoint is 10..250. KSeF refuses anything else with an
      # opaque code 21405 that names no parameter, so it is checked locally.
      assert {:error, %EhKsef.Error{kind: :validation, message: message}} =
               Invoices.query_metadata(ctx.config, ctx.session, ctx.filters, page_size: 5_000)

      assert message =~ "between 10 and 250"

      # Below the minimum is just as invalid as above the maximum — a bound that
      # is easy to get wrong, since most APIs allow 1.
      assert {:error, %EhKsef.Error{kind: :validation}} =
               Invoices.query_metadata(ctx.config, ctx.session, ctx.filters, page_size: 5)

      assert {:error, %EhKsef.Error{kind: :validation}} =
               Invoices.query_metadata(ctx.config, ctx.session, ctx.filters, page_size: 0)
    end

    test "rejects a date range wider than KSeF accepts, without making a request", ctx do
      # A 365-day window is answered by production with the same opaque
      # HTTP 400 code 21405 "Żądanie jest nieprawidłowe." that a bad page size
      # earns, naming no field. The stub flunks so that a regression here shows up
      # as a request that should never have left.
      stub_with(fn _conn -> flunk("query_metadata/4 sent a request for an over-wide range") end)

      filters =
        EhKsef.Invoices.Query.new(
          subject_type: :subject1,
          date_from: ~U[2026-01-01 00:00:00Z],
          date_to: ~U[2026-12-31 23:59:59Z]
        )

      assert {:error, %EhKsef.Error{kind: :validation, message: message}} =
               Invoices.query_metadata(ctx.config, ctx.session, filters)

      assert message =~ "at most 89 days apart"
      assert message =~ "date_from"
      assert message =~ "date_to"
    end

    test "accepts the widest range KSeF allows", ctx do
      # Exactly 89 days is the window `stream_metadata/4` itself sends, so the
      # guard must not reject it.
      stub_json(%{"invoices" => [], "hasMore" => false})

      filters =
        EhKsef.Invoices.Query.new(
          subject_type: :subject1,
          date_from: ~U[2026-01-01 00:00:00Z],
          date_to: ~U[2026-03-31 00:00:00Z]
        )

      assert {:ok, _page} = Invoices.query_metadata(ctx.config, ctx.session, filters)
    end

    test "leaves an open-ended range to KSeF", ctx do
      # Without a `date_to` there is no width to measure, and whether KSeF applies
      # the rule at all in that case is unverified — so the request goes out.
      stub_json(%{"invoices" => [], "hasMore" => false})

      filters =
        EhKsef.Invoices.Query.new(subject_type: :subject1, date_from: ~U[2020-01-01 00:00:00Z])

      assert {:ok, _page} = Invoices.query_metadata(ctx.config, ctx.session, filters)
    end

    test "accepts a page size the old validation wrongly rejected", ctx do
      # 101..250 is valid on this endpoint; an earlier cap of 100 refused it.
      stub_json(%{"invoices" => [], "hasMore" => false})

      assert {:ok, _page} =
               Invoices.query_metadata(ctx.config, ctx.session, ctx.filters, page_size: 250)
    end

    test "rejects invalid filters before making a request", ctx do
      assert_raise NimbleOptions.ValidationError, fn ->
        Invoices.query_metadata(ctx.config, ctx.session, subject_type: :nonsense)
      end
    end
  end

  describe "stream_metadata/4 paging" do
    test "follows hasMore by advancing the offset", ctx do
      stub_with(fn conn ->
        offset =
          conn.query_string
          |> URI.decode_query()
          |> Map.fetch!("pageOffset")
          |> String.to_integer()

        if offset < 2 do
          Req.Test.json(conn, %{
            "invoices" => [invoice("inv-#{offset}", ~U[2026-08-05 10:00:00Z])],
            "hasMore" => true,
            "isTruncated" => false
          })
        else
          Req.Test.json(conn, %{"invoices" => [], "hasMore" => false, "isTruncated" => false})
        end
      end)

      numbers =
        ctx.config
        |> Invoices.stream_metadata(ctx.session, ctx.filters)
        |> Enum.map(& &1.ksef_number)

      assert numbers == ["inv-0", "inv-1"]
    end

    test "re-anchors the date range when truncated instead of advancing the offset", ctx do
      # The 10 000-record cap: advancing the offset cannot reach the rest, so the
      # stream must move dateRange.from forward and reset the offset.
      test_pid = self()

      stub_with(fn conn ->
        {:ok, body, conn} = Conn.read_body(conn)
        decoded = Jason.decode!(body)
        query = URI.decode_query(conn.query_string)
        send(test_pid, {:request, decoded["dateRange"]["from"], query["pageOffset"]})

        case decoded["dateRange"]["from"] do
          "2026-08-01T00:00:00Z" ->
            Req.Test.json(conn, %{
              "invoices" => [invoice("first", ~U[2026-08-10 10:00:00Z])],
              "hasMore" => true,
              "isTruncated" => true
            })

          _reanchored ->
            Req.Test.json(conn, %{
              "invoices" => [invoice("second", ~U[2026-08-20 10:00:00Z])],
              "hasMore" => false,
              "isTruncated" => false
            })
        end
      end)

      numbers =
        ctx.config
        |> Invoices.stream_metadata(ctx.session, ctx.filters)
        |> Enum.map(& &1.ksef_number)

      assert numbers == ["first", "second"]

      assert_received {:request, "2026-08-01T00:00:00Z", "0"}
      # Re-anchored to the newest record seen, with the offset reset.
      assert_received {:request, "2026-08-10T10:00:00Z", "0"}
    end

    test "stops rather than looping when a truncated page yields no cursor", ctx do
      count = :counters.new(1, [])

      stub_with(fn conn ->
        :counters.add(count, 1, 1)
        # Truncated, but no dates: re-anchoring is impossible.
        Req.Test.json(conn, %{
          "invoices" => [%{"ksefNumber" => "no-date"}],
          "hasMore" => true,
          "isTruncated" => true
        })
      end)

      numbers =
        ctx.config
        |> Invoices.stream_metadata(ctx.session, ctx.filters)
        |> Enum.map(& &1.ksef_number)

      assert numbers == ["no-date"]
      assert :counters.get(count, 1) == 1
    end

    test "never moves the cursor backwards", ctx do
      stub_with(fn conn ->
        {:ok, body, conn} = Conn.read_body(conn)
        from = Jason.decode!(body)["dateRange"]["from"]

        # An out-of-order record dated *before* the window start would move a naive
        # cursor backwards and loop forever.
        assert from == "2026-08-01T00:00:00Z"

        Req.Test.json(conn, %{
          "invoices" => [invoice("stale", ~U[2026-07-01 10:00:00Z])],
          "hasMore" => true,
          "isTruncated" => true
        })
      end)

      assert ["stale"] =
               ctx.config
               |> Invoices.stream_metadata(ctx.session, ctx.filters)
               |> Enum.map(& &1.ksef_number)
    end

    test "chunks a range wider than KSeF accepts", ctx do
      test_pid = self()

      filters =
        Query.new(
          subject_type: :subject1,
          date_from: ~U[2026-01-01 00:00:00Z],
          date_to: ~U[2026-12-31 23:59:59Z]
        )

      stub_with(fn conn ->
        {:ok, body, conn} = Conn.read_body(conn)
        range = Jason.decode!(body)["dateRange"]
        send(test_pid, {:window, range["from"], range["to"]})

        Req.Test.json(conn, %{"invoices" => [], "hasMore" => false, "isTruncated" => false})
      end)

      Enum.to_list(Invoices.stream_metadata(ctx.config, ctx.session, filters))

      assert_received {:window, "2026-01-01T00:00:00Z", to}
      # 89 days, the widest range KSeF accepts.
      assert to == "2026-03-31T00:00:00Z"
      assert_received {:window, "2026-03-31T00:00:00Z", _next}
    end

    test "an empty page ends the window even when hasMore says otherwise", ctx do
      # This is the runaway: with `hasMore: true` and no invoices the offset never
      # advanced, so the identical request repeated 10 000 times.
      count = :counters.new(1, [])

      stub_with(fn conn ->
        :counters.add(count, 1, 1)
        Req.Test.json(conn, %{"invoices" => [], "hasMore" => true, "isTruncated" => false})
      end)

      assert [] =
               ctx.config
               |> Invoices.stream_metadata(ctx.session, ctx.filters)
               |> Enum.to_list()

      assert :counters.get(count, 1) == 1
    end

    test "an open-ended range still terminates", ctx do
      # Without a :date_to, and with no high-water mark, the walk used to advance
      # through empty windows until the internal page cap — 10 000 requests.
      count = :counters.new(1, [])

      stub_with(fn conn ->
        :counters.add(count, 1, 1)
        Req.Test.json(conn, %{"invoices" => [], "hasMore" => false, "isTruncated" => false})
      end)

      filters =
        Query.new(
          subject_type: :subject1,
          date_from: DateTime.add(DateTime.utc_now(), -30, :day)
        )

      assert [] =
               ctx.config
               |> Invoices.stream_metadata(ctx.session, filters)
               |> Enum.to_list()

      # One window covers 30 days; the walk must stop at "now".
      assert :counters.get(count, 1) == 1
    end

    test "is lazy — taking a few does not fetch everything", ctx do
      count = :counters.new(1, [])

      stub_with(fn conn ->
        :counters.add(count, 1, 1)

        Req.Test.json(conn, %{
          "invoices" =>
            Enum.map(
              1..5,
              &invoice("inv-#{:counters.get(count, 1)}-#{&1}", ~U[2026-08-05 10:00:00Z])
            ),
          "hasMore" => true,
          "isTruncated" => false
        })
      end)

      taken =
        ctx.config
        |> Invoices.stream_metadata(ctx.session, ctx.filters)
        |> Enum.take(3)

      assert length(taken) == 3
      assert :counters.get(count, 1) == 1
    end

    test "raises rather than silently ending the stream on an API error", ctx do
      # Swallowing this would look exactly like "no more invoices", which is the
      # one failure mode a sync library must not have.
      stub_json(%{"title" => "Unauthorized"}, status: 401)

      assert_raise EhKsef.Error, ~r/unauthorized/, fn ->
        ctx.config
        |> Invoices.stream_metadata(ctx.session, ctx.filters)
        |> Enum.to_list()
      end
    end

    test "stop_at_hwm stops at the high-water mark", ctx do
      test_pid = self()

      filters =
        Query.new(
          subject_type: :subject1,
          date_from: ~U[2026-01-01 00:00:00Z],
          date_to: ~U[2026-12-31 23:59:59Z]
        )

      stub_with(fn conn ->
        {:ok, body, conn} = Conn.read_body(conn)
        send(test_pid, {:window, Jason.decode!(body)["dateRange"]["from"]})

        Req.Test.json(conn, %{
          "invoices" => [],
          "hasMore" => false,
          "isTruncated" => false,
          "permanentStorageHwmDate" => "2026-02-01T00:00:00Z"
        })
      end)

      Enum.to_list(Invoices.stream_metadata(ctx.config, ctx.session, filters, stop_at_hwm: true))

      assert_received {:window, "2026-01-01T00:00:00Z"}
      # The first window already runs past the high-water mark, so it stops there.
      refute_received {:window, _another}
    end
  end

  describe "a read longer than the access token" do
    # KSeF's access token lasts minutes; a first sync under its request limits lasts
    # hours. A 401 partway through must not end the read as a refused credential.

    setup do
      now = DateTime.utc_now()

      session = %EhKsef.Session{
        access_token: "old-access",
        access_token_valid_until: DateTime.add(now, 3600),
        refresh_token: "refresh",
        refresh_token_valid_until: DateTime.add(now, 7 * 86_400)
      }

      {:ok,
       session: session, expiring: %{session | access_token_valid_until: DateTime.add(now, 10)}}
    end

    # Answers KSeF's way: a refresh mints "new-access", and `reads` decides what a read
    # sent with a given token gets. Every request is reported to the test, in order.
    defp stub_ksef(reads) do
      test_pid = self()

      stub_with(fn conn ->
        ["Bearer " <> token] = Conn.get_req_header(conn, "authorization")
        send(test_pid, {:sent, conn.method, conn.request_path, token})

        case conn.request_path do
          "/v2/auth/token/refresh" ->
            Req.Test.json(conn, %{
              "accessToken" => %{
                "token" => "new-access",
                "validUntil" => DateTime.to_iso8601(DateTime.add(DateTime.utc_now(), 900))
              }
            })

          _read ->
            reads.(conn, token)
        end
      end)
    end

    defp unauthorized(conn),
      do: conn |> Conn.put_status(401) |> Req.Test.json(%{"title" => "Unauthorized"})

    defp metadata_page(conn, offset) do
      Req.Test.json(conn, %{
        "invoices" => [invoice("inv-#{offset}", ~U[2026-08-05 10:00:00Z])],
        "hasMore" => offset == 0,
        "isTruncated" => false
      })
    end

    defp offset(conn),
      do:
        conn.query_string |> URI.decode_query() |> Map.fetch!("pageOffset") |> String.to_integer()

    defp sent do
      receive do
        {:sent, method, path, token} -> [{method, path, token} | sent()]
      after
        0 -> []
      end
    end

    test "the stream refreshes a token about to expire, and keeps the new one", ctx do
      stub_ksef(fn conn, "new-access" -> metadata_page(conn, offset(conn)) end)

      numbers =
        ctx.config
        |> Invoices.stream_metadata(ctx.expiring, ctx.filters)
        |> Enum.map(& &1.ksef_number)

      assert numbers == ["inv-0", "inv-1"]

      assert sent() == [
               {"POST", "/v2/auth/token/refresh", "refresh"},
               {"POST", "/v2/invoices/query/metadata", "new-access"},
               {"POST", "/v2/invoices/query/metadata", "new-access"}
             ]
    end

    test "the stream refreshes after a 401 and sends that page again", ctx do
      stub_ksef(fn
        conn, "old-access" ->
          if offset(conn) == 0, do: metadata_page(conn, 0), else: unauthorized(conn)

        conn, "new-access" ->
          metadata_page(conn, offset(conn))
      end)

      numbers =
        ctx.config
        |> Invoices.stream_metadata(ctx.session, ctx.filters)
        |> Enum.map(& &1.ksef_number)

      assert numbers == ["inv-0", "inv-1"]

      assert sent() == [
               {"POST", "/v2/invoices/query/metadata", "old-access"},
               {"POST", "/v2/invoices/query/metadata", "old-access"},
               {"POST", "/v2/auth/token/refresh", "refresh"},
               {"POST", "/v2/invoices/query/metadata", "new-access"}
             ]
    end

    test "a 401 the refresh does not cure is raised, after one refresh", ctx do
      stub_ksef(fn conn, _token -> unauthorized(conn) end)

      error =
        assert_raise EhKsef.Error, fn ->
          ctx.config |> Invoices.stream_metadata(ctx.session, ctx.filters) |> Enum.to_list()
        end

      assert EhKsef.Error.reauth_required?(error)

      assert Enum.map(sent(), &elem(&1, 2)) == ["old-access", "refresh", "new-access"]
    end

    test "a token refreshed just before the page is not refreshed again on its 401", ctx do
      stub_ksef(fn conn, _token -> unauthorized(conn) end)

      assert {:error, %EhKsef.Error{kind: :unauthorized}} =
               Invoices.get(ctx.config, ctx.expiring, "5265877635-20260901-01ABCDEF1234-7A")

      assert Enum.map(sent(), &elem(&1, 2)) == ["refresh", "new-access"]
    end

    test "a refused refresh is the error the caller sees", ctx do
      test_pid = self()

      stub_with(fn conn ->
        send(test_pid, {:sent, conn.method, conn.request_path, nil})

        case conn.request_path do
          "/v2/auth/token/refresh" ->
            conn
            |> Conn.put_status(400)
            |> Req.Test.json(%{
              "exception" => %{
                "exceptionDetailList" => [
                  %{"exceptionCode" => 21_301, "exceptionDescription" => "Brak autoryzacji."}
                ]
              }
            })

          _read ->
            unauthorized(conn)
        end
      end)

      assert {:error, %EhKsef.Error{} = error} =
               Invoices.get(ctx.config, ctx.session, "5265877635-20260901-01ABCDEF1234-7A")

      assert error.status == 400
      # Sent once: a refresh spends authentication state, so it is never retried.
      assert Enum.map(sent(), &elem(&1, 1)) == [
               "/v2/invoices/ksef/5265877635-20260901-01ABCDEF1234-7A",
               "/v2/auth/token/refresh"
             ]
    end

    test "a failed refresh does not stop a token that has not yet expired", ctx do
      test_pid = self()
      xml = "<Faktura/>"

      stub_with(fn conn ->
        ["Bearer " <> token] = Conn.get_req_header(conn, "authorization")
        send(test_pid, {:sent, conn.method, conn.request_path, token})

        case conn.request_path do
          "/v2/auth/token/refresh" ->
            conn |> Conn.put_status(503) |> Req.Test.json(%{})

          _read ->
            conn |> Conn.put_resp_content_type("application/xml") |> Conn.send_resp(200, xml)
        end
      end)

      assert {:ok, ^xml} = Invoices.get(ctx.config, ctx.expiring, "ksef-number")
      assert Enum.map(sent(), &elem(&1, 2)) == ["refresh", "old-access"]
    end

    test "get/3 refreshes after a 401 and downloads again", ctx do
      xml = "<Faktura/>"

      stub_ksef(fn
        conn, "old-access" ->
          unauthorized(conn)

        conn, "new-access" ->
          conn |> Conn.put_resp_content_type("application/xml") |> Conn.send_resp(200, xml)
      end)

      assert {:ok, ^xml} = Invoices.get(ctx.config, ctx.session, "ksef-number")

      assert sent() == [
               {"GET", "/v2/invoices/ksef/ksef-number", "old-access"},
               {"POST", "/v2/auth/token/refresh", "refresh"},
               {"GET", "/v2/invoices/ksef/ksef-number", "new-access"}
             ]
    end

    test "a session without a refresh token is used as given, and its 401 returned", ctx do
      stub_ksef(fn conn, _token -> unauthorized(conn) end)
      session = %{ctx.expiring | refresh_token: nil}

      assert {:error, %EhKsef.Error{kind: :unauthorized}} =
               Invoices.get(ctx.config, session, "ksef-number")

      assert sent() == [{"GET", "/v2/invoices/ksef/ksef-number", "old-access"}]
    end

    test "a refresh token past its life is not spent", ctx do
      stub_ksef(fn conn, _token -> unauthorized(conn) end)
      session = %{ctx.expiring | refresh_token_valid_until: DateTime.add(DateTime.utc_now(), -1)}

      assert {:error, %EhKsef.Error{kind: :unauthorized}} =
               Invoices.get(ctx.config, session, "ksef-number")

      assert sent() == [{"GET", "/v2/invoices/ksef/ksef-number", "old-access"}]
    end
  end

  describe "get/3" do
    test "returns the invoice XML untouched", ctx do
      xml = ~s(<?xml version="1.0"?><Faktura><P_1>2026-09-01</P_1></Faktura>)

      stub_with(fn conn ->
        assert conn.request_path == "/v2/invoices/ksef/5265877635-20260901-01ABCDEF1234-7A"

        conn
        |> Conn.put_resp_content_type("application/xml")
        |> Conn.send_resp(200, xml)
      end)

      assert {:ok, ^xml} =
               Invoices.get(ctx.config, ctx.session, "5265877635-20260901-01ABCDEF1234-7A")
    end

    test "surfaces a not-found error", ctx do
      stub_json(%{"title" => "Not Found"}, status: 404)

      assert {:error, %EhKsef.Error{kind: :not_found}} =
               Invoices.get(ctx.config, ctx.session, "missing")
    end
  end

  describe "export/4" do
    setup %{config: config} do
      {certificate, _key} = EhKsef.KeyStore.Static.self_signed(:symmetric_key_encryption)
      :ok = EhKsef.KeyStore.Static.put_certificates([certificate])

      {:ok, config: %{config | key_store: EhKsef.KeyStore.Static}}
    end

    test "sends the encryption parameters but never the raw key", ctx do
      test_pid = self()

      stub_with(fn conn ->
        assert conn.request_path == "/v2/invoices/exports"
        {:ok, body, conn} = Conn.read_body(conn)
        send(test_pid, {:raw, body, Jason.decode!(body)})

        conn |> Conn.put_status(201) |> Req.Test.json(%{"referenceNumber" => "20260901-EX-ABC"})
      end)

      assert {:ok, export} = Invoices.export(ctx.config, ctx.session, ctx.filters)

      assert export.reference_number == "20260901-EX-ABC"

      # KSeF does not store the key, so an export that did not hand it back would
      # be an unreadable package with no way to notice until decryption.
      assert %EhKsef.Crypto.Encryption{} = export.encryption

      assert_received {:raw, raw, body}
      assert body["encryption"]["encryptedSymmetricKey"]
      assert body["encryption"]["initializationVector"]
      refute raw =~ Base.encode64(export.encryption.key)
    end

    test "rejects a date range wider than KSeF accepts, without making a request", ctx do
      # `POST /invoices/exports` nests the same `InvoiceQueryFilters` schema as
      # `POST /invoices/query/metadata`, where a wider range earns an opaque
      # code 21405. The stub flunks so a regression shows up as a request that
      # should never have left.
      stub_with(fn _conn -> flunk("export/4 sent a request for an over-wide range") end)

      filters =
        EhKsef.Invoices.Query.new(
          subject_type: :subject1,
          date_from: ~U[2026-01-01 00:00:00Z],
          date_to: ~U[2026-12-31 23:59:59Z]
        )

      assert {:error, %EhKsef.Error{kind: :validation, message: message}} =
               Invoices.export(ctx.config, ctx.session, filters)

      assert message =~ "at most 89 days apart"
    end

    test "a status poll on an export keeps its key", ctx do
      stub_with(fn conn ->
        case conn.method do
          "POST" ->
            conn
            |> Conn.put_status(201)
            |> Req.Test.json(%{"referenceNumber" => "20260901-EX-ABC"})

          "GET" ->
            Req.Test.json(conn, %{"status" => %{"code" => 200, "description" => "Zakończony"}})
        end
      end)

      assert {:ok, export} = Invoices.export(ctx.config, ctx.session, ctx.filters)
      assert {:ok, refreshed} = Invoices.export_status(ctx.config, ctx.session, export)

      # Refreshing status must not drop the only copy of the key in existence.
      assert refreshed.encryption == export.encryption
      assert refreshed.status_code == 200
    end

    test "await_export returns once the package is ready", ctx do
      count = :counters.new(1, [])

      stub_with(fn conn ->
        :counters.add(count, 1, 1)

        if :counters.get(count, 1) < 2 do
          Req.Test.json(conn, %{"status" => %{"code" => 150, "description" => "W trakcie"}})
        else
          Req.Test.json(conn, %{
            "status" => %{"code" => 200, "description" => "Zakończony"},
            "package" => %{
              "invoiceCount" => 1,
              "isTruncated" => false,
              "parts" => [%{"ordinalNumber" => 1, "url" => "https://example.test/1"}]
            }
          })
        end
      end)

      export = %Export{reference_number: "20260901-EX-ABC"}

      assert {:ok, ready} =
               Invoices.await_export(ctx.config, ctx.session, export, interval: 1, timeout: 1_000)

      assert Export.ready?(ready)
    end

    test "await_export reports a failure with KSeF's code", ctx do
      stub_json(%{"status" => %{"code" => 500, "description" => "Błąd generowania"}})

      export = %Export{reference_number: "20260901-EX-ABC"}

      assert {:error, %EhKsef.Error{code: 500, message: "Błąd generowania"}} =
               Invoices.await_export(ctx.config, ctx.session, export, interval: 1, timeout: 5_000)
    end
  end
end
