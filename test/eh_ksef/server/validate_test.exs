defmodule EhKsef.Server.ValidateTest do
  @moduledoc """
  Request validation, exercised through the router so the plug ordering is part of what
  is under test.
  """

  # Not async: the router reads a globally registered session server.
  use EhKsef.Case, async: false

  import Plug.Test

  alias EhKsef.Server.Router

  doctest EhKsef.Server.Schema
  doctest EhKsef.Server.Validate

  @api_key "test-api-key"

  setup %{config: config} do
    {token_certificate, _token_key} = EhKsef.KeyStore.Static.self_signed(:ksef_token_encryption)

    {symmetric_certificate, _symmetric_key} =
      EhKsef.KeyStore.Static.self_signed(:symmetric_key_encryption)

    Application.put_env(:eh_ksef, EhKsef.KeyStore.Static,
      certificates: [token_certificate, symmetric_certificate]
    )

    on_exit(fn -> Application.delete_env(:eh_ksef, EhKsef.KeyStore.Static) end)

    config = %{config | key_store: EhKsef.KeyStore.Static}
    key = EhKsef.Server.Endpoint.session_key()

    :ok =
      EhKsef.TokenStore.put(config, key, %EhKsef.Session{
        access_token: "access-token",
        access_token_valid_until: DateTime.add(DateTime.utc_now(), 3600),
        context: EhKsef.Context.nip("5265877635")
      })

    credential = EhKsef.Credential.KsefToken.new(nip: "5265877635", token: "tk")

    {:ok, pid} =
      EhKsef.Session.Server.ensure_started(key: key, config: config, credential: credential)

    on_exit(fn ->
      if Process.alive?(pid), do: Process.exit(pid, :kill)
      EhKsef.TokenStore.delete(config, key)
    end)

    {:ok, config: config, opts: Router.init(config: config, api_key: @api_key)}
  end

  defp call(conn, opts), do: Router.call(conn, opts)
  defp authorized(conn), do: Conn.put_req_header(conn, "authorization", "Bearer " <> @api_key)

  defp post_json(body, opts) do
    conn(:post, "/v1/invoices/query", Jason.encode!(body))
    |> Conn.put_req_header("content-type", "application/json")
    |> authorized()
    |> call(opts)
  end

  defp valid_filters do
    %{
      "subject_type" => "subject2",
      "date_range" => %{"date_type" => "permanent_storage", "from" => "2026-08-01T00:00:00Z"}
    }
  end

  defp stub_page do
    stub_with(fn upstream ->
      Req.Test.json(upstream, %{"invoices" => [], "hasMore" => false, "isTruncated" => false})
    end)
  end

  describe "the XML body is never consumed" do
    test "an invoice still reaches the route intact", %{opts: opts} do
      # The single most likely way this plug could break the service: `Plug.Parsers`
      # passes XML through unread, and anything that reads it here takes it away from
      # the route. If this fails, `POST /v1/invoices` is broken.
      invoice = "<Faktura><P_2>FV/2026/09/001</P_2></Faktura>"
      test_pid = self()

      stub_with(fn upstream ->
        if upstream.request_path =~ "invoices" and upstream.method == "POST" do
          {:ok, body, _upstream} = Plug.Conn.read_body(upstream)
          send(test_pid, {:upstream_body, Jason.decode!(body)})
        end

        Req.Test.json(upstream, %{"referenceNumber" => "20260901-EI-ABC"})
      end)

      conn =
        conn(:post, "/v1/invoices", invoice)
        |> Conn.put_req_header("content-type", "application/xml")
        |> authorized()
        |> call(opts)

      refute conn.status == 400, "the validator rejected or swallowed the XML body"

      # The library encrypts the invoice before sending it, so the plaintext is not on
      # the wire. `invoiceSize` is computed from what the route received, which makes it
      # the exact evidence wanted here: every byte arrived, none were consumed.
      assert_received {:upstream_body, sent}
      assert sent["invoiceSize"] == byte_size(invoice)
      assert sent["encryptedInvoiceContent"] not in [nil, ""]
    end

    test "an empty body is still the route's own 400, with its own message", %{opts: opts} do
      conn =
        conn(:post, "/v1/invoices", "")
        |> Conn.put_req_header("content-type", "application/xml")
        |> authorized()
        |> call(opts)

      assert conn.status == 400
      # `EhKsef.Server.Send` produces this, not the validator.
      assert Jason.decode!(conn.resp_body)["detail"] =~ "invoice XML"
    end
  end

  describe "ordering" do
    test "an unauthenticated bad request is 401, not 400", %{opts: opts} do
      # Validating before authenticating would tell an anonymous caller what the body
      # should look like.
      conn =
        conn(:post, "/v1/invoices/query", Jason.encode!(%{"subject_type" => 5}))
        |> Conn.put_req_header("content-type", "application/json")
        |> call(opts)

      assert conn.status == 401
    end

    test "an unknown route is still 404, not 400", %{opts: opts} do
      conn = conn(:get, "/v1/nope") |> authorized() |> call(opts)

      assert conn.status == 404
      assert %{"title" => "not_found"} = Jason.decode!(conn.resp_body)
    end
  end

  describe "body validation" do
    test "rejects a wrong type with a Problem naming the field", %{opts: opts} do
      conn =
        post_json(
          %{"subject_type" => 5, "date_range" => %{"from" => "2026-08-01T00:00:00Z"}},
          opts
        )

      assert conn.status == 400
      assert ["application/problem+json" <> _charset] = Conn.get_resp_header(conn, "content-type")
      assert %{"title" => "validation", "detail" => detail} = body = Jason.decode!(conn.resp_body)
      assert detail =~ "subject_type"
      # The Problem schema declares `trace_id`, and the router's own problems emit it.
      # A `traceId` here would make this plug the one endpoint that answers off-contract.
      assert Map.has_key?(body, "trace_id")
      refute Map.has_key?(body, "traceId")
    end

    test "an unknown HTTP method reaches the router's 404 instead of raising", %{opts: opts} do
      # This plug runs before `:dispatch` and `plug :match` sets `plug_route` for the
      # catch-all too, so it sees every method. Deriving an atom from the method name
      # turned `ZZQUERY /healthz` into a 500. `/healthz` is public, so `:authenticate`
      # does not halt it first.
      conn = call(conn("ZZQUERY", "/healthz"), opts)

      assert conn.status == 404
    end

    test "rejects a missing required field", %{opts: opts} do
      conn = post_json(%{"date_range" => %{"from" => "2026-08-01T00:00:00Z"}}, opts)

      assert conn.status == 400
      assert Jason.decode!(conn.resp_body)["detail"] =~ "subject_type is required"
    end

    test "rejects a nested required field by its full path", %{opts: opts} do
      conn = post_json(%{"subject_type" => "subject2", "date_range" => %{}}, opts)

      assert conn.status == 400
      assert Jason.decode!(conn.resp_body)["detail"] =~ "date_range.from is required"
    end

    test "rejects a timestamp the parser would also reject", %{opts: opts} do
      # Parity with `EhKsef.Util.parse_datetime/1` is the reason the validator is
      # hand-rolled rather than a library with its own date-time regex.
      conn =
        post_json(
          %{"subject_type" => "subject2", "date_range" => %{"from" => "last Tuesday"}},
          opts
        )

      assert conn.status == 400
      assert Jason.decode!(conn.resp_body)["detail"] =~ "ISO 8601"
    end

    test "reports every problem at once", %{opts: opts} do
      conn = post_json(%{"date_range" => %{"from" => "nope"}}, opts)

      assert conn.status == 400
      assert %{"errors" => errors} = Jason.decode!(conn.resp_body)
      assert length(errors) >= 2
    end

    test "leaves semantic validation to Params", %{opts: opts} do
      # A well-typed but unknown enum member is the schema's business too, but the point
      # is that both paths render the same error shape.
      conn =
        post_json(
          %{"subject_type" => "everyone", "date_range" => %{"from" => "2026-08-01T00:00:00Z"}},
          opts
        )

      assert conn.status == 400
      assert %{"title" => "validation"} = Jason.decode!(conn.resp_body)
    end

    test "accepts a valid body", %{opts: opts} do
      stub_page()

      assert post_json(valid_filters(), opts).status == 200
    end

    test "ignores unknown properties, because KSeF adds fields", %{opts: opts} do
      stub_page()

      body = Map.put(valid_filters(), "something_ksef_added_later", "value")

      assert post_json(body, opts).status == 200
    end
  end

  describe "paging leniency is preserved" do
    test "a non-numeric pageSize is still a 200", %{opts: opts} do
      # Pinned deliberately: `integer_param/3` falls back to the default rather than
      # failing a search, and an existing regression test depends on it.
      stub_page()

      assert post_json(Map.put(valid_filters(), "page_size", "abc"), opts).status == 200
    end

    test "an integer pageSize is accepted", %{opts: opts} do
      stub_page()

      assert post_json(Map.put(valid_filters(), "page_size", 25), opts).status == 200
    end
  end

  describe "query parameters" do
    test "rejects a formCode the service would otherwise silently ignore", %{opts: opts} do
      # This used to fall through to FA(3) — issuing a legal document under a schema
      # the caller did not ask for.
      conn =
        conn(:post, "/v1/invoices?form_code=nonsense", "<Faktura/>")
        |> Conn.put_req_header("content-type", "application/xml")
        |> authorized()
        |> call(opts)

      assert conn.status == 400
      assert Jason.decode!(conn.resp_body)["detail"] =~ "form_code"
    end

    test "rejects a wait value that was previously read as false", %{opts: opts} do
      conn =
        conn(:post, "/v1/invoices?wait=yes", "<Faktura/>")
        |> Conn.put_req_header("content-type", "application/xml")
        |> authorized()
        |> call(opts)

      assert conn.status == 400
      assert Jason.decode!(conn.resp_body)["detail"] =~ "wait"
    end

    test "accepts the documented values", %{opts: opts} do
      stub_with(fn upstream ->
        Req.Test.json(upstream, %{"referenceNumber" => "20260901-EI-A"})
      end)

      conn =
        conn(:post, "/v1/invoices?wait=false&form_code=FA_RR", "<Faktura/>")
        |> Conn.put_req_header("content-type", "application/xml")
        |> authorized()
        |> call(opts)

      refute conn.status == 400
    end
  end

  describe "malformed JSON" do
    test "is answered with a Problem document, not a bare Plug error", %{opts: opts} do
      # `Plug.Parsers` raises, and `Plug.ErrorHandler` renders the response and then
      # re-raises so the failure still reaches logging. The web server sends what was
      # rendered; here the rendered response is read off the test adapter, because the
      # re-raise means there is no conn to return.
      assert_raise Plug.Parsers.ParseError, fn ->
        conn(:post, "/v1/invoices/query", "{not json")
        |> Conn.put_req_header("content-type", "application/json")
        |> authorized()
        |> call(opts)
      end

      assert_received {_ref, {status, headers, body}}
      assert status == 400
      assert {"content-type", "application/problem+json; charset=utf-8"} in headers
      assert %{"title" => "validation", "status" => 400} = Jason.decode!(body)
    end
  end
end
