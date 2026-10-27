defmodule EhKsef.ServerTest do
  # Not async: the router reads a globally registered session server.
  use EhKsef.Case, async: false

  import Plug.Test

  doctest EhKsef.Server
  doctest EhKsef.Server.Params

  alias EhKsef.Server.{Params, Router}

  @api_key "test-api-key"

  setup %{config: config} do
    {certificate, _key} = EhKsef.KeyStore.Static.self_signed(:ksef_token_encryption)
    Application.put_env(:eh_ksef, EhKsef.KeyStore.Static, certificates: [certificate])
    on_exit(fn -> Application.delete_env(:eh_ksef, EhKsef.KeyStore.Static) end)

    config = %{config | key_store: EhKsef.KeyStore.Static}

    # A session server the router can find, pre-seeded so no authentication runs.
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

  describe "authentication" do
    test "healthz is open, so a load balancer can reach it", %{opts: opts} do
      conn = call(conn(:get, "/healthz"), opts)

      assert conn.status == 200
      assert %{"status" => "ok", "version" => _version} = Jason.decode!(conn.resp_body)
    end

    test "every other route requires the API key", %{opts: opts} do
      conn = call(conn(:get, "/v1/status"), opts)

      assert conn.status == 401
      assert ["application/problem+json" <> _charset] = Conn.get_resp_header(conn, "content-type")
      assert %{"title" => "unauthorized"} = Jason.decode!(conn.resp_body)
    end

    test "rejects a wrong key", %{opts: opts} do
      conn =
        conn(:get, "/v1/status")
        |> Conn.put_req_header("authorization", "Bearer wrong")
        |> call(opts)

      assert conn.status == 401
    end

    test "refuses to serve anything when no API key is configured", %{config: config} do
      # A deployment that forgets the key must fail, not serve the taxpayer's
      # session to anyone who can reach the port. `EhKsef.Server.Endpoint` refuses to
      # start without one; this is the last line of defence.
      opts = Router.init(config: config, api_key: nil)
      conn = call(conn(:get, "/v1/status"), opts)

      assert conn.status == 500
      assert %{"title" => "server_error"} = Jason.decode!(conn.resp_body)
    end

    test "accepts the right key", %{opts: opts} do
      conn = conn(:get, "/v1/status") |> authorized() |> call(opts)

      assert conn.status == 200
      assert %{"context" => %{"value" => "5265877635"}} = Jason.decode!(conn.resp_body)
    end
  end

  describe "routes" do
    test "queries invoice metadata", %{opts: opts} do
      stub_with(fn upstream ->
        assert upstream.request_path == "/v2/invoices/query/metadata"

        Req.Test.json(upstream, %{
          "invoices" => [%{"ksefNumber" => "5265877635-20260901-01ABCDEF1234-7A"}],
          "hasMore" => false,
          "isTruncated" => false
        })
      end)

      body =
        Jason.encode!(%{
          "subject_type" => "subject2",
          "date_range" => %{"date_type" => "permanent_storage", "from" => "2026-08-01T00:00:00Z"}
        })

      conn =
        conn(:post, "/v1/invoices/query", body)
        |> Conn.put_req_header("content-type", "application/json")
        |> authorized()
        |> call(opts)

      assert conn.status == 200
      assert %{"invoices" => [invoice], "has_more" => false} = Jason.decode!(conn.resp_body)
      assert invoice["ksef_number"] == "5265877635-20260901-01ABCDEF1234-7A"
    end

    test "renders an invoice type this release does not know as KSeF's own word",
         %{opts: opts} do
      stub_with(fn upstream ->
        Req.Test.json(upstream, %{
          "invoices" => [
            %{"ksefNumber" => "5265877635-20260901-01ABCDEF1234-7A", "invoiceType" => "Kor"},
            %{"ksefNumber" => "5265877635-20260901-01ABCDEF1234-7B", "invoiceType" => "VatXyz"}
          ],
          "hasMore" => false,
          "isTruncated" => false
        })
      end)

      body =
        Jason.encode!(%{
          "subject_type" => "subject2",
          "date_range" => %{"date_type" => "permanent_storage", "from" => "2026-08-01T00:00:00Z"}
        })

      conn =
        conn(:post, "/v1/invoices/query", body)
        |> Conn.put_req_header("content-type", "application/json")
        |> authorized()
        |> call(opts)

      assert conn.status == 200
      assert %{"invoices" => [known, unknown]} = Jason.decode!(conn.resp_body)
      assert {known["invoice_type"], unknown["invoice_type"]} == {"correction", "VatXyz"}
    end

    test "renders a certificate status this release does not know as KSeF's own word",
         %{opts: opts} do
      stub_with(fn upstream ->
        assert upstream.method == "POST"
        assert upstream.request_path == "/v2/certificates/query"

        Req.Test.json(upstream, %{
          "certificates" => [
            %{
              "certificateSerialNumber" => "01",
              "status" => "Suspended",
              "type" => "Authentication",
              "subjectIdentifier" => %{"type" => "Regon", "value" => "1"}
            }
          ],
          "hasMore" => false
        })
      end)

      conn = conn(:get, "/v1/certificates") |> authorized() |> call(opts)

      assert conn.status == 200
      assert %{"certificates" => [certificate]} = Jason.decode!(conn.resp_body)

      assert {certificate["status"], certificate["type"], certificate["subject_identifier"]} ==
               {"Suspended", "authentication", %{"type" => "Regon", "value" => "1"}}
    end

    test "falls back to the default paging when the value is not a number", %{opts: opts} do
      # `String.to_integer/1` raised on this, which returned a 500 with no Problem
      # Details body.
      stub_with(fn upstream ->
        assert upstream.query_string == "pageOffset=0&pageSize=100&sortOrder=Asc"

        Req.Test.json(upstream, %{"invoices" => [], "hasMore" => false, "isTruncated" => false})
      end)

      body =
        Jason.encode!(%{
          "subject_type" => "subject2",
          "date_range" => %{"date_type" => "permanent_storage", "from" => "2026-08-01T00:00:00Z"},
          "page_size" => "abc",
          "page_offset" => "12x"
        })

      conn =
        conn(:post, "/v1/invoices/query", body)
        |> Conn.put_req_header("content-type", "application/json")
        |> authorized()
        |> call(opts)

      assert conn.status == 200
    end

    test "reads paging given as a numeric string", %{opts: opts} do
      stub_with(fn upstream ->
        assert upstream.query_string == "pageOffset=2&pageSize=25&sortOrder=Asc"

        Req.Test.json(upstream, %{"invoices" => [], "hasMore" => false, "isTruncated" => false})
      end)

      body =
        Jason.encode!(%{
          "subject_type" => "subject2",
          "date_range" => %{"date_type" => "permanent_storage", "from" => "2026-08-01T00:00:00Z"},
          "page_size" => "25",
          "page_offset" => "2"
        })

      conn =
        conn(:post, "/v1/invoices/query", body)
        |> Conn.put_req_header("content-type", "application/json")
        |> authorized()
        |> call(opts)

      assert conn.status == 200
    end

    test "returns a 400 for filters KSeF would reject", %{opts: opts} do
      # Caught locally, so a mistyped filter never costs a request.
      conn =
        conn(:post, "/v1/invoices/query", Jason.encode!(%{"subject_type" => "Everyone"}))
        |> Conn.put_req_header("content-type", "application/json")
        |> authorized()
        |> call(opts)

      assert conn.status == 400
      assert %{"title" => "validation"} = Jason.decode!(conn.resp_body)
    end

    test "serves an invoice as XML, not JSON", %{opts: opts} do
      stub_raw(~s(<Faktura><P_2>FV/1</P_2></Faktura>), content_type: "application/xml")

      conn =
        conn(:get, "/v1/invoices/5265877635-20260901-01ABCDEF1234-7A")
        |> authorized()
        |> call(opts)

      assert conn.status == 200
      assert Conn.get_resp_header(conn, "content-type") == ["application/xml; charset=utf-8"]
      assert conn.resp_body =~ "<P_2>FV/1</P_2>"
    end

    test "translates a KSeF error into Problem Details with its status", %{opts: opts} do
      stub_json(%{"title" => "Not Found"}, status: 404)

      conn = conn(:get, "/v1/invoices/missing") |> authorized() |> call(opts)

      assert conn.status == 404
      assert %{"title" => "not_found"} = Jason.decode!(conn.resp_body)
    end

    test "returns the export key, which KSeF does not store", %{opts: opts} do
      {certificate, _key} = EhKsef.KeyStore.Static.self_signed(:symmetric_key_encryption)
      Application.put_env(:eh_ksef, EhKsef.KeyStore.Static, certificates: [certificate])

      stub_json(%{"referenceNumber" => "20260901-EX-ABC"}, status: 201)

      body =
        Jason.encode!(%{
          "subject_type" => "subject1",
          "date_range" => %{"from" => "2026-08-01T00:00:00Z"}
        })

      conn =
        conn(:post, "/v1/invoices/exports", body)
        |> Conn.put_req_header("content-type", "application/json")
        |> authorized()
        |> call(opts)

      assert conn.status == 200

      assert %{"reference_number" => "20260901-EX-ABC", "encryption" => encryption} =
               Jason.decode!(conn.resp_body)

      # Without the key the package is undecryptable, so returning it is the point.
      assert byte_size(Base.decode64!(encryption["key"])) == 32
      assert byte_size(Base.decode64!(encryption["iv"])) == 16
    end

    test "unknown routes get a 404, not a crash", %{opts: opts} do
      conn = conn(:get, "/v1/nope") |> authorized() |> call(opts)

      assert conn.status == 404
    end
  end

  describe "one-shot invoice submission" do
    test "opens, sends and closes a session, and reports it is pending", %{opts: opts} do
      stub_with(fn upstream ->
        case {upstream.method, upstream.request_path} do
          {"POST", "/v2/sessions/online"} ->
            upstream
            |> Plug.Conn.put_status(201)
            |> Req.Test.json(%{"referenceNumber" => "20260901-SE-ABC"})

          {"POST", "/v2/sessions/online/20260901-SE-ABC/invoices"} ->
            upstream
            |> Plug.Conn.put_status(202)
            |> Req.Test.json(%{"referenceNumber" => "20260901-EI-ABC"})

          {"POST", "/v2/sessions/online/20260901-SE-ABC/close"} ->
            Plug.Conn.send_resp(upstream, 204, "")
        end
      end)

      {certificate, _key} = EhKsef.KeyStore.Static.self_signed(:symmetric_key_encryption)
      Application.put_env(:eh_ksef, EhKsef.KeyStore.Static, certificates: [certificate])

      conn =
        conn(:post, "/v1/invoices", ~s(<Faktura><P_2>FV/1</P_2></Faktura>))
        |> Conn.put_req_header("content-type", "application/xml")
        |> authorized()
        |> call(opts)

      assert conn.status == 200

      assert %{
               "session_reference_number" => "20260901-SE-ABC",
               "invoice_reference_number" => "20260901-EI-ABC",
               "status" => "pending"
             } = Jason.decode!(conn.resp_body)
    end

    test "requires a body", %{opts: opts} do
      conn =
        conn(:post, "/v1/invoices", "")
        |> Conn.put_req_header("content-type", "application/xml")
        |> authorized()
        |> call(opts)

      assert conn.status == 400
      assert Jason.decode!(conn.resp_body)["detail"] =~ "invoice XML"
    end
  end

  describe "field naming" do
    # The service's own contract is snake_case, in both directions. Two things
    # used to break that: a hand-written camelCase key, and a struct dumped
    # straight to JSON, which carries the `?` of a predicate field.
    test "every response key is snake_case, with no trailing `?`", %{opts: opts} do
      stub_with(fn upstream ->
        case upstream.request_path do
          "/v2/invoices/query/metadata" ->
            Req.Test.json(upstream, %{
              "invoices" => [
                %{
                  "ksefNumber" => "5265877635-20260901-01ABCDEF1234-7A",
                  "isSelfInvoicing" => true,
                  "hasAttachment" => false,
                  "seller" => %{"nip" => "5265877635", "name" => "Acme"}
                }
              ],
              "hasMore" => false,
              "isTruncated" => false
            })

          "/v2/certificates/limits" ->
            Req.Test.json(upstream, %{
              "canRequest" => true,
              "enrollment" => %{"remaining" => 1, "limit" => 2},
              "certificate" => %{"remaining" => 3, "limit" => 4}
            })

          "/v2/invoices/exports/20260901-EX-ABC" ->
            Req.Test.json(upstream, %{
              "status" => %{"code" => 200},
              "package" => %{"invoiceCount" => 1, "isTruncated" => true, "parts" => []}
            })
        end
      end)

      query =
        Jason.encode!(%{
          "subject_type" => "subject2",
          "date_range" => %{"from" => "2026-08-01T00:00:00Z"}
        })

      bodies = [
        conn(:post, "/v1/invoices/query", query)
        |> Conn.put_req_header("content-type", "application/json")
        |> authorized()
        |> call(opts),
        conn(:get, "/v1/certificates/limits") |> authorized() |> call(opts),
        conn(:get, "/v1/invoices/exports/20260901-EX-ABC") |> authorized() |> call(opts),
        conn(:get, "/v1/nope") |> authorized() |> call(opts)
      ]

      for conn <- bodies do
        body = Jason.decode!(conn.resp_body)
        assert_snake_case(body, conn.request_path)
      end
    end

    test "a date, a timestamp and a decimal are values, not structs to flatten" do
      # `Map.from_struct/1` on a `Decimal` produces `%{sign: 1, coef: 1, exp: 0}`,
      # which is a silently wrong amount rather than a failure.
      payload = %{
        issue_date: ~D[2026-09-01],
        acquisition_date: ~U[2026-09-01 10:00:00Z],
        net_amount: Decimal.new("1234.56")
      }

      assert %{
               "issue_date" => "2026-09-01",
               "acquisition_date" => "2026-09-01T10:00:00Z",
               "net_amount" => "1234.56"
             } = payload |> EhKsef.Server.JSON.normalize() |> Jason.encode!() |> Jason.decode!()
    end

    test "the predicate fields survive the renaming", %{opts: opts} do
      stub_json(%{
        "canRequest" => false,
        "enrollment" => %{"remaining" => 0, "limit" => 2},
        "certificate" => %{"remaining" => 3, "limit" => 4}
      })

      conn = conn(:get, "/v1/certificates/limits") |> authorized() |> call(opts)

      assert %{"can_request" => false, "enrollment" => %{"remaining" => 0}} =
               Jason.decode!(conn.resp_body)
    end
  end

  @spec assert_snake_case(term(), String.t()) :: :ok
  defp assert_snake_case(%{} = map, path) do
    for {key, value} <- map do
      assert key =~ ~r/^[a-z][a-z0-9_]*$/, "#{path} returned #{inspect(key)}"
      assert_snake_case(value, path)
    end

    :ok
  end

  defp assert_snake_case(list, path) when is_list(list) do
    Enum.each(list, &assert_snake_case(&1, path))
  end

  defp assert_snake_case(_value, _path), do: :ok

  describe "API reference" do
    setup do
      Application.put_env(:eh_ksef, EhKsef.Server, docs: true)
      on_exit(fn -> Application.delete_env(:eh_ksef, EhKsef.Server) end)
    end

    test "is served unauthenticated, and loads nothing from a third party", %{opts: opts} do
      conn = call(conn(:get, "/docs"), opts)

      assert conn.status == 200
      assert ["text/html" <> _charset] = Conn.get_resp_header(conn, "content-type")

      # The whole reason the renderer is vendored: an operator's browser must not have
      # to reach a CDN, and the policy has to actually say so.
      assert [csp] = Conn.get_resp_header(conn, "content-security-policy")
      assert csp =~ "script-src 'self'"
      refute csp =~ "http"

      refute conn.resp_body =~ "https://"
      assert conn.resp_body =~ ~s(spec-url="/openapi.json")
    end

    test "serves the renderer from this host", %{opts: opts} do
      conn = call(conn(:get, "/docs/redoc.standalone.js"), opts)

      assert conn.status == 200
      assert ["application/javascript" <> _charset] = Conn.get_resp_header(conn, "content-type")
    end

    test "both ways of starting the service can turn it on" do
      # `mix eh_ksef.server` and `config/runtime.exs` each build the server options from
      # scratch and `put_env` them wholesale, so a `docs: true` written in a config file
      # is discarded. That is not a hypothetical: it made `/docs` unreachable through
      # either supported entry point until they learned the variable.
      for path <- ["lib/mix/tasks/eh_ksef.server.ex", "config/runtime.exs"] do
        source = File.read!(path)

        assert source =~ "KSEF_SERVER_DOCS", "#{path} cannot enable /docs"
        assert source =~ "docs:", "#{path} does not pass :docs to EhKsef.Server"
      end
    end

    test "is 404 with a Problem body when not enabled", %{opts: opts} do
      Application.put_env(:eh_ksef, EhKsef.Server, docs: false)

      conn = call(conn(:get, "/docs"), opts)

      assert conn.status == 404
      assert ["application/problem+json" <> _charset] = Conn.get_resp_header(conn, "content-type")
      assert %{"title" => "not_found", "detail" => detail} = Jason.decode!(conn.resp_body)
      assert detail =~ "docs: true"
    end
  end

  describe "OpenAPI description" do
    test "is served unauthenticated and describes this service", %{opts: opts} do
      conn = call(conn(:get, "/openapi.json"), opts)

      assert conn.status == 200
      spec = Jason.decode!(conn.resp_body)
      assert spec["openapi"] == "3.1.0"
      assert spec["info"]["version"] == EhKsef.version()
    end

    test "carries the schemas a client generator needs", %{opts: opts} do
      # Without these the document is a list of paths, and a generator emits methods
      # that take and return nothing. The route-versus-document drift check lives in
      # `EhKsef.Server.OpenAPITest`, which compares both directions.
      conn = call(conn(:get, "/openapi.json"), opts)
      spec = Jason.decode!(conn.resp_body)

      assert %{"Problem" => _problem, "InvoicePage" => _page} = spec["components"]["schemas"]

      assert get_in(spec, [
               "paths",
               "/v1/invoices/query",
               "post",
               "requestBody",
               "content",
               "application/json",
               "schema"
             ]) == %{"$ref" => "#/components/schemas/InvoiceQueryRequest"}
    end
  end

  describe "Params.query_filters/1" do
    test "takes the service's own snake_case shape" do
      assert {:ok, filters} =
               Params.query_filters(%{
                 "subject_type" => "subject1",
                 "date_range" => %{
                   "date_type" => "issue",
                   "from" => "2026-08-01T00:00:00Z",
                   "to" => "2026-08-31T00:00:00Z"
                 },
                 "seller_nip" => "5265877635"
               })

      assert filters.options[:subject_type] == :subject1
      assert filters.options[:date_type] == :issue
      assert filters.options[:seller_nip] == "5265877635"
    end

    test "still takes enum values in KSeF's spelling" do
      # A client that copied the value out of the Ministry's documentation is not
      # making a mistake; only the field names are ours.
      assert {:ok, filters} =
               Params.query_filters(%{
                 "subject_type" => "Subject1",
                 "date_range" => %{"date_type" => "Issue", "from" => "2026-08-01T00:00:00Z"}
               })

      assert filters.options[:subject_type] == :subject1
      assert filters.options[:date_type] == :issue
    end

    test "defaults date_type to permanent storage" do
      assert {:ok, filters} =
               Params.query_filters(%{
                 "subject_type" => "subject1",
                 "date_range" => %{"from" => "2026-08-01T00:00:00Z"}
               })

      assert filters.options[:date_type] == :permanent_storage
    end

    test "names what is wrong" do
      assert {:error, %EhKsef.Error{message: message}} = Params.query_filters(%{})
      assert message =~ "subject_type"

      assert {:error, %EhKsef.Error{message: message}} =
               Params.query_filters(%{"subject_type" => "subject1"})

      assert message =~ "date_range.from"

      assert {:error, %EhKsef.Error{message: message}} =
               Params.query_filters(%{
                 "subject_type" => "subject1",
                 "date_range" => %{"from" => "yesterday"}
               })

      assert message =~ "ISO 8601"
    end
  end

  describe "build_credential/1" do
    test "builds a token credential" do
      assert {:ok, %EhKsef.Credential.KsefToken{}} =
               EhKsef.Server.build_credential(nip: "5265877635", ksef_token: "tk")
    end

    test "builds a certificate credential from PEM" do
      key = X509.PrivateKey.new_ec(:secp256r1)
      certificate = X509.Certificate.self_signed(key, "/C=PL/CN=Test")

      assert {:ok, %EhKsef.Credential.Certificate{}} =
               EhKsef.Server.build_credential(
                 nip: "5265877635",
                 key_pem: X509.PrivateKey.to_pem(key),
                 certificate_pem: X509.Certificate.to_pem(certificate)
               )
    end

    test "says what is missing" do
      assert {:error, %EhKsef.Error{message: message}} = EhKsef.Server.build_credential([])
      assert message =~ ":ksef_token"

      assert {:error, %EhKsef.Error{message: message}} =
               EhKsef.Server.build_credential(ksef_token: "tk")

      assert message =~ ":nip"
    end
  end
end
