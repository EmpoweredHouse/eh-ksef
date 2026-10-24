defmodule EhKsef.HTTP.ReqTest do
  use EhKsef.Case, async: true

  alias EhKsef.HTTP.Request

  describe "request/2" do
    test "sends the versioned URL, bearer token and standard headers", %{config: config} do
      stub_with(fn conn ->
        assert conn.request_path == "/v2/certificates/limits"
        assert conn.method == "GET"
        assert Conn.get_req_header(conn, "authorization") == ["Bearer jwt-abc"]
        assert Conn.get_req_header(conn, "x-error-format") == ["problem-details"]
        assert Conn.get_req_header(conn, "user-agent") == [Config.Schema.default_user_agent()]

        Req.Test.json(conn, %{"canRequest" => true})
      end)

      request = Request.get("/certificates/limits", access_token: "jwt-abc")

      assert {:ok, response} = EhKsef.HTTP.Req.request(request, config)
      assert response.status == 200
      assert response.body == %{"canRequest" => true}
    end

    test "sends query parameters as given", %{config: config} do
      stub_with(fn conn ->
        assert conn.query_string == "pageOffset=0&pageSize=100&sortOrder=Asc"
        Req.Test.json(conn, %{})
      end)

      request =
        Request.post("/invoices/query/metadata",
          query: [pageOffset: 0, pageSize: 100, sortOrder: "Asc"],
          idempotent?: true
        )

      assert {:ok, %{status: 200}} = EhKsef.HTTP.Req.request(request, config)
    end

    test "sends an XML body verbatim with the right content type", %{config: config} do
      signed_xml = ~s(<?xml version="1.0"?><AuthTokenRequest/>)

      stub_with(fn conn ->
        {:ok, body, conn} = Conn.read_body(conn)
        assert body == signed_xml
        assert Conn.get_req_header(conn, "content-type") == ["application/xml"]

        conn |> Conn.put_status(202) |> Req.Test.json(%{"referenceNumber" => "ref"})
      end)

      request = Request.post("/auth/xades-signature", body: {:xml, signed_xml})

      assert {:ok, %{status: 202}} = EhKsef.HTTP.Req.request(request, config)
    end

    test "keeps the auth and error-format headers on an XML body", %{config: config} do
      # A body's content-type header must not replace the computed headers:
      # merging rather than appending silently dropped Authorization on every
      # XML and binary request.
      stub_with(fn conn ->
        assert Conn.get_req_header(conn, "authorization") == ["Bearer jwt"]
        assert Conn.get_req_header(conn, "x-error-format") == ["problem-details"]
        assert Conn.get_req_header(conn, "content-type") == ["application/xml"]

        Req.Test.json(conn, %{})
      end)

      request = Request.post("/x", body: {:xml, "<Doc/>"}, access_token: "jwt")

      assert {:ok, %{status: 200}} = EhKsef.HTTP.Req.request(request, config)
    end

    test "keeps the auth header on a binary body", %{config: config} do
      stub_with(fn conn ->
        assert Conn.get_req_header(conn, "authorization") == ["Bearer jwt"]
        assert Conn.get_req_header(conn, "content-type") == ["application/octet-stream"]

        Req.Test.json(conn, %{})
      end)

      request =
        Request.put("/x",
          body: {:binary, "bytes", "application/octet-stream"},
          access_token: "jwt"
        )

      assert {:ok, %{status: 200}} = EhKsef.HTTP.Req.request(request, config)
    end

    test "returns non-2xx responses as ok tuples for the caller to interpret", %{config: config} do
      stub_json(%{"title" => "Bad Request"}, status: 400)

      assert {:ok, %{status: 400, body: %{"title" => "Bad Request"}}} =
               EhKsef.HTTP.Req.request(Request.get("/x"), config)
    end

    test "leaves non-JSON bodies as raw binaries", %{config: config} do
      stub_raw("<Faktura><P_1>2026-09-01</P_1></Faktura>", content_type: "application/xml")

      assert {:ok, %{body: body}} =
               EhKsef.HTTP.Req.request(Request.get("/invoices/ksef/1"), config)

      assert is_binary(body)
      assert body =~ "<P_1>"
    end

    test "lowercases response header names", %{config: config} do
      stub_with(fn conn ->
        conn |> Conn.put_resp_header("Retry-After", "42") |> Req.Test.json(%{})
      end)

      assert {:ok, response} = EhKsef.HTTP.Req.request(Request.get("/x"), config)
      assert EhKsef.HTTP.Response.header(response, "retry-after") == "42"
    end

    test "turns a transport failure into a EhKsef.Error", %{config: config} do
      stub_with(fn conn -> Req.Test.transport_error(conn, :econnrefused) end)

      assert {:error, %EhKsef.Error{kind: :transport}} =
               EhKsef.HTTP.Req.request(Request.get("/x"), config)
    end
  end

  describe "retry policy" do
    setup %{config: config}, do: {:ok, config: %{config | max_retries: 3, retry_delay: 1}}

    test "retries idempotent requests on 500", %{config: config} do
      count = :counters.new(1, [])

      stub_with(fn conn ->
        :counters.add(count, 1, 1)

        if :counters.get(count, 1) < 3 do
          Conn.send_resp(conn, 500, "boom")
        else
          Req.Test.json(conn, %{"ok" => true})
        end
      end)

      assert {:ok, %{status: 200}} = EhKsef.HTTP.Req.request(Request.get("/x"), config)
      assert :counters.get(count, 1) == 3
    end

    test "never retries non-idempotent requests, so single-use tokens are not burned",
         %{config: config} do
      count = :counters.new(1, [])

      stub_with(fn conn ->
        :counters.add(count, 1, 1)
        Conn.send_resp(conn, 500, "boom")
      end)

      # POST /auth/token/redeem can only ever succeed once; a retry loses the session.
      assert {:ok, %{status: 500}} =
               EhKsef.HTTP.Req.request(Request.post("/auth/token/redeem"), config)

      assert :counters.get(count, 1) == 1
    end

    test "does not retry 4xx, which will never succeed on repeat", %{config: config} do
      count = :counters.new(1, [])

      stub_with(fn conn ->
        :counters.add(count, 1, 1)
        Conn.send_resp(conn, 400, "nope")
      end)

      assert {:ok, %{status: 400}} = EhKsef.HTTP.Req.request(Request.get("/x"), config)
      assert :counters.get(count, 1) == 1
    end

    test "retries a 429 and honours retry-after", %{config: config} do
      count = :counters.new(1, [])

      stub_with(fn conn ->
        :counters.add(count, 1, 1)

        if :counters.get(count, 1) == 1 do
          conn
          |> Conn.put_resp_header("retry-after", "0")
          |> Conn.send_resp(429, "slow down")
        else
          Req.Test.json(conn, %{"ok" => true})
        end
      end)

      assert {:ok, %{status: 200}} = EhKsef.HTTP.Req.request(Request.get("/x"), config)
      assert :counters.get(count, 1) == 2
    end
  end

  describe ":req_steps" do
    # The shape of a Req plugin such as EHOS's egress proxy: it takes the built
    # request and appends a request step of its own.
    defp tagging_plugin(test_pid) do
      fn %Req.Request{} = req ->
        send(test_pid, {:plugin_saw, req.method, URI.to_string(req.url)})

        Req.Request.append_request_steps(req,
          tag: &Req.Request.put_header(&1, "x-tagged-by", "plugin")
        )
      end
    end

    test "runs each step on every request, after the library's own options", %{config: config} do
      stub_with(fn conn ->
        assert Conn.get_req_header(conn, "x-tagged-by") == ["plugin"]
        # The plugin adds to the request; it does not replace what the library sent.
        assert Conn.get_req_header(conn, "authorization") == ["Bearer jwt-abc"]
        assert Conn.get_req_header(conn, "x-error-format") == ["problem-details"]
        Req.Test.json(conn, %{})
      end)

      config = %{config | req_steps: [tagging_plugin(self())]}

      for path <- ["/certificates/limits", "/sessions"] do
        request = Request.get(path, access_token: "jwt-abc")
        assert {:ok, %{status: 200}} = EhKsef.HTTP.Req.request(request, config)

        assert_received {:plugin_saw, :get, url}
        assert url == config.base_url <> "/v2" <> path
      end
    end

    test "applies the steps in order", %{config: config} do
      stub_with(fn conn ->
        assert Conn.get_req_header(conn, "x-order") == ["second"]
        Req.Test.json(conn, %{})
      end)

      first = &Req.Request.put_header(&1, "x-order", "first")
      second = &Req.Request.put_header(&1, "x-order", "second")
      config = %{config | req_steps: [first, second]}

      assert {:ok, %{status: 200}} = EhKsef.HTTP.Req.request(Request.get("/x"), config)
    end

    test "keeps idempotency-aware retries", %{config: config} do
      count = :counters.new(1, [])

      stub_with(fn conn ->
        :counters.add(count, 1, 1)
        Conn.send_resp(conn, 503, "")
      end)

      config = %{config | max_retries: 1, req_steps: [tagging_plugin(self())]}

      assert {:ok, %{status: 503}} =
               EhKsef.HTTP.Req.request(Request.get("/x", idempotent?: true), config)

      assert :counters.get(count, 1) == 2

      :counters.put(count, 1, 0)

      assert {:ok, %{status: 503}} =
               EhKsef.HTTP.Req.request(Request.post("/auth/token/redeem"), config)

      assert :counters.get(count, 1) == 1
    end

    test "defaults to none, leaving the request as the library built it", %{config: config} do
      assert config.req_steps == []

      stub_with(fn conn ->
        assert Conn.get_req_header(conn, "x-tagged-by") == []
        assert Conn.get_req_header(conn, "x-error-format") == ["problem-details"]
        Req.Test.json(conn, %{})
      end)

      assert {:ok, %{status: 200}} = EhKsef.HTTP.Req.request(Request.get("/x"), config)
    end
  end
end
