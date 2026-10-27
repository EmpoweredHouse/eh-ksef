defmodule EhKsef.TokensTest do
  use EhKsef.Case, async: true

  doctest EhKsef.Tokens
  doctest EhKsef.Tokens.Token
  doctest EhKsef.Tokens.Generated
  doctest EhKsef.Tokens.TokenList

  alias EhKsef.Tokens
  alias EhKsef.Tokens.{Generated, Token, TokenList}

  setup do: {:ok, session: %EhKsef.Session{access_token: "access-token"}}

  describe "generate/3" do
    test "posts the permissions and description KSeF expects", ctx do
      stub_with(fn conn ->
        assert conn.method == "POST"
        assert conn.request_path == "/v2/tokens"

        {:ok, raw, conn} = Conn.read_body(conn)
        body = Jason.decode!(raw)

        assert body["permissions"] == ["InvoiceRead", "InvoiceWrite"]
        assert body["description"] == "Nightly sync"

        conn
        |> Conn.put_status(202)
        |> Req.Test.json(%{"referenceNumber" => "20260901-TK-ABC", "token" => "secret"})
      end)

      assert {:ok, %Generated{} = generated} =
               Tokens.generate(ctx.config, ctx.session,
                 permissions: [:invoice_read, :invoice_write],
                 description: "Nightly sync"
               )

      assert generated.reference_number == "20260901-TK-ABC"
      assert generated.token == "secret"
    end

    test "the secret is redacted from inspect output", ctx do
      stub_json(%{"referenceNumber" => "ref", "token" => "super-secret"}, status: 202)

      assert {:ok, generated} =
               Tokens.generate(ctx.config, ctx.session,
                 permissions: [:invoice_read],
                 description: "x"
               )

      # A token in a crash dump or log line is a leaked credential.
      refute inspect(generated) =~ "super-secret"
      assert inspect(generated) =~ "ref"
    end

    test "rejects unknown permissions before making a request", ctx do
      assert {:error, %EhKsef.Error{kind: :validation, message: message}} =
               Tokens.generate(ctx.config, ctx.session,
                 permissions: [:invoice_read, :invoice_delete],
                 description: "x"
               )

      assert message =~ "invoice_delete"
    end

    test "requires a non-empty permission list", ctx do
      for permissions <- [[], nil, "InvoiceRead"] do
        assert {:error, %EhKsef.Error{kind: :validation}} =
                 Tokens.generate(ctx.config, ctx.session,
                   permissions: permissions,
                   description: "x"
                 )
      end
    end

    test "requires a description, because it is the only way to tell tokens apart", ctx do
      for description <- [nil, "", "   "] do
        assert {:error, %EhKsef.Error{kind: :validation}} =
                 Tokens.generate(ctx.config, ctx.session,
                   permissions: [:invoice_read],
                   description: description
                 )
      end
    end

    test "reports a response missing the token", ctx do
      stub_json(%{"referenceNumber" => "ref"}, status: 202)

      assert {:error, %EhKsef.Error{kind: :api}} =
               Tokens.generate(ctx.config, ctx.session,
                 permissions: [:invoice_read],
                 description: "x"
               )
    end

    test "surfaces a KSeF rejection", ctx do
      stub_json(%{"detail" => "Brak uprawnień", "errors" => [%{"code" => 21_177}]}, status: 403)

      assert {:error, %EhKsef.Error{kind: :forbidden, code: 21_177}} =
               Tokens.generate(ctx.config, ctx.session,
                 permissions: [:credentials_manage],
                 description: "x"
               )
    end
  end

  describe "list/3" do
    test "sends filters and pages with the continuation header", ctx do
      stub_with(fn conn ->
        assert conn.request_path == "/v2/tokens"
        assert conn.query_string =~ "status=Active"
        assert conn.query_string =~ "pageSize=50"
        refute conn.query_string =~ "pageOffset"
        assert Conn.get_req_header(conn, "x-continuation-token") == ["page-2"]

        Req.Test.json(conn, %{"tokens" => [], "continuationToken" => nil})
      end)

      assert {:ok, %TokenList{}} =
               Tokens.list(ctx.config, ctx.session,
                 status: :active,
                 page_size: 50,
                 continuation_token: "page-2"
               )
    end

    test "the first page sends no continuation header", ctx do
      stub_with(fn conn ->
        assert Conn.get_req_header(conn, "x-continuation-token") == []
        Req.Test.json(conn, %{"tokens" => []})
      end)

      assert {:ok, _page} = Tokens.list(ctx.config, ctx.session)
    end

    test "decodes tokens and is enumerable", ctx do
      stub_json(%{
        "tokens" => [
          %{
            "referenceNumber" => "20260901-TK-A",
            "description" => "Odczyt",
            "requestedPermissions" => ["InvoiceRead"],
            "status" => "Active",
            "dateCreated" => "2026-09-01T10:00:00+00:00",
            "lastUseDate" => "2026-09-02T08:00:00+00:00",
            "authorIdentifier" => %{"type" => "Pesel", "value" => "88102341294"},
            "contextIdentifier" => %{"type" => "Nip", "value" => "5265877635"}
          },
          %{
            "referenceNumber" => "20260901-TK-B",
            "description" => "Wysyłka",
            "requestedPermissions" => ["InvoiceWrite"],
            "status" => "Revoked"
          }
        ],
        "continuationToken" => "more"
      })

      assert {:ok, page} = Tokens.list(ctx.config, ctx.session)

      assert Enum.count(page) == 2
      assert TokenList.has_more?(page)
      assert page.continuation_token == "more"

      assert [first, second] = page.items
      assert first.status == :active
      assert first.permissions == [:invoice_read]
      assert first.author == %{type: :pesel, value: "88102341294"}
      assert first.context == %{type: :nip, value: "5265877635"}
      assert %DateTime{} = first.created_at
      assert %DateTime{} = first.last_used_at
      assert second.status == :revoked

      assert Enum.filter(page, &Token.usable?/1) == [first]
    end

    test "keeps a permission it does not recognise as KSeF's word rather than crashing", ctx do
      stub_json(%{
        "tokens" => [
          %{
            "referenceNumber" => "ref",
            "requestedPermissions" => ["InvoiceRead", "SomethingNew"]
          }
        ]
      })

      assert {:ok, page} = Tokens.list(ctx.config, ctx.session)
      assert [%Token{permissions: [:invoice_read, {:unknown, "SomethingNew"}]}] = page.items
    end

    test "reports an entry with no reference number", ctx do
      stub_json(%{"tokens" => [%{"description" => "no reference"}]})

      assert {:error, %EhKsef.Error{kind: :api}} = Tokens.list(ctx.config, ctx.session)
    end
  end

  describe "status/3" do
    test "reads one token by reference", ctx do
      stub_with(fn conn ->
        assert conn.request_path == "/v2/tokens/20260901-TK-ABC"
        Req.Test.json(conn, %{"referenceNumber" => "20260901-TK-ABC", "status" => "Pending"})
      end)

      assert {:ok, %Token{status: :pending}} =
               Tokens.status(ctx.config, ctx.session, "20260901-TK-ABC")
    end

    test "accepts the struct generate/3 returned", ctx do
      generated = %Generated{reference_number: "20260901-TK-ABC", token: "secret"}

      stub_with(fn conn ->
        assert conn.request_path == "/v2/tokens/20260901-TK-ABC"
        Req.Test.json(conn, %{"referenceNumber" => "20260901-TK-ABC", "status" => "Active"})
      end)

      assert {:ok, %Token{status: :active}} = Tokens.status(ctx.config, ctx.session, generated)
    end

    test "carries the failure reason KSeF gives", ctx do
      stub_json(%{
        "referenceNumber" => "ref",
        "status" => "Failed",
        "statusDetails" => ["Brak uprawnień do kontekstu"]
      })

      assert {:ok, token} = Tokens.status(ctx.config, ctx.session, "ref")
      assert token.status == :failed
      assert token.status_details == ["Brak uprawnień do kontekstu"]
      refute Token.usable?(token)
      assert Token.settled?(token)
    end
  end

  describe "await/4" do
    test "polls while pending and returns once active", ctx do
      count = :counters.new(1, [])

      stub_with(fn conn ->
        :counters.add(count, 1, 1)
        status = if :counters.get(count, 1) < 3, do: "Pending", else: "Active"

        Req.Test.json(conn, %{"referenceNumber" => "ref", "status" => status})
      end)

      assert {:ok, %Token{status: :active}} =
               Tokens.await(ctx.config, ctx.session, "ref", interval: 1, timeout: 5_000)

      assert :counters.get(count, 1) == 3
    end

    test "returns a failed token rather than an error, so the reason survives", ctx do
      stub_json(%{"referenceNumber" => "ref", "status" => "Failed", "statusDetails" => ["nope"]})

      assert {:ok, %Token{status: :failed, status_details: ["nope"]}} =
               Tokens.await(ctx.config, ctx.session, "ref", interval: 1)
    end

    test "times out instead of polling forever", ctx do
      stub_json(%{"referenceNumber" => "ref", "status" => "Pending"})

      assert {:error, %EhKsef.Error{kind: :timeout, message: message}} =
               Tokens.await(ctx.config, ctx.session, "ref", interval: 1, timeout: 5)

      assert message =~ "pending"
    end
  end

  describe "revoke/3" do
    test "deletes by reference and accepts 204", ctx do
      stub_with(fn conn ->
        assert conn.method == "DELETE"
        assert conn.request_path == "/v2/tokens/20260901-TK-ABC"

        Conn.send_resp(conn, 204, "")
      end)

      assert :ok = Tokens.revoke(ctx.config, ctx.session, "20260901-TK-ABC")
    end

    test "accepts a Generated or a Token struct", ctx do
      stub_with(fn conn ->
        assert conn.request_path == "/v2/tokens/ref"
        Conn.send_resp(conn, 204, "")
      end)

      assert :ok =
               Tokens.revoke(ctx.config, ctx.session, %Generated{
                 reference_number: "ref",
                 token: "s"
               })

      stub_with(fn conn ->
        assert conn.request_path == "/v2/tokens/ref"
        Conn.send_resp(conn, 204, "")
      end)

      assert :ok = Tokens.revoke(ctx.config, ctx.session, %Token{reference_number: "ref"})
    end

    test "surfaces a refusal", ctx do
      stub_json(%{"detail" => "Brak uprawnień"}, status: 403)

      assert {:error, %EhKsef.Error{kind: :forbidden}} =
               Tokens.revoke(ctx.config, ctx.session, "ref")
    end
  end

  describe "Token helpers" do
    test "permission_param/1 covers every permission" do
      for permission <- Token.permissions() do
        assert is_binary(Token.permission_param(permission))
      end
    end

    test "permission_param/1 rejects an unknown atom" do
      assert_raise ArgumentError, fn -> Token.permission_param(:nonsense) end
    end

    test "status_param/1 covers every status" do
      for status <- [:pending, :active, :revoking, :revoked, :failed] do
        assert is_binary(Token.status_param(status))
      end
    end

    test "only :active is usable, and :revoking is not yet settled" do
      usable = fn status -> Token.usable?(%Token{reference_number: "x", status: status}) end
      settled = fn status -> Token.settled?(%Token{reference_number: "x", status: status}) end

      assert usable.(:active)
      refute usable.(:pending)
      refute usable.(:revoking)
      refute usable.(:revoked)

      assert settled.(:active)
      assert settled.(:revoked)
      assert settled.(:failed)
      refute settled.(:pending)
      refute settled.(:revoking)
    end
  end

  describe "Generated.to_credential/2" do
    test "builds a working token credential" do
      generated = %Generated{reference_number: "ref", token: "secret"}
      credential = Generated.to_credential(generated, nip: "5265877635")

      assert credential.token == "secret"
      assert credential.context == EhKsef.Context.nip("5265877635")
    end
  end
end
