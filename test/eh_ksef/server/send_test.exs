defmodule EhKsef.Server.SendTest do
  @moduledoc """
  The one-shot submission path: open, send, close, and optionally wait.
  """

  use EhKsef.Case, async: true

  alias EhKsef.Server.Send

  @invoice ~s(<Faktura><P_2>FV/2026/09/001</P_2></Faktura>)

  setup %{config: config} do
    {certificate, _key} = EhKsef.KeyStore.Static.self_signed(:symmetric_key_encryption)
    :ok = EhKsef.KeyStore.Static.put_certificates([certificate])

    {:ok,
     config: %{config | key_store: EhKsef.KeyStore.Static},
     session: %EhKsef.Session{access_token: "access-token"}}
  end

  defp stub_flow(opts) do
    invoice_status = Keyword.get(opts, :invoice_status, %{"code" => 200, "description" => "ok"})
    ksef_number = Keyword.get(opts, :ksef_number, "5265877635-20260901-01ABCDEF1234-7A")

    stub_with(fn conn ->
      case {conn.method, conn.request_path} do
        {"POST", "/v2/sessions/online"} ->
          conn |> Conn.put_status(201) |> Req.Test.json(%{"referenceNumber" => "20260901-SE-ABC"})

        {"POST", "/v2/sessions/online/20260901-SE-ABC/invoices"} ->
          conn |> Conn.put_status(202) |> Req.Test.json(%{"referenceNumber" => "20260901-EI-ABC"})

        {"POST", "/v2/sessions/online/20260901-SE-ABC/close"} ->
          Conn.send_resp(conn, 204, "")

        {"GET", "/v2/sessions/20260901-SE-ABC"} ->
          Req.Test.json(conn, %{
            "status" => %{"code" => 200, "description" => "Sesja przetworzona"},
            "upo" => %{"pages" => [%{"referenceNumber" => "20260901-SO-ABC"}]}
          })

        {"GET", "/v2/sessions/20260901-SE-ABC/invoices/20260901-EI-ABC"} ->
          Req.Test.json(conn, %{
            "referenceNumber" => "20260901-EI-ABC",
            "ksefNumber" => ksef_number,
            "status" => invoice_status
          })

        {"GET", "/v2/sessions/20260901-SE-ABC/invoices/20260901-EI-ABC/upo"} ->
          conn
          |> Conn.put_resp_content_type("application/xml")
          |> Conn.send_resp(
            200,
            ~s(<Potwierdzenie><NumerReferencyjnySesji>20260901-SO-ABC</NumerReferencyjnySesji></Potwierdzenie>)
          )
      end
    end)
  end

  test "returns reference numbers immediately without wait", ctx do
    stub_flow([])

    assert {:ok, result} = Send.run(ctx.config, ctx.session, @invoice, %{})

    assert result.session_reference_number == "20260901-SE-ABC"
    assert result.invoice_reference_number == "20260901-EI-ABC"
    assert result.status == "pending"
    refute Map.has_key?(result, :ksef_number)
  end

  test "with wait, returns the KSeF number and the UPO", ctx do
    stub_flow([])

    assert {:ok, result} = Send.run(ctx.config, ctx.session, @invoice, %{"wait" => "true"})

    assert result.status == "accepted"
    assert result.ksef_number == "5265877635-20260901-01ABCDEF1234-7A"
    # The signed XML is the evidence, so it comes back alongside the summary.
    assert result.upo.reference_number == "20260901-SO-ABC"
    assert result.upo.xml =~ "<Potwierdzenie>"
  end

  test "reports a rejected invoice with its errors, and no UPO", ctx do
    stub_flow(
      invoice_status: %{
        "code" => 440,
        "description" => "Błąd walidacji",
        "details" => ["P_1 jest wymagane"]
      },
      ksef_number: nil
    )

    assert {:ok, result} = Send.run(ctx.config, ctx.session, @invoice, %{"wait" => "1"})

    assert result.status == "rejected"
    assert result.ksef_number == nil
    assert result.errors == ["P_1 jest wymagane"]
    # There is no UPO for an invoice that was not accepted.
    assert result.upo == nil
  end

  test "requires a body" do
    config = EhKsef.Config.new(environment: :test)
    session = %EhKsef.Session{access_token: "t"}

    assert {:error, %EhKsef.Error{kind: :validation}} = Send.run(config, session, nil, %{})
    assert {:error, %EhKsef.Error{kind: :validation}} = Send.run(config, session, "", %{})
  end

  test "surfaces a failure to open the session", ctx do
    stub_json(%{"title" => "Forbidden"}, status: 403)

    assert {:error, %EhKsef.Error{kind: :forbidden}} =
             Send.run(ctx.config, ctx.session, @invoice, %{})
  end

  test "selects the schema from the query string", ctx do
    test_pid = self()

    stub_with(fn conn ->
      case {conn.method, conn.request_path} do
        {"POST", "/v2/sessions/online"} ->
          {:ok, body, conn} = Conn.read_body(conn)
          send(test_pid, {:form_code, Jason.decode!(body)["formCode"]})

          conn |> Conn.put_status(201) |> Req.Test.json(%{"referenceNumber" => "r"})

        {"POST", "/v2/sessions/online/r/invoices"} ->
          conn |> Conn.put_status(202) |> Req.Test.json(%{"referenceNumber" => "i"})

        {"POST", "/v2/sessions/online/r/close"} ->
          Conn.send_resp(conn, 204, "")
      end
    end)

    assert {:ok, _result} =
             Send.run(ctx.config, ctx.session, @invoice, %{"form_code" => "FA(2)"})

    assert_received {:form_code, %{"systemCode" => "FA (2)"}}
  end
end
