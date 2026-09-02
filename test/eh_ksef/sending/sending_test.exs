defmodule EhKsef.SessionsTest do
  use EhKsef.Case, async: true

  doctest EhKsef.FormCode
  doctest EhKsef.Sessions
  doctest EhKsef.Sessions.InvoiceStatus
  doctest EhKsef.Sessions.SessionInfo

  alias EhKsef.Sessions
  alias EhKsef.Sessions.InvoiceStatus

  @invoice_xml ~s(<?xml version="1.0"?><Faktura><P_2>FV/2026/09/001</P_2></Faktura>)

  setup %{config: config} do
    {certificate, private_key} = EhKsef.KeyStore.Static.self_signed(:symmetric_key_encryption)
    :ok = EhKsef.KeyStore.Static.put_certificates([certificate])
    config = %{config | key_store: EhKsef.KeyStore.Static}

    {:ok, encryption} = EhKsef.Crypto.generate_encryption(config, certificate)

    {:ok,
     config: config,
     encryption: encryption,
     ministry_key: private_key,
     session: %EhKsef.Session{access_token: "access-token"},
     sending: %{
       reference_number: "20260901-SE-ABC",
       valid_until: nil,
       encryption: encryption,
       upload_requests: []
     }}
  end

  describe "open_online/3" do
    test "declares the schema and the encryption", ctx do
      test_pid = self()

      stub_with(fn conn ->
        assert conn.request_path == "/v2/sessions/online"
        {:ok, body, conn} = Conn.read_body(conn)
        send(test_pid, {:body, Jason.decode!(body)})

        conn
        |> Conn.put_status(201)
        |> Req.Test.json(%{
          "referenceNumber" => "20260901-SE-ABC",
          "validUntil" => "2026-09-01T22:00:00+00:00"
        })
      end)

      assert {:ok, sending} = Sessions.open_online(ctx.config, ctx.session)
      assert sending.reference_number == "20260901-SE-ABC"
      assert sending.valid_until == ~U[2026-09-01 22:00:00Z]
      assert %EhKsef.Crypto.Encryption{} = sending.encryption

      assert_received {:body, body}

      assert body["formCode"] == %{
               "systemCode" => "FA (3)",
               "schemaVersion" => "1-0E",
               "value" => "FA"
             }

      assert body["encryption"]["encryptedSymmetricKey"]
    end

    test "refuses FA(2) outside the TEST environment before making a request", ctx do
      # Sending FA(2) to production fails at session open, which is a confusing
      # place to discover a schema problem.
      config = %{ctx.config | environment: :prod}

      assert {:error, %EhKsef.Error{kind: :validation, message: message}} =
               Sessions.open_online(config, ctx.session, form_code: :fa2)

      assert message =~ "only on the TEST environment"
    end

    test "allows FA(2) on TEST", ctx do
      stub_json(%{"referenceNumber" => "20260901-SE-ABC"}, status: 201)

      assert {:ok, _sending} = Sessions.open_online(ctx.config, ctx.session, form_code: :fa2)
    end
  end

  describe "send_invoice/5" do
    test "encrypts the invoice and declares both hashes and sizes", ctx do
      test_pid = self()

      stub_with(fn conn ->
        assert conn.request_path == "/v2/sessions/online/20260901-SE-ABC/invoices"
        {:ok, body, conn} = Conn.read_body(conn)
        send(test_pid, {:raw, body, Jason.decode!(body)})

        conn |> Conn.put_status(202) |> Req.Test.json(%{"referenceNumber" => "20260901-EI-ABC"})
      end)

      assert {:ok, submitted} =
               Sessions.send_invoice(ctx.config, ctx.session, ctx.sending, @invoice_xml)

      assert submitted.reference_number == "20260901-EI-ABC"

      assert_received {:raw, raw, body}

      # KSeF verifies all four, so all four must be right.
      assert body["invoiceSize"] == byte_size(@invoice_xml)
      assert body["invoiceHash"] == :sha256 |> :crypto.hash(@invoice_xml) |> Base.encode64()

      ciphertext = Base.decode64!(body["encryptedInvoiceContent"])
      assert body["encryptedInvoiceSize"] == byte_size(ciphertext)

      assert body["encryptedInvoiceHash"] ==
               :sha256 |> :crypto.hash(ciphertext) |> Base.encode64()

      # The plaintext invoice must never leave the machine.
      refute raw =~ "FV/2026/09/001"
    end

    test "the ciphertext decrypts back to the original invoice", ctx do
      test_pid = self()

      stub_with(fn conn ->
        {:ok, body, conn} = Conn.read_body(conn)
        send(test_pid, {:body, Jason.decode!(body)})

        conn |> Conn.put_status(202) |> Req.Test.json(%{"referenceNumber" => "r"})
      end)

      assert {:ok, _submitted} =
               Sessions.send_invoice(ctx.config, ctx.session, ctx.sending, @invoice_xml)

      assert_received {:body, body}

      assert {:ok, @invoice_xml} =
               body["encryptedInvoiceContent"]
               |> Base.decode64!()
               |> then(&EhKsef.Crypto.decrypt(ctx.config, &1, ctx.encryption))
    end

    test "passes offline mode and a corrected-invoice hash through", ctx do
      test_pid = self()

      stub_with(fn conn ->
        {:ok, body, conn} = Conn.read_body(conn)
        send(test_pid, {:body, Jason.decode!(body)})

        conn |> Conn.put_status(202) |> Req.Test.json(%{"referenceNumber" => "r"})
      end)

      assert {:ok, _submitted} =
               Sessions.send_invoice(ctx.config, ctx.session, ctx.sending, @invoice_xml,
                 offline_mode: true,
                 hash_of_corrected_invoice: "abc="
               )

      assert_received {:body, body}
      assert body["offlineMode"] == true
      assert body["hashOfCorrectedInvoice"] == "abc="
    end

    test "acceptance is not the same as validation passing", ctx do
      stub_json(%{"referenceNumber" => "20260901-EI-ABC"}, status: 202)

      assert {:ok, submitted} =
               Sessions.send_invoice(ctx.config, ctx.session, ctx.sending, @invoice_xml)

      # No KSeF number yet, and pending? is true — validation happens later.
      assert submitted.ksef_number == nil
      assert InvoiceStatus.pending?(submitted)
      refute InvoiceStatus.accepted?(submitted)
    end
  end

  describe "close/3 and status/3" do
    test "closes the session", ctx do
      stub_with(fn conn ->
        assert conn.request_path == "/v2/sessions/online/20260901-SE-ABC/close"
        assert conn.method == "POST"

        Conn.send_resp(conn, 204, "")
      end)

      assert :ok = Sessions.close(ctx.config, ctx.session, ctx.sending)
    end

    test "reports counts and UPO references", ctx do
      stub_json(%{
        "status" => %{"code" => 200, "description" => "Sesja przetworzona"},
        "invoiceCount" => 3,
        "successfulInvoiceCount" => 2,
        "failedInvoiceCount" => 1,
        "upo" => %{"pages" => [%{"referenceNumber" => "20260901-UP-ABC"}]}
      })

      assert {:ok, info} = Sessions.status(ctx.config, ctx.session, ctx.sending)
      assert info.successful_invoice_count == 2
      assert info.failed_invoice_count == 1
      assert info.upo_reference_numbers == ["20260901-UP-ABC"]
    end

    test "await returns once processing finishes", ctx do
      count = :counters.new(1, [])

      stub_with(fn conn ->
        :counters.add(count, 1, 1)
        code = if :counters.get(count, 1) < 3, do: 100, else: 200

        Req.Test.json(conn, %{"status" => %{"code" => code, "description" => "x"}})
      end)

      assert {:ok, info} =
               Sessions.await(ctx.config, ctx.session, ctx.sending, interval: 1, timeout: 1_000)

      assert EhKsef.Sessions.SessionInfo.finished?(info)
    end

    test "a finished session can still contain rejected invoices", ctx do
      stub_json(%{
        "status" => %{"code" => 200, "description" => "Sesja przetworzona"},
        "failedInvoiceCount" => 2
      })

      assert {:ok, info} = Sessions.await(ctx.config, ctx.session, ctx.sending, interval: 1)
      assert EhKsef.Sessions.SessionInfo.finished?(info)
      refute EhKsef.Sessions.SessionInfo.failed?(info)
      assert info.failed_invoice_count == 2
    end
  end

  describe "invoices/4" do
    test "lists every invoice's outcome", ctx do
      stub_json(%{
        "invoices" => [
          %{
            "referenceNumber" => "20260901-EI-001",
            "ksefNumber" => "5265877635-20260901-01ABCDEF1234-7A",
            "status" => %{"code" => 200, "description" => "Przyjęta"}
          },
          %{
            "referenceNumber" => "20260901-EI-002",
            "status" => %{
              "code" => 440,
              "description" => "Błąd walidacji",
              "details" => ["P_1 jest wymagane"]
            }
          }
        ]
      })

      assert {:ok, [accepted, rejected]} =
               Sessions.invoices(ctx.config, ctx.session, ctx.sending)

      assert InvoiceStatus.accepted?(accepted)
      assert accepted.ksef_number == "5265877635-20260901-01ABCDEF1234-7A"

      assert InvoiceStatus.rejected?(rejected)
      assert rejected.errors == ["P_1 jest wymagane"]
      assert rejected.ksef_number == nil
    end

    test "failed_only uses the dedicated endpoint", ctx do
      stub_with(fn conn ->
        assert conn.request_path == "/v2/sessions/20260901-SE-ABC/invoices/failed"
        Req.Test.json(conn, %{"invoices" => []})
      end)

      assert {:ok, []} =
               Sessions.invoices(ctx.config, ctx.session, ctx.sending, failed_only: true)
    end
  end

  describe "continuation-token paging" do
    test "session invoices send the token as a header, never as pageOffset", ctx do
      # KSeF removed pageOffset from this endpoint; sending it is silently
      # ignored, so a caller asking for page two quietly gets page one again.
      stub_with(fn conn ->
        assert Conn.get_req_header(conn, "x-continuation-token") == ["page-2"]
        refute conn.query_string =~ "pageOffset"
        assert conn.query_string =~ "pageSize=10"

        Req.Test.json(conn, %{"invoices" => []})
      end)

      assert {:ok, _invoices} =
               Sessions.invoices(ctx.config, ctx.session, "20260901-SO-ABC",
                 page_size: 10,
                 continuation_token: "page-2"
               )
    end

    test "failed-only invoices page the same way", ctx do
      stub_with(fn conn ->
        assert conn.request_path =~ "/invoices/failed"
        assert Conn.get_req_header(conn, "x-continuation-token") == ["page-2"]
        refute conn.query_string =~ "pageOffset"

        Req.Test.json(conn, %{"invoices" => []})
      end)

      assert {:ok, _invoices} =
               Sessions.invoices(ctx.config, ctx.session, "20260901-SO-ABC",
                 failed_only: true,
                 continuation_token: "page-2"
               )
    end

    test "the session list pages the same way", ctx do
      stub_with(fn conn ->
        assert conn.request_path == "/v2/sessions"
        assert Conn.get_req_header(conn, "x-continuation-token") == ["page-2"]
        refute conn.query_string =~ "pageOffset"

        Req.Test.json(conn, %{"sessions" => []})
      end)

      assert {:ok, _body} = Sessions.list(ctx.config, ctx.session, continuation_token: "page-2")
    end

    test "the first page sends no continuation header", ctx do
      stub_with(fn conn ->
        assert Conn.get_req_header(conn, "x-continuation-token") == []
        Req.Test.json(conn, %{"invoices" => []})
      end)

      assert {:ok, _invoices} = Sessions.invoices(ctx.config, ctx.session, "20260901-SO-ABC")
    end
  end

  describe "UPO retrieval" do
    test "fetches an invoice UPO by invoice reference", ctx do
      stub_with(fn conn ->
        assert conn.request_path == "/v2/sessions/20260901-SE-ABC/invoices/20260901-EI-001/upo"

        conn
        |> Conn.put_resp_content_type("application/xml")
        |> Conn.send_resp(200, "<Potwierdzenie/>")
      end)

      assert {:ok, "<Potwierdzenie/>"} =
               Sessions.invoice_upo(ctx.config, ctx.session, ctx.sending, "20260901-EI-001")
    end

    test "fetches an invoice UPO by KSeF number", ctx do
      stub_with(fn conn ->
        assert conn.request_path ==
                 "/v2/sessions/20260901-SE-ABC/invoices/ksef/5265877635-20260901-01ABCDEF1234-7A/upo"

        conn
        |> Conn.put_resp_content_type("application/xml")
        |> Conn.send_resp(200, "<Potwierdzenie/>")
      end)

      assert {:ok, _xml} =
               Sessions.invoice_upo(
                 ctx.config,
                 ctx.session,
                 ctx.sending,
                 "5265877635-20260901-01ABCDEF1234-7A",
                 by: :ksef_number
               )
    end

    test "fetches the collective session UPO", ctx do
      stub_with(fn conn ->
        assert conn.request_path == "/v2/sessions/20260901-SE-ABC/upo/20260901-UP-ABC"

        conn
        |> Conn.put_resp_content_type("application/xml")
        |> Conn.send_resp(200, "<Potwierdzenie/>")
      end)

      assert {:ok, _xml} =
               Sessions.session_upo(ctx.config, ctx.session, ctx.sending, "20260901-UP-ABC")
    end
  end

  describe "batch sessions" do
    test "declares the package and its parts, and returns upload URLs", ctx do
      test_pid = self()
      archive = :binary.copy("z", 250)
      parts = Sessions.split_package(ctx.config, archive, part_size: 100)

      assert length(parts) == 3

      stub_with(fn conn ->
        assert conn.request_path == "/v2/sessions/batch"
        {:ok, body, conn} = Conn.read_body(conn)
        send(test_pid, {:body, Jason.decode!(body)})

        conn
        |> Conn.put_status(201)
        |> Req.Test.json(%{
          "referenceNumber" => "20260901-SB-ABC",
          "partUploadRequests" => [
            %{
              "ordinalNumber" => 1,
              "method" => "PUT",
              "url" => "https://storage.example/part/1",
              "headers" => %{"x-ms-blob-type" => "BlockBlob"}
            }
          ]
        })
      end)

      assert {:ok, sending} = Sessions.open_batch(ctx.config, ctx.session, archive, parts)
      assert sending.reference_number == "20260901-SB-ABC"
      assert [%{"url" => "https://storage.example/part/1"}] = sending.upload_requests

      assert_received {:body, body}
      assert body["batchFile"]["fileSize"] == 250
      assert body["batchFile"]["compressionType"] == "Zip"
      assert length(body["batchFile"]["fileParts"]) == 3
      assert %{"ordinalNumber" => 1, "fileSize" => 100} = hd(body["batchFile"]["fileParts"])
    end

    test "uploads a part to the presigned URL with the headers KSeF supplied", ctx do
      test_pid = self()

      stub_with(fn conn ->
        {:ok, body, conn} = Conn.read_body(conn)

        send(
          test_pid,
          {:upload, conn.method, conn.request_path, body,
           Conn.get_req_header(conn, "x-ms-blob-type")}
        )

        Conn.send_resp(conn, 201, "")
      end)

      upload_request = %{
        "method" => "PUT",
        "url" => "https://storage.example/part/1",
        "headers" => %{"x-ms-blob-type" => "BlockBlob"}
      }

      assert :ok = Sessions.upload_part(ctx.config, upload_request, "part-bytes")

      # The signature covers the headers, so they must be sent verbatim.
      assert_received {:upload, "PUT", "/part/1", "part-bytes", ["BlockBlob"]}
    end

    test "closes a batch session on its own endpoint", ctx do
      stub_with(fn conn ->
        assert conn.request_path == "/v2/sessions/batch/20260901-SB-ABC/close"
        Conn.send_resp(conn, 204, "")
      end)

      assert :ok = Sessions.close_batch(ctx.config, ctx.session, "20260901-SB-ABC")
    end

    test "an empty archive declares no parts" do
      config = EhKsef.Config.new(environment: :test)

      assert Sessions.split_package(config, "") == []
    end

    test "split_package hashes every part" do
      config = EhKsef.Config.new(environment: :test)
      parts = Sessions.split_package(config, :binary.copy("x", 100), part_size: 40)

      assert Enum.map(parts, & &1.size) == [40, 40, 20]

      for part <- parts do
        assert part.hash == :sha256 |> :crypto.hash(part.content) |> Base.encode64()
      end
    end
  end

  describe "build_archive/1" do
    test "produces a ZIP readable by the standard library" do
      archive = Sessions.build_archive(["<a>1</a>", "<b>2</b>"])

      assert binary_part(archive, 0, 2) == "PK"
      assert {:ok, entries} = :zip.extract(archive, [:memory])

      assert entries
             |> Enum.map(fn {name, content} -> {to_string(name), content} end)
             |> Enum.sort() == [{"1.xml", "<a>1</a>"}, {"2.xml", "<b>2</b>"}]
    end

    test "accepts explicit entry names" do
      archive = Sessions.build_archive(%{"FV-1.xml" => "<a/>", "FV-2.xml" => "<b/>"})

      assert {:ok, entries} = :zip.extract(archive, [:memory])
      names = entries |> Enum.map(fn {name, _} -> to_string(name) end) |> Enum.sort()

      assert names == ["FV-1.xml", "FV-2.xml"]
    end

    test "round-trips Polish characters" do
      xml = "<Nazwa>Zażółć gęślą jaźń</Nazwa>"

      assert {:ok, [{_name, content}]} =
               ["FV.xml"] && :zip.extract(Sessions.build_archive([xml]), [:memory])

      assert content == xml
    end
  end

  describe "prepare_package/4" do
    setup %{config: config} do
      {certificate, _key} = EhKsef.KeyStore.Static.self_signed(:symmetric_key_encryption)
      EhKsef.KeyStore.Static.put_certificates([certificate])
      config = %{config | key_store: EhKsef.KeyStore.Static}
      {:ok, encryption} = EhKsef.Crypto.generate_encryption(config, certificate)

      {:ok, config: config, encryption: encryption}
    end

    test "declares the encrypted bytes, not the plaintext ones", ctx do
      # KSeF checks `fileParts[].fileHash` against what is uploaded, and what is
      # uploaded is ciphertext. Declaring the plaintext hash fails the whole batch.
      archive = Sessions.build_archive(["<a>1</a>"])

      assert {:ok, [part]} = Sessions.prepare_package(ctx.config, archive, ctx.encryption)

      assert part.size == byte_size(part.content)
      assert part.hash == EhKsef.Crypto.file_metadata(ctx.config, part.content).hash
      refute part.hash == part.plaintext_hash
    end

    test "splits before encrypting, so each part decrypts on its own", ctx do
      archive = Sessions.build_archive(Enum.map(1..5, &"<inv>#{&1}</inv>"))

      assert {:ok, parts} =
               Sessions.prepare_package(ctx.config, archive, ctx.encryption, part_size: 40)

      assert length(parts) > 1

      rebuilt =
        Enum.map_join(parts, fn part ->
          {:ok, plaintext} = EhKsef.Crypto.decrypt(ctx.config, part.content, ctx.encryption)
          plaintext
        end)

      assert rebuilt == archive
    end

    test "numbers parts from one, in order", ctx do
      archive = Sessions.build_archive(Enum.map(1..4, &"<inv>#{&1}</inv>"))

      assert {:ok, parts} =
               Sessions.prepare_package(ctx.config, archive, ctx.encryption, part_size: 50)

      assert Enum.map(parts, & &1.ordinal) == Enum.to_list(1..length(parts))
    end

    test "an empty archive yields no parts", ctx do
      assert {:ok, []} = Sessions.prepare_package(ctx.config, "", ctx.encryption)
    end
  end
end
