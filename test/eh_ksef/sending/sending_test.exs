defmodule EhKsef.SendingTest do
  use EhKsef.Case, async: true

  doctest EhKsef.FormCode
  doctest EhKsef.Sending
  doctest EhKsef.Sending.InvoiceStatus
  doctest EhKsef.Sending.Status

  alias EhKsef.Sending
  alias EhKsef.Sending.InvoiceStatus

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
     sending: %Sending.Session{
       mode: :interactive,
       reference_number: "20260901-SE-ABC",
       encryption: encryption
     }}
  end

  describe "open_interactive/3" do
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

      assert {:ok, sending} = Sending.open_interactive(ctx.config, ctx.session)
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
               Sending.open_interactive(config, ctx.session, form_code: :fa2)

      assert message =~ "only on the TEST environment"
    end

    test "allows FA(2) on TEST", ctx do
      stub_json(%{"referenceNumber" => "20260901-SE-ABC"}, status: 201)

      assert {:ok, _sending} = Sending.open_interactive(ctx.config, ctx.session, form_code: :fa2)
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
               Sending.send_invoice(ctx.config, ctx.session, ctx.sending, @invoice_xml)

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
               Sending.send_invoice(ctx.config, ctx.session, ctx.sending, @invoice_xml)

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
               Sending.send_invoice(ctx.config, ctx.session, ctx.sending, @invoice_xml,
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
               Sending.send_invoice(ctx.config, ctx.session, ctx.sending, @invoice_xml)

      # No KSeF number yet, and pending? is true — validation happens later.
      assert submitted.ksef_number == nil
      assert InvoiceStatus.pending?(submitted)
      refute InvoiceStatus.accepted?(submitted)
      refute InvoiceStatus.rejected?(submitted)
    end
  end

  describe "send_all/4" do
    test "runs the whole flow and splits invoices by verdict", ctx do
      stub_flow(
        invoices: [
          %{"referenceNumber" => "EI-1", "ksefNumber" => "KSEF-1", "status" => %{"code" => 200}},
          %{
            "referenceNumber" => "EI-2",
            "status" => %{"code" => 440, "description" => "Odrzucona"}
          }
        ]
      )

      assert {:ok, result} =
               Sending.send_all(ctx.config, ctx.session, [@invoice_xml, @invoice_xml],
                 interval: 1
               )

      assert [%InvoiceStatus{ksef_number: "KSEF-1"}] = result.accepted
      assert [%InvoiceStatus{reference_number: "EI-2"}] = result.rejected
      assert result.upo == "<UPO/>"
      assert result.status.upo_reference_numbers == ["UP-1"]
      assert result.session.reference_number == "SE-1"

      # The order matters: the UPO exists only after the close, and the KSeF
      # numbers only after validation has finished.
      assert_received {:called, "POST", "/v2/sessions/online"}
      assert_received {:called, "POST", "/v2/sessions/online/SE-1/invoices"}
      assert_received {:called, "POST", "/v2/sessions/online/SE-1/invoices"}
      assert_received {:called, "POST", "/v2/sessions/online/SE-1/close"}
      assert_received {:called, "GET", "/v2/sessions/SE-1"}
      assert_received {:called, "GET", "/v2/sessions/SE-1/invoices"}
      assert_received {:called, "GET", "/v2/sessions/SE-1/upo/UP-1"}
    end

    test "reports rejections on the success path, because a closed session can have them",
         ctx do
      stub_flow(
        invoices: [
          %{
            "referenceNumber" => "EI-1",
            "status" => %{"code" => 440, "description" => "Odrzucona"}
          }
        ]
      )

      assert {:ok, result} =
               Sending.send_all(ctx.config, ctx.session, [@invoice_xml], interval: 1)

      assert result.accepted == []
      assert [%InvoiceStatus{}] = result.rejected
    end

    test "skips the UPO when asked", ctx do
      stub_flow(invoices: [])

      assert {:ok, result} =
               Sending.send_all(ctx.config, ctx.session, [@invoice_xml], interval: 1, upo: false)

      assert result.upo == nil
      refute_received {:called, "GET", "/v2/sessions/SE-1/upo/UP-1"}
    end

    test "closes the session even when sending fails", ctx do
      test_pid = self()

      stub_with(fn conn ->
        send(test_pid, {:called, conn.request_path})

        case conn.request_path do
          "/v2/sessions/online" ->
            conn |> Conn.put_status(201) |> Req.Test.json(%{"referenceNumber" => "SE-1"})

          "/v2/sessions/online/SE-1/invoices" ->
            conn |> Conn.put_status(500) |> Req.Test.json(%{"detail" => "boom"})

          "/v2/sessions/online/SE-1/close" ->
            Conn.send_resp(conn, 204, "")
        end
      end)

      assert {:error, %EhKsef.Error{}} =
               Sending.send_all(ctx.config, ctx.session, [@invoice_xml], interval: 1)

      # An abandoned session holds a slot against the per-context cap until it
      # expires, so the close has to happen even on the failure path.
      assert_received {:called, "/v2/sessions/online"}
      assert_received {:called, "/v2/sessions/online/SE-1/invoices"}
      assert_received {:called, "/v2/sessions/online/SE-1/close"}
    end

    test "reports a failure to open without attempting anything else", ctx do
      test_pid = self()

      stub_with(fn conn ->
        send(test_pid, {:called, conn.request_path})
        conn |> Conn.put_status(403) |> Req.Test.json(%{"detail" => "no permission"})
      end)

      assert {:error, %EhKsef.Error{kind: :forbidden}} =
               Sending.send_all(ctx.config, ctx.session, [@invoice_xml])

      assert_received {:called, "/v2/sessions/online"}
      refute_received {:called, _path}
    end

    test "sends nothing but still opens and closes for an empty list", ctx do
      stub_flow(invoices: [])

      assert {:ok, result} = Sending.send_all(ctx.config, ctx.session, [], interval: 1)

      assert result.accepted == []
      refute_received {:called, "POST", "/v2/sessions/online/SE-1/invoices"}
    end
  end

  describe "close/3 and status/3" do
    test "closes the session", ctx do
      stub_with(fn conn ->
        assert conn.request_path == "/v2/sessions/online/20260901-SE-ABC/close"
        assert conn.method == "POST"

        Conn.send_resp(conn, 204, "")
      end)

      assert :ok = Sending.close(ctx.config, ctx.session, ctx.sending)
    end

    test "reports counts and UPO references", ctx do
      stub_json(%{
        "status" => %{"code" => 200, "description" => "Sesja przetworzona"},
        "invoiceCount" => 3,
        "successfulInvoiceCount" => 2,
        "failedInvoiceCount" => 1,
        "upo" => %{"pages" => [%{"referenceNumber" => "20260901-UP-ABC"}]}
      })

      assert {:ok, info} = Sending.status(ctx.config, ctx.session, ctx.sending)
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
               Sending.await(ctx.config, ctx.session, ctx.sending, interval: 1, timeout: 1_000)

      assert EhKsef.Sending.Status.finished?(info)
    end

    test "a finished session can still contain rejected invoices", ctx do
      stub_json(%{
        "status" => %{"code" => 200, "description" => "Sesja przetworzona"},
        "failedInvoiceCount" => 2
      })

      assert {:ok, info} = Sending.await(ctx.config, ctx.session, ctx.sending, interval: 1)
      assert EhKsef.Sending.Status.finished?(info)
      refute EhKsef.Sending.Status.failed?(info)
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
               Sending.invoices(ctx.config, ctx.session, ctx.sending)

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
               Sending.invoices(ctx.config, ctx.session, ctx.sending, failed_only: true)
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
               Sending.invoices(ctx.config, ctx.session, "20260901-SO-ABC",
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
               Sending.invoices(ctx.config, ctx.session, "20260901-SO-ABC",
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

      assert {:ok, _body} = Sending.list(ctx.config, ctx.session, continuation_token: "page-2")
    end

    test "the first page sends no continuation header", ctx do
      stub_with(fn conn ->
        assert Conn.get_req_header(conn, "x-continuation-token") == []
        Req.Test.json(conn, %{"invoices" => []})
      end)

      assert {:ok, _invoices} = Sending.invoices(ctx.config, ctx.session, "20260901-SO-ABC")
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
               Sending.invoice_upo(ctx.config, ctx.session, ctx.sending, "20260901-EI-001")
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
               Sending.invoice_upo(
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
               Sending.session_upo(ctx.config, ctx.session, ctx.sending, "20260901-UP-ABC")
    end
  end

  describe "batch sessions" do
    test "declares the package and its parts, and returns upload URLs", ctx do
      test_pid = self()
      archive = :binary.copy("z", 250)

      {:ok, package} =
        Sending.prepare_package(ctx.config, archive,
          encryption: ctx.encryption,
          part_size: 100
        )

      assert length(package.parts) == 3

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

      assert {:ok, sending} = Sending.open_batch(ctx.config, ctx.session, package)
      assert sending.mode == :batch
      assert sending.reference_number == "20260901-SB-ABC"

      assert [%Sending.UploadRequest{ordinal: 1, method: :put} = request] =
               sending.upload_requests

      assert request.url == "https://storage.example/part/1"
      assert request.headers == [{"x-ms-blob-type", "BlockBlob"}]

      assert_received {:body, body}
      assert body["batchFile"]["fileSize"] == 250
      assert body["batchFile"]["compressionType"] == "Zip"
      assert length(body["batchFile"]["fileParts"]) == 3
      assert %{"ordinalNumber" => 1} = hd(body["batchFile"]["fileParts"])
    end

    test "the session declares the same key the parts were encrypted with", ctx do
      test_pid = self()
      {:ok, package} = Sending.prepare_package(ctx.config, :binary.copy("z", 10))

      stub_with(fn conn ->
        {:ok, body, conn} = Conn.read_body(conn)
        send(test_pid, {:body, Jason.decode!(body)})

        conn |> Conn.put_status(201) |> Req.Test.json(%{"referenceNumber" => "20260901-SB-ABC"})
      end)

      assert {:ok, sending} = Sending.open_batch(ctx.config, ctx.session, package)
      assert_received {:body, body}

      # The whole point of Package: the key the session declares and the key the
      # parts were encrypted with cannot be different values, because there is only
      # one. A mismatch used to be accepted here and fail server-side minutes later.
      assert sending.encryption == package.encryption

      assert body["encryption"]["initializationVector"] ==
               Base.encode64(package.encryption.iv)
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

      {:ok, request} =
        Sending.UploadRequest.from_api(%{
          "method" => "PUT",
          "url" => "https://storage.example/part/1",
          "headers" => %{"x-ms-blob-type" => "BlockBlob"}
        })

      assert :ok = Sending.upload_part(ctx.config, request, "part-bytes")

      # The signature covers the headers, so they must be sent verbatim.
      assert_received {:upload, "PUT", "/part/1", "part-bytes", ["BlockBlob"]}
    end

    test "upload_parts pairs requests with parts by ordinal, not by position", ctx do
      test_pid = self()
      {:ok, package} = Sending.prepare_package(ctx.config, :binary.copy("z", 250), part_size: 100)

      stub_with(fn conn ->
        {:ok, body, conn} = Conn.read_body(conn)
        send(test_pid, {:upload, conn.request_path, body})

        Conn.send_resp(conn, 201, "")
      end)

      # KSeF's requests arrive out of order relative to the parts list. Pairing by
      # position would send part 1's bytes to part 3's URL.
      {:ok, third} = Sending.UploadRequest.from_api(request_body(3))
      {:ok, first} = Sending.UploadRequest.from_api(request_body(1))
      {:ok, second} = Sending.UploadRequest.from_api(request_body(2))

      sending = %Sending.Session{
        mode: :batch,
        reference_number: "20260901-SB-ABC",
        encryption: package.encryption,
        upload_requests: [third, first, second]
      }

      assert :ok = Sending.upload_parts(ctx.config, sending, package)

      by_ordinal = Map.new(package.parts, &{&1.ordinal, &1.content})

      for ordinal <- [3, 1, 2] do
        assert_received {:upload, path, body}
        assert path == "/part/#{ordinal}"
        assert body == by_ordinal[ordinal]
      end
    end

    test "upload_parts refuses a package that is not the one the session declared", ctx do
      {:ok, package} = Sending.prepare_package(ctx.config, :binary.copy("z", 250), part_size: 100)
      {:ok, request} = Sending.UploadRequest.from_api(request_body(1))

      sending = %Sending.Session{
        mode: :batch,
        reference_number: "20260901-SB-ABC",
        encryption: package.encryption,
        upload_requests: [request]
      }

      assert {:error, %EhKsef.Error{kind: :validation, message: message}} =
               Sending.upload_parts(ctx.config, sending, package)

      assert message =~ "1 upload requests for a package of 3 parts"
    end

    test "closes a batch session on its own endpoint", ctx do
      stub_with(fn conn ->
        assert conn.request_path == "/v2/sessions/batch/20260901-SB-ABC/close"
        Conn.send_resp(conn, 204, "")
      end)

      sending = Sending.Session.new(:batch, "20260901-SB-ABC")

      assert :ok = Sending.close(ctx.config, ctx.session, sending)
    end

    test "an interactive and a batch session close at different endpoints", ctx do
      test_pid = self()

      stub_with(fn conn ->
        send(test_pid, {:closed, conn.request_path})
        Conn.send_resp(conn, 204, "")
      end)

      assert :ok =
               Sending.close(ctx.config, ctx.session, Sending.Session.new(:interactive, "ref"))

      assert_received {:closed, "/v2/sessions/online/ref/close"}

      assert :ok = Sending.close(ctx.config, ctx.session, Sending.Session.new(:batch, "ref"))
      assert_received {:closed, "/v2/sessions/batch/ref/close"}
    end

    test "a session rebuilt without its key refuses to send", ctx do
      sending = Sending.Session.new(:interactive, "20260901-SE-ABC")

      assert {:error, %EhKsef.Error{kind: :validation, message: message}} =
               Sending.send_invoice(ctx.config, ctx.session, sending, @invoice_xml)

      assert message =~ "carries no encryption key"
    end

    test "a batch session refuses an inline invoice", ctx do
      sending = %Sending.Session{
        mode: :batch,
        reference_number: "20260901-SB-ABC",
        encryption: ctx.encryption
      }

      assert {:error, %EhKsef.Error{kind: :validation, message: message}} =
               Sending.send_invoice(ctx.config, ctx.session, sending, @invoice_xml)

      assert message =~ "is a batch session"
    end

    test "an empty archive declares no parts" do
      config = EhKsef.Config.new(environment: :test)

      assert Sending.split_package(config, "") == []
    end

    test "split_package hashes every part" do
      config = EhKsef.Config.new(environment: :test)
      parts = Sending.split_package(config, :binary.copy("x", 100), part_size: 40)

      assert Enum.map(parts, & &1.size) == [40, 40, 20]

      for part <- parts do
        assert part.hash == :sha256 |> :crypto.hash(part.content) |> Base.encode64()
      end
    end
  end

  describe "build_archive/1" do
    test "produces a ZIP readable by the standard library" do
      archive = Sending.build_archive(["<a>1</a>", "<b>2</b>"])

      assert binary_part(archive, 0, 2) == "PK"
      assert {:ok, entries} = :zip.extract(archive, [:memory])

      assert entries
             |> Enum.map(fn {name, content} -> {to_string(name), content} end)
             |> Enum.sort() == [{"1.xml", "<a>1</a>"}, {"2.xml", "<b>2</b>"}]
    end

    test "accepts explicit entry names" do
      archive = Sending.build_archive(%{"FV-1.xml" => "<a/>", "FV-2.xml" => "<b/>"})

      assert {:ok, entries} = :zip.extract(archive, [:memory])
      names = entries |> Enum.map(fn {name, _} -> to_string(name) end) |> Enum.sort()

      assert names == ["FV-1.xml", "FV-2.xml"]
    end

    test "round-trips Polish characters" do
      xml = "<Nazwa>Zażółć gęślą jaźń</Nazwa>"

      assert {:ok, [{_name, content}]} =
               ["FV.xml"] && :zip.extract(Sending.build_archive([xml]), [:memory])

      assert content == xml
    end
  end

  describe "prepare_package/3" do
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
      archive = Sending.build_archive(["<a>1</a>"])

      assert {:ok, %Sending.Package{parts: [part]} = package} =
               Sending.prepare_package(ctx.config, archive, encryption: ctx.encryption)

      assert part.size == byte_size(part.content)
      assert part.hash == EhKsef.Crypto.file_metadata(ctx.config, part.content).hash
      refute part.hash == part.plaintext_hash

      # The package's own metadata describes the plaintext archive.
      assert package.size == byte_size(archive)
      assert package.hash == EhKsef.Crypto.file_metadata(ctx.config, archive).hash
    end

    test "splits before encrypting, so each part decrypts on its own", ctx do
      archive = Sending.build_archive(Enum.map(1..5, &"<inv>#{&1}</inv>"))

      assert {:ok, package} =
               Sending.prepare_package(ctx.config, archive,
                 encryption: ctx.encryption,
                 part_size: 40
               )

      assert length(package.parts) > 1

      rebuilt =
        Enum.map_join(package.parts, fn part ->
          {:ok, plaintext} = EhKsef.Crypto.decrypt(ctx.config, part.content, ctx.encryption)
          plaintext
        end)

      assert rebuilt == archive
    end

    test "numbers parts from one, in order", ctx do
      archive = Sending.build_archive(Enum.map(1..4, &"<inv>#{&1}</inv>"))

      assert {:ok, package} =
               Sending.prepare_package(ctx.config, archive,
                 encryption: ctx.encryption,
                 part_size: 50
               )

      assert Enum.map(package.parts, & &1.ordinal) == Enum.to_list(1..length(package.parts))
    end

    test "an empty archive yields no parts", ctx do
      assert {:ok, %Sending.Package{parts: []}} =
               Sending.prepare_package(ctx.config, "", encryption: ctx.encryption)
    end

    test "generates a key when none is given, and returns it on the package", ctx do
      # Nothing is lost by omitting the key: it comes back attached to the parts it
      # encrypted, which is the only place it is needed.
      assert {:ok, package} = Sending.prepare_package(ctx.config, "some-archive")

      assert %EhKsef.Crypto.Encryption{} = package.encryption

      assert {:ok, "some-archive"} =
               package.parts
               |> Enum.map_join(& &1.content)
               |> then(&EhKsef.Crypto.decrypt(ctx.config, &1, package.encryption))
    end

    test "build_package/3 archives and prepares in one step", ctx do
      assert {:ok, package} = Sending.build_package(ctx.config, ["<a>1</a>", "<b>2</b>"])

      plaintext =
        package.parts
        |> Enum.map_join(& &1.content)
        |> then(&EhKsef.Crypto.decrypt(ctx.config, &1, package.encryption))
        |> then(fn {:ok, archive} -> archive end)

      assert {:ok, entries} = :zip.extract(plaintext, [:memory])
      assert length(entries) == 2
    end

    test "a part hides its bytes from inspect/2", ctx do
      {:ok, package} = Sending.prepare_package(ctx.config, :binary.copy("x", 5_000))

      inspected = inspect(hd(package.parts))

      # A 100 MB part would otherwise flood a log line or a crash dump.
      refute inspected =~ "xxxx"
      assert inspected =~ "bytes"
    end
  end

  # The whole interactive flow against one stub: open, send, close, status,
  # invoices, UPO. Routing on the path is what lets a single test assert the order
  # of the five calls that matter, which is what send_all/4 exists to get right.
  defp stub_flow(opts) do
    test_pid = self()

    stub_with(fn conn ->
      send(test_pid, {:called, conn.method, conn.request_path})

      case {conn.method, conn.request_path} do
        {"POST", "/v2/sessions/online"} ->
          conn |> Conn.put_status(201) |> Req.Test.json(%{"referenceNumber" => "SE-1"})

        {"POST", "/v2/sessions/online/SE-1/invoices"} ->
          conn
          |> Conn.put_status(202)
          |> Req.Test.json(%{"referenceNumber" => "EI-#{System.unique_integer([:positive])}"})

        {"POST", "/v2/sessions/online/SE-1/close"} ->
          Conn.send_resp(conn, 204, "")

        {"GET", "/v2/sessions/SE-1"} ->
          Req.Test.json(conn, %{
            "status" => %{"code" => 200, "description" => "Sesja przetworzona"},
            "upo" => %{"pages" => [%{"referenceNumber" => "UP-1"}]}
          })

        {"GET", "/v2/sessions/SE-1/invoices"} ->
          Req.Test.json(conn, %{"invoices" => Keyword.fetch!(opts, :invoices)})

        {"GET", "/v2/sessions/SE-1/upo/UP-1"} ->
          conn
          |> Conn.put_resp_content_type("application/xml")
          |> Conn.send_resp(200, "<UPO/>")
      end
    end)
  end

  # A presigned upload target as KSeF returns it, for one part.
  defp request_body(ordinal) do
    %{
      "ordinalNumber" => ordinal,
      "method" => "PUT",
      "url" => "https://storage.example/part/#{ordinal}",
      "headers" => %{"x-ms-blob-type" => "BlockBlob"}
    }
  end

  describe "InvoiceStatus predicates on a status code KSeF did not send as an integer" do
    test "all three answer rather than raising" do
      # `from_api/1` takes `status["code"]` as it arrives. When it is not an integer,
      # `accepted?/1` and `rejected?/1` have always answered `false`; `pending?/1` used
      # to have no clause for it and raised `FunctionClauseError` instead.
      status = %InvoiceStatus{reference_number: "r", status_code: "150"}

      refute InvoiceStatus.pending?(status)
      refute InvoiceStatus.accepted?(status)
      refute InvoiceStatus.rejected?(status)
    end
  end
end
