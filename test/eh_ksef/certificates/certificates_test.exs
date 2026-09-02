defmodule EhKsef.CertificatesTest do
  use EhKsef.Case, async: true

  doctest EhKsef.Certificates.Certificate
  doctest EhKsef.Certificates.Enrollment
  doctest EhKsef.Certificates.Limits

  alias EhKsef.Certificates
  alias EhKsef.Certificates.{Certificate, Enrollment, EnrollmentData}

  setup do
    {:ok, session: %EhKsef.Session{access_token: "access-token"}}
  end

  defp der do
    X509.PrivateKey.new_ec(:secp256r1)
    |> X509.Certificate.self_signed("/C=PL/CN=Jan Kowalski")
    |> X509.Certificate.to_der()
  end

  describe "limits/2" do
    test "reports the allowance", ctx do
      stub_with(fn conn ->
        assert conn.request_path == "/v2/certificates/limits"
        assert Conn.get_req_header(conn, "authorization") == ["Bearer access-token"]

        Req.Test.json(conn, %{
          "canRequest" => true,
          "enrollment" => %{"remaining" => 8, "limit" => 10},
          "certificate" => %{"remaining" => 2, "limit" => 3}
        })
      end)

      assert {:ok, limits} = Certificates.limits(ctx.config, ctx.session)
      assert limits.can_request?
      assert limits.certificate == %{remaining: 2, limit: 3}
    end
  end

  describe "enrollment_data/2" do
    test "decodes the subject KSeF will issue under", ctx do
      stub_json(%{
        "commonName" => "Jan Kowalski",
        "countryName" => "PL",
        "givenName" => ["Jan", "Maria"],
        "surname" => "Kowalski",
        "serialNumber" => "PNOPL-88102341294"
      })

      assert {:ok, %EnrollmentData{} = data} =
               Certificates.enrollment_data(ctx.config, ctx.session)

      assert data.given_names == ["Jan", "Maria"]
      assert data.serial_number == "PNOPL-88102341294"
      refute EnrollmentData.organization?(data)
    end

    test "a KSeF-token session is refused, as documented", ctx do
      # Enrollment data derives from the certificate you authenticated with, so
      # there is nothing to derive it from on a token session.
      stub_json(%{"title" => "Forbidden", "detail" => "Wymagane uwierzytelnienie podpisem"},
        status: 403
      )

      assert {:error, %EhKsef.Error{kind: :forbidden} = error} =
               Certificates.enrollment_data(ctx.config, ctx.session)

      assert EhKsef.Error.reauth_required?(error)
    end
  end

  describe "enroll/4" do
    test "Base64-encodes the CSR and sends the name and type", ctx do
      test_pid = self()

      stub_with(fn conn ->
        assert conn.request_path == "/v2/certificates/enrollments"
        {:ok, body, conn} = Conn.read_body(conn)
        send(test_pid, {:body, Jason.decode!(body)})

        conn
        |> Conn.put_status(202)
        |> Req.Test.json(%{
          "referenceNumber" => "20260901-CE-ABC",
          "timestamp" => "2026-09-01T10:00:00+00:00"
        })
      end)

      assert {:ok, enrollment} =
               Certificates.enroll(ctx.config, ctx.session, "raw-csr-bytes",
                 name: "Billing",
                 type: :offline
               )

      assert enrollment.reference_number == "20260901-CE-ABC"

      assert_received {:body, body}
      assert body["csr"] == Base.encode64("raw-csr-bytes")
      assert body["certificateName"] == "Billing"
      assert body["certificateType"] == "Offline"
      refute Map.has_key?(body, "validFrom")
    end

    test "defaults to an authentication certificate", ctx do
      test_pid = self()

      stub_with(fn conn ->
        {:ok, body, conn} = Conn.read_body(conn)
        send(test_pid, {:body, Jason.decode!(body)})

        conn |> Conn.put_status(202) |> Req.Test.json(%{"referenceNumber" => "r"})
      end)

      assert {:ok, _enrollment} = Certificates.enroll(ctx.config, ctx.session, "csr")

      assert_received {:body, body}
      assert body["certificateType"] == "Authentication"
    end
  end

  describe "status/3 and await/4" do
    test "reports an issued certificate", ctx do
      stub_json(%{
        "requestDate" => "2026-09-01T10:00:00+00:00",
        "status" => %{"code" => 200, "description" => "Wystawiony"},
        "certificateSerialNumber" => "01ABCDEF"
      })

      assert {:ok, enrollment} = Certificates.status(ctx.config, ctx.session, "20260901-CE-ABC")
      assert Enrollment.issued?(enrollment)
      assert enrollment.certificate_serial_number == "01ABCDEF"
    end

    test "await returns once issued", ctx do
      count = :counters.new(1, [])

      stub_with(fn conn ->
        :counters.add(count, 1, 1)

        if :counters.get(count, 1) < 3 do
          Req.Test.json(conn, %{"status" => %{"code" => 100, "description" => "W trakcie"}})
        else
          Req.Test.json(conn, %{
            "status" => %{"code" => 200, "description" => "Wystawiony"},
            "certificateSerialNumber" => "01ABCDEF"
          })
        end
      end)

      enrollment = %Enrollment{reference_number: "20260901-CE-ABC"}

      assert {:ok, issued} =
               Certificates.await(ctx.config, ctx.session, enrollment,
                 interval: 1,
                 timeout: 1_000
               )

      assert issued.certificate_serial_number == "01ABCDEF"
    end

    test "await reports a rejection with KSeF's own code and description", ctx do
      stub_json(%{"status" => %{"code" => 415, "description" => "Dane w CSR niezgodne"}})

      enrollment = %Enrollment{reference_number: "20260901-CE-ABC"}

      assert {:error, %EhKsef.Error{code: 415, message: "Dane w CSR niezgodne"}} =
               Certificates.await(ctx.config, ctx.session, enrollment,
                 interval: 1,
                 timeout: 5_000
               )
    end

    test "await distinguishes a timeout from a rejection", ctx do
      stub_json(%{"status" => %{"code" => 100, "description" => "W trakcie"}})

      enrollment = %Enrollment{reference_number: "20260901-CE-ABC"}

      assert {:error, %EhKsef.Error{kind: :timeout, message: message}} =
               Certificates.await(ctx.config, ctx.session, enrollment, interval: 1, timeout: 20)

      assert message =~ "may yet be issued"
    end
  end

  describe "query/3" do
    test "maps filters to KSeF's spellings", ctx do
      test_pid = self()

      stub_with(fn conn ->
        assert conn.query_string =~ "pageSize=50"
        {:ok, body, conn} = Conn.read_body(conn)
        send(test_pid, {:body, Jason.decode!(body)})

        Req.Test.json(conn, %{"certificates" => [], "hasMore" => false})
      end)

      assert {:ok, [], false} =
               Certificates.query(ctx.config, ctx.session,
                 type: :authentication,
                 status: :revoked,
                 page_size: 50
               )

      assert_received {:body, body}
      assert body["type"] == "Authentication"
      assert body["status"] == "Revoked"
    end

    test "decodes certificate metadata", ctx do
      stub_json(%{
        "certificates" => [
          %{
            "certificateSerialNumber" => "01ABCDEF",
            "name" => "Integration",
            "type" => "Authentication",
            "status" => "Active",
            "commonName" => "Jan Kowalski",
            "subjectIdentifier" => %{"type" => "Pesel", "value" => "88102341294"},
            "validFrom" => "2026-09-01T10:00:00+00:00",
            "validTo" => "2028-09-01T10:00:00+00:00"
          }
        ],
        "hasMore" => true
      })

      assert {:ok, [certificate], true} = Certificates.query(ctx.config, ctx.session)
      assert certificate.type == :authentication
      assert certificate.status == :active
      assert certificate.subject_identifier == %{type: :pesel, value: "88102341294"}
      # Metadata only — no bytes.
      assert certificate.der == nil
    end
  end

  describe "retrieve/3" do
    test "decodes the certificate bytes", ctx do
      der = der()

      stub_with(fn conn ->
        {:ok, body, conn} = Conn.read_body(conn)
        assert Jason.decode!(body) == %{"certificateSerialNumbers" => ["01ABCDEF"]}

        Req.Test.json(conn, %{
          "certificates" => [
            %{
              "certificate" => Base.encode64(der),
              "certificateName" => "Integration",
              "certificateSerialNumber" => "01ABCDEF",
              "certificateType" => "Authentication"
            }
          ]
        })
      end)

      assert {:ok, [certificate]} = Certificates.retrieve(ctx.config, ctx.session, ["01ABCDEF"])
      assert certificate.der == der

      assert {:ok, pem} = Certificate.to_pem(certificate)
      assert pem =~ "BEGIN CERTIFICATE"
    end

    test "explains that metadata carries no bytes" do
      assert {:error, %EhKsef.Error{kind: :validation, message: message}} =
               Certificate.decode(%Certificate{serial_number: "01AB"})

      assert message =~ "retrieve/3"
    end
  end

  describe "retrieve/3 field mapping" do
    test "carries the name and type through", %{config: config, session: session} do
      # `retrieve` names these fields `certificateName`/`certificateType`, unlike
      # `query` which uses `name`/`type`; dropping them left every retrieved
      # certificate untyped.
      der =
        X509.PrivateKey.new_ec(:secp256r1)
        |> X509.Certificate.self_signed("/C=PL/CN=Test")
        |> X509.Certificate.to_der()

      stub_json(%{
        "certificates" => [
          %{
            "certificate" => Base.encode64(der),
            "certificateName" => "Integration",
            "certificateSerialNumber" => "01ABCDEF",
            "certificateType" => "Offline"
          }
        ]
      })

      assert {:ok, [certificate]} = Certificates.retrieve(config, session, ["01ABCDEF"])
      assert certificate.name == "Integration"
      assert certificate.type == :offline
      assert certificate.der == der
    end

    test "a metadata-only entry still carries its name and type", %{
      config: config,
      session: session
    } do
      stub_json(%{
        "certificates" => [
          %{
            "certificateSerialNumber" => "01ABCDEF",
            "certificateName" => "No bytes",
            "certificateType" => "Authentication"
          }
        ]
      })

      assert {:ok, [certificate]} = Certificates.retrieve(config, session, ["01ABCDEF"])
      assert certificate.der == nil
      assert certificate.type == :authentication
    end
  end

  describe "revoke/4" do
    test "sends the reason", ctx do
      test_pid = self()

      stub_with(fn conn ->
        assert conn.request_path == "/v2/certificates/01ABCDEF/revoke"
        {:ok, body, conn} = Conn.read_body(conn)
        send(test_pid, {:body, Jason.decode!(body)})

        Conn.send_resp(conn, 204, "")
      end)

      assert :ok =
               Certificates.revoke(ctx.config, ctx.session, "01ABCDEF", reason: :key_compromise)

      assert_received {:body, %{"revocationReason" => "KeyCompromise"}}
    end

    test "defaults to an unspecified reason", ctx do
      test_pid = self()

      stub_with(fn conn ->
        {:ok, body, conn} = Conn.read_body(conn)
        send(test_pid, {:body, Jason.decode!(body)})

        Conn.send_resp(conn, 204, "")
      end)

      assert :ok = Certificates.revoke(ctx.config, ctx.session, "01ABCDEF")

      assert_received {:body, %{"revocationReason" => "Unspecified"}}
    end

    test "rejects an unknown reason instead of raising", ctx do
      assert {:error, %EhKsef.Error{kind: :validation, message: message}} =
               Certificates.revoke(ctx.config, ctx.session, "01ABCDEF", reason: :lost_interest)

      assert message =~ ":key_compromise"
      assert message =~ ":lost_interest"
    end
  end

  describe "request/3" do
    test "runs the whole enrolment and returns the private key", ctx do
      der = der()

      stub_with(fn conn ->
        case {conn.method, conn.request_path} do
          {"GET", "/v2/certificates/enrollments/data"} ->
            Req.Test.json(conn, %{
              "commonName" => "Acme sp. z o.o.",
              "countryName" => "PL",
              "organizationName" => "Acme sp. z o.o.",
              "organizationIdentifier" => "VATPL-5265877635"
            })

          {"POST", "/v2/certificates/enrollments"} ->
            {:ok, body, conn} = Conn.read_body(conn)
            # The CSR must be real DER, not a placeholder.
            csr = body |> Jason.decode!() |> Map.fetch!("csr") |> Base.decode64!()
            assert csr |> X509.CSR.from_der!() |> X509.CSR.valid?()

            conn
            |> Conn.put_status(202)
            |> Req.Test.json(%{"referenceNumber" => "20260901-CE-ABC"})

          {"GET", "/v2/certificates/enrollments/20260901-CE-ABC"} ->
            Req.Test.json(conn, %{
              "status" => %{"code" => 200, "description" => "Wystawiony"},
              "certificateSerialNumber" => "01ABCDEF"
            })

          {"POST", "/v2/certificates/retrieve"} ->
            Req.Test.json(conn, %{
              "certificates" => [
                %{"certificate" => Base.encode64(der), "certificateSerialNumber" => "01ABCDEF"}
              ]
            })
        end
      end)

      assert {:ok, certificate, private_key} =
               Certificates.request(ctx.config, ctx.session, interval: 1, name: "Billing")

      assert certificate.serial_number == "01ABCDEF"
      assert certificate.der == der
      # The key never leaves the caller; KSeF cannot reissue it.
      assert elem(private_key, 0) == :ECPrivateKey
    end

    test "says so when KSeF issues a certificate but returns no bytes", ctx do
      stub_with(fn conn ->
        case {conn.method, conn.request_path} do
          {"GET", "/v2/certificates/enrollments/data"} ->
            Req.Test.json(conn, %{"commonName" => "Acme", "countryName" => "PL"})

          {"POST", "/v2/certificates/enrollments"} ->
            conn
            |> Conn.put_status(202)
            |> Req.Test.json(%{"referenceNumber" => "20260901-CE-ABC"})

          {"GET", "/v2/certificates/enrollments/20260901-CE-ABC"} ->
            Req.Test.json(conn, %{
              "status" => %{"code" => 200, "description" => "Wystawiony"},
              "certificateSerialNumber" => "01ABCDEF"
            })

          {"POST", "/v2/certificates/retrieve"} ->
            Req.Test.json(conn, %{"certificates" => []})
        end
      end)

      # The generated private key is unrecoverable at this point, so an empty list
      # must not leak out as a success.
      assert {:error, %EhKsef.Error{kind: :api, message: message}} =
               Certificates.request(ctx.config, ctx.session, interval: 1)

      assert message =~ "01ABCDEF"
      assert message =~ "retrieve/3"
    end
  end
end
