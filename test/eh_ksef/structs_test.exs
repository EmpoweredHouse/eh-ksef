defmodule EhKsef.StructsTest do
  @moduledoc """
  Decoding edge cases for the response structs: absent fields, malformed input, and
  the derived predicates callers branch on.

  These matter because KSeF's responses vary by endpoint and by state — a field
  that is always present in the happy path is often absent while an operation is
  still in flight — and a decoder that assumes otherwise fails at the worst moment.
  """

  use ExUnit.Case, async: true

  alias EhKsef.Auth.{Challenge, Operation}
  alias EhKsef.Certificates.{Certificate, Enrollment, Limits}
  alias EhKsef.Invoices.{Export, Metadata, Page}
  alias EhKsef.Sessions.SessionInfo

  describe "EhKsef.Auth.Challenge" do
    test "falls back to timestampMs when the ISO timestamp is unusable" do
      # timestampMs is what actually matters — it is the nonce for token auth.
      assert {:ok, challenge} =
               Challenge.from_api(%{
                 "challenge" => "c",
                 "timestamp" => "not a timestamp",
                 "timestampMs" => 1_756_720_800_000
               })

      assert challenge.timestamp == ~U[2025-09-01 10:00:00.000Z]
    end

    test "rejects a response with no timestampMs" do
      assert {:error, %EhKsef.Error{}} = Challenge.from_api(%{"challenge" => "c"})
    end

    test "valid?/2 uses KSeF's clock, not ours" do
      # Clock skew should surface here rather than as a rejected signature.
      issued = ~U[2026-09-01 10:00:00Z]
      challenge = %Challenge{challenge: "c", timestamp: issued, timestamp_ms: 0}

      assert Challenge.valid?(challenge, DateTime.add(issued, 599, :second))
      refute Challenge.valid?(challenge, DateTime.add(issued, 601, :second))
    end
  end

  describe "EhKsef.Auth.Operation" do
    test "rejects a response with no token" do
      assert {:error, %EhKsef.Error{message: message}} =
               Operation.from_api(%{"referenceNumber" => "r", "authenticationToken" => %{}})

      assert message =~ "no token"
    end

    test "rejects a response with no reference number" do
      assert {:error, %EhKsef.Error{}} =
               Operation.from_api(%{"authenticationToken" => %{"token" => "t"}})
    end

    test "tolerates a missing validUntil" do
      assert {:ok, %Operation{valid_until: nil}} =
               Operation.from_api(%{
                 "referenceNumber" => "r",
                 "authenticationToken" => %{"token" => "t"}
               })
    end
  end

  describe "EhKsef.Session" do
    test "valid?/2 leaves a margin for a request in flight" do
      now = ~U[2026-09-01 10:00:00Z]

      near = %EhKsef.Session{
        access_token: "t",
        access_token_valid_until: DateTime.add(now, 30, :second)
      }

      far = %EhKsef.Session{
        access_token: "t",
        access_token_valid_until: DateTime.add(now, 300, :second)
      }

      refute EhKsef.Session.valid?(near, now: now)
      assert EhKsef.Session.valid?(far, now: now)
      # A token that expires mid-request fails as hard as one long expired.
      assert EhKsef.Session.valid?(near, now: now, margin: 0)
    end

    test "an unknown expiry is treated as usable" do
      # Better to attempt the call and let KSeF decide than to refuse locally.
      assert EhKsef.Session.valid?(%EhKsef.Session{access_token: "t"})
    end

    test "refreshable?/2 needs a token that has not expired" do
      now = ~U[2026-09-01 10:00:00Z]

      assert EhKsef.Session.refreshable?(%EhKsef.Session{access_token: "a", refresh_token: "r"})

      refute EhKsef.Session.refreshable?(
               %EhKsef.Session{
                 access_token: "a",
                 refresh_token: "r",
                 refresh_token_valid_until: DateTime.add(now, -1, :second)
               },
               now: now
             )

      refute EhKsef.Session.refreshable?(%EhKsef.Session{access_token: "a"})
    end

    test "claims/1 reads the JWT payload without verifying it" do
      # The signing key is the Ministry's; this is a debugging aid, never an
      # authorization decision.
      jwt =
        JOSE.JWT.sign(
          JOSE.JWK.generate_key({:oct, 32}),
          %{"alg" => "HS256"},
          %{"contextIdentifier" => "5265877635", "exp" => 1_756_724_400}
        )
        |> JOSE.JWS.compact()
        |> elem(1)

      assert {:ok, claims} = EhKsef.Session.claims(%EhKsef.Session{access_token: jwt})
      assert claims["contextIdentifier"] == "5265877635"
    end

    test "claims/1 reports a token that is not a JWT" do
      assert {:error, %EhKsef.Error{kind: :validation}} =
               EhKsef.Session.claims(%EhKsef.Session{access_token: "not-a-jwt"})
    end
  end

  describe "EhKsef.Certificates.Limits" do
    test "defaults missing allowances to zero rather than crashing" do
      assert {:ok, limits} = Limits.from_api(%{"canRequest" => false})

      assert limits.enrollment == %{remaining: 0, limit: 0}
      assert limits.certificate == %{remaining: 0, limit: 0}
    end

    test "rejects a response with no verdict" do
      assert {:error, %EhKsef.Error{}} = Limits.from_api(%{})
    end
  end

  describe "EhKsef.Certificates.Enrollment" do
    test "is neither issued nor failed while still processing" do
      enrollment = %Enrollment{reference_number: "r", status_code: 150}

      refute Enrollment.issued?(enrollment)
      refute Enrollment.failed?(enrollment)
    end

    test "a success code without a serial number is not yet issued" do
      # The certificate is only collectable once it has a serial number.
      refute Enrollment.issued?(%Enrollment{reference_number: "r", status_code: 200})
    end

    test "an unknown status is neither" do
      enrollment = %Enrollment{reference_number: "r"}

      refute Enrollment.issued?(enrollment)
      refute Enrollment.failed?(enrollment)
    end
  end

  describe "EhKsef.Certificates.Certificate" do
    test "decodes a metadata-only retrieval entry" do
      assert {:ok, %Certificate{der: nil, serial_number: "01AB"}} =
               Certificate.from_retrieval(%{"certificateSerialNumber" => "01AB"})
    end

    test "reports a certificate that is not valid Base64" do
      assert {:error, %EhKsef.Error{}} =
               Certificate.from_retrieval(%{
                 "certificateSerialNumber" => "01AB",
                 "certificate" => "!!!not base64!!!"
               })
    end

    test "ignores an unknown type or status rather than failing" do
      assert {:ok, certificate} =
               Certificate.from_metadata(%{
                 "certificateSerialNumber" => "01AB",
                 "type" => "SomethingNew",
                 "status" => "Pending"
               })

      assert certificate.type == nil
      assert certificate.status == nil
    end

    test "maps atoms back to KSeF's spellings" do
      assert Certificate.type_param(:offline) == "Offline"
      assert Certificate.status_param(:expired) == "Expired"
    end

    test "to_pem/1 refuses metadata-only certificates" do
      assert {:error, %EhKsef.Error{}} = Certificate.to_pem(%Certificate{serial_number: "01AB"})
    end
  end

  describe "EhKsef.Invoices.Metadata" do
    test "tolerates an entry with nothing but a KSeF number" do
      assert {:ok, metadata} =
               Metadata.from_api(%{"ksefNumber" => "5265877635-20260901-01ABCDEF1234-7A"})

      assert metadata.gross_amount == nil
      assert metadata.seller == nil
      refute metadata.self_invoicing?
    end

    test "decodes a buyer's non-NIP identifier" do
      assert {:ok, metadata} =
               Metadata.from_api(%{
                 "ksefNumber" => "k",
                 "buyer" => %{
                   "identifier" => %{"type" => "VatUe", "value" => "DE123456789"},
                   "name" => "Beispiel GmbH"
                 }
               })

      assert metadata.buyer.identifier_type == :vat_ue
      assert metadata.buyer.identifier == "DE123456789"
    end

    test "parses amounts sent as strings or integers" do
      assert {:ok, metadata} =
               Metadata.from_api(%{
                 "ksefNumber" => "k",
                 "netAmount" => "1000.50",
                 "vatAmount" => 230
               })

      assert Decimal.equal?(metadata.net_amount, Decimal.new("1000.50"))
      assert Decimal.equal?(metadata.vat_amount, Decimal.new(230))
    end

    test "recognizes every correction type" do
      for type <- ~w[Kor KorZal KorRoz KorPef KorVatRr] do
        assert {:ok, metadata} = Metadata.from_api(%{"ksefNumber" => "k", "invoiceType" => type})
        assert Metadata.correction?(metadata), "#{type} should be a correction"
      end

      assert {:ok, plain} = Metadata.from_api(%{"ksefNumber" => "k", "invoiceType" => "Vat"})
      refute Metadata.correction?(plain)
    end

    test "rejects an entry with no KSeF number" do
      assert {:error, %EhKsef.Error{}} = Metadata.from_api(%{"invoiceNumber" => "FV/1"})
    end
  end

  describe "EhKsef.Invoices.Page" do
    test "fails the whole page if any entry is malformed" do
      # A partially decoded page would silently lose invoices.
      assert {:error, %EhKsef.Error{}} =
               Page.from_api(%{"invoices" => [%{"ksefNumber" => "k"}, %{"no" => "number"}]})
    end

    test "cursor/2 reads the field matching the date type" do
      page = %Page{
        invoices: [
          %Metadata{
            ksef_number: "a",
            invoicing_date: ~U[2026-09-01 10:00:00Z],
            issue_date: ~D[2026-08-01]
          },
          %Metadata{
            ksef_number: "b",
            invoicing_date: ~U[2026-09-05 10:00:00Z],
            issue_date: ~D[2026-08-05]
          }
        ]
      }

      assert Page.cursor(page, :invoicing) == ~U[2026-09-05 10:00:00Z]
      assert Page.cursor(page, :issue) == ~U[2026-08-05 00:00:00Z]
      # No permanent-storage dates present.
      assert Page.cursor(page, :permanent_storage) == nil
    end

    test "cursor/2 takes the maximum, not the last element" do
      # A cursor that can move backwards would re-read forever.
      page = %Page{
        invoices: [
          %Metadata{ksef_number: "a", permanent_storage_date: ~U[2026-09-05 10:00:00Z]},
          %Metadata{ksef_number: "b", permanent_storage_date: ~U[2026-09-01 10:00:00Z]}
        ]
      }

      assert Page.cursor(page, :permanent_storage) == ~U[2026-09-05 10:00:00Z]
    end
  end

  describe "EhKsef.Invoices.Export" do
    test "is not ready without parts, whatever the status says" do
      refute Export.ready?(%Export{reference_number: "r", status_code: 200})

      assert Export.ready?(%Export{
               reference_number: "r",
               status_code: 200,
               parts: [%{ordinal: 1}]
             })
    end

    test "resume_from/2 returns nil unless truncated" do
      export = %Export{
        reference_number: "r",
        last_permanent_storage_date: ~U[2026-09-01 12:00:00Z]
      }

      assert Export.resume_from(export, :permanent_storage) == nil
    end

    test "resume_from/2 picks the date matching the filter" do
      export = %Export{
        reference_number: "r",
        truncated?: true,
        last_invoicing_date: ~U[2026-09-02 12:00:00Z],
        last_issue_date: ~D[2026-09-03]
      }

      assert Export.resume_from(export, :invoicing) == ~U[2026-09-02 12:00:00Z]
      assert Export.resume_from(export, :issue) == ~U[2026-09-03 00:00:00Z]
      assert Export.resume_from(export, :permanent_storage) == nil
    end

    test "from_status/2 tolerates a package that is not built yet" do
      assert {:ok, export} =
               Export.from_status(
                 %{"status" => %{"code" => 150, "description" => "W trakcie"}},
                 "r"
               )

      assert export.parts == []
      refute Export.ready?(export)
      refute Export.failed?(export)
    end
  end

  describe "EhKsef.Sessions.SessionInfo" do
    test "handles a session with no UPO yet" do
      assert {:ok, info} = SessionInfo.from_api(%{"status" => %{"code" => 150}}, "r")

      assert info.upo_reference_numbers == []
      refute SessionInfo.finished?(info)
    end

    test "an unknown status is not finished" do
      refute SessionInfo.finished?(%SessionInfo{reference_number: "r"})
      refute SessionInfo.failed?(%SessionInfo{reference_number: "r"})
    end
  end

  describe "EhKsef.FormCode" do
    test "passes an explicit struct through" do
      form_code = EhKsef.FormCode.new(:fa3)

      assert EhKsef.FormCode.new(form_code) == form_code
    end

    test "checks an explicit struct against the environment too" do
      assert EhKsef.FormCode.supported?(EhKsef.FormCode.new(:fa2), :test)
      refute EhKsef.FormCode.supported?(EhKsef.FormCode.new(:fa2), :prod)
      assert EhKsef.FormCode.supported?(EhKsef.FormCode.new(:fa3), :prod)
    end

    test "accepts an unrecognized custom struct rather than blocking it" do
      custom = %EhKsef.FormCode{system_code: "FA (4)", schema_version: "1-0E", value: "FA"}

      assert EhKsef.FormCode.supported?(custom, :prod)
    end

    test "renders every schema" do
      for code <- [:fa2, :fa3, :fa_pef3, :fa_kor_pef3, :fa_rr] do
        params = code |> EhKsef.FormCode.new() |> EhKsef.FormCode.to_params()

        assert is_binary(params["systemCode"])
        assert is_binary(params["schemaVersion"])
      end
    end
  end
end
