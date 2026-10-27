defmodule EhKsef.StructsTest do
  @moduledoc """
  Decoding edge cases for the response structs: absent fields, malformed input, and
  the derived predicates callers branch on.

  These matter because KSeF's responses vary by endpoint and by state — a field
  that is always present in the happy path is often absent while an operation is
  still in flight — and a decoder that assumes otherwise fails at the worst moment.
  """

  use ExUnit.Case, async: true

  alias EhKsef.Auth.{Challenge, SessionList}
  alias EhKsef.Certificates.{Certificate, Enrollment, Limits}
  alias EhKsef.Invoices.{Export, Metadata, Page}

  alias EhKsef.Permissions.{
    EntityDetails,
    EntityGrant,
    Identifier,
    Operation,
    PersonalGrant,
    PersonDetails,
    PersonGrant
  }

  alias EhKsef.Permissions.Page, as: PermissionsPage
  alias EhKsef.Sending.Status
  alias EhKsef.Tokens.TokenList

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
               EhKsef.Auth.Operation.from_api(%{
                 "referenceNumber" => "r",
                 "authenticationToken" => %{}
               })

      assert message =~ "no token"
    end

    test "rejects a response with no reference number" do
      assert {:error, %EhKsef.Error{}} =
               EhKsef.Auth.Operation.from_api(%{"authenticationToken" => %{"token" => "t"}})
    end

    test "tolerates a missing validUntil" do
      assert {:ok, %EhKsef.Auth.Operation{valid_until: nil}} =
               EhKsef.Auth.Operation.from_api(%{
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

    test "keeps an unknown type or status as KSeF's word rather than failing" do
      assert {:ok, certificate} =
               Certificate.from_metadata(%{
                 "certificateSerialNumber" => "01AB",
                 "type" => "SomethingNew",
                 "status" => "Pending"
               })

      assert certificate.type == {:unknown, "SomethingNew"}
      assert certificate.status == {:unknown, "Pending"}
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

  describe "EhKsef.Sending.Status" do
    test "handles a session with no UPO yet" do
      assert {:ok, info} = Status.from_api(%{"status" => %{"code" => 150}}, "r")

      assert info.upo_reference_numbers == []
      refute Status.finished?(info)
    end

    test "an unknown status is not finished" do
      refute Status.finished?(%Status{reference_number: "r"})
      refute Status.failed?(%Status{reference_number: "r"})
    end
  end

  describe "page wrappers are Enumerable" do
    # `Enum.slice/2,3` is the one function that consults `Enumerable.slice/1`
    # rather than `reduce/3`, so a wrong `slice/1` raises where every other
    # `Enum` function works. An empty page hides it: `Enumerable.List.slice/1`
    # only refuses non-empty lists. Every wrapper is checked together so a fourth
    # one cannot be added with a fresh copy of that bug.
    for module <- [TokenList, SessionList, PermissionsPage] do
      @module module

      test "#{inspect(module)} slices by index and count" do
        list = struct!(@module, items: [:a, :b, :c, :d])

        assert Enum.slice(list, 1, 2) == [:b, :c]
        assert Enum.slice(list, 1..2) == [:b, :c]
        assert Enum.slice(list, 0, 0) == []
        assert Enum.slice(list, 9, 2) == []
        assert Enum.slice(list, -2, 2) == [:c, :d]
      end

      test "#{inspect(module)} slices an empty page" do
        assert Enum.slice(struct!(@module, items: []), 0, 2) == []
      end

      test "#{inspect(module)} supports the rest of Enumerable" do
        list = struct!(@module, items: [:a, :b, :c])

        assert Enum.count(list) == 3
        assert Enum.member?(list, :b)
        refute Enum.member?(list, :z)
        assert Enum.to_list(list) == [:a, :b, :c]
        assert Enum.take(list, 2) == [:a, :b]
        assert Enum.map(list, &Atom.to_string/1) == ["a", "b", "c"]
        assert Enum.filter(list, &(&1 == :c)) == [:c]
      end
    end

    # The wrappers are only ever built by a decoder, so exercise that path too
    # rather than only hand-built structs. The three decoders differ in arity and
    # in return shape, so they cannot share the loop above.
    test "a decoded TokenList slices" do
      {:ok, page} =
        TokenList.from_api(%{
          "tokens" => for(n <- 1..3, do: %{"referenceNumber" => "20260901-TK-#{n}"})
        })

      assert [token] = Enum.slice(page, 1, 1)
      assert token.reference_number == "20260901-TK-2"
    end

    test "a decoded SessionList slices" do
      page =
        SessionList.from_api(%{
          "items" => for(n <- 1..3, do: %{"referenceNumber" => "20260901-AU-#{n}"})
        })

      assert [session] = Enum.slice(page, 1, 1)
      assert session.reference_number == "20260901-AU-2"
    end

    test "a decoded Permissions.Page slices" do
      {:ok, page} =
        PermissionsPage.from_api(
          %{"permissions" => for(id <- ["a", "b", "c"], do: %{"id" => id})},
          "permissions",
          &PersonalGrant.from_api/1
        )

      assert Enum.count(page) == 3
      assert Enum.map(page, & &1.id) == ["a", "b", "c"]
      assert Enum.slice(page, 1, 1) == [%PersonalGrant{id: "b"}]
      assert Enum.member?(page, %PersonalGrant{id: "a"})
      refute Enum.member?(page, %PersonalGrant{id: "z"})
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

  describe "EhKsef.Permissions.Identifier" do
    test "an identifier with no type is absent, not a struct with holes" do
      assert Identifier.from_api(%{"value" => "5265877635"}) == nil
      assert Identifier.from_api(%{}) == nil
      assert Identifier.from_api("5265877635") == nil
    end

    test "a valueless type keeps its type and a nil value" do
      assert Identifier.from_api(%{"type" => "AllPartners"}) ==
               %Identifier{type: :all_partners, value: nil}

      assert Identifier.from_api(%{"type" => "System"}) ==
               %Identifier{type: :system, value: nil}
    end

    test "an unrecognized type is carried, not dropped, and creates no atom" do
      before = :erlang.system_info(:atom_count)

      assert Identifier.from_api(%{"type" => "Martian", "value" => "x"}) ==
               %Identifier{type: {:unknown, "Martian"}, value: "x"}

      assert :erlang.system_info(:atom_count) == before
    end

    test "refuses to render an unknown type rather than sending a guess" do
      assert_raise KeyError, fn ->
        Identifier.to_params(%Identifier{type: {:unknown, "Martian"}, value: "x"})
      end
    end

    test "round-trips every type it can construct" do
      for type <- Identifier.types() do
        identifier =
          case type do
            :all_partners -> Identifier.all_partners()
            :system -> Identifier.system()
            other -> struct!(Identifier, type: other, value: "v")
          end

        params = Identifier.to_params(identifier)

        assert Identifier.from_api(params) == identifier
      end
    end
  end

  describe "EhKsef.Permissions.PersonalGrant" do
    test "keeps the id and tolerates everything else being absent" do
      assert {:ok, grant} = PersonalGrant.from_api(%{"id" => "abc"})

      assert grant.id == "abc"
      assert grant.scope == nil
      assert grant.state == nil
      assert grant.context == nil
      assert grant.person_details == nil
      # Not `nil`: a permission is not delegable until KSeF says it is.
      assert grant.can_delegate? == false
    end

    test "an unusable startDate is nil rather than a crash" do
      assert {:ok, grant} = PersonalGrant.from_api(%{"id" => "abc", "startDate" => "yesterday"})

      assert grant.start_date == nil
    end

    test "canDelegate is only true when KSeF says true" do
      for value <- [nil, false, "true", 1] do
        assert {:ok, grant} = PersonalGrant.from_api(%{"id" => "abc", "canDelegate" => value})
        refute grant.can_delegate?
      end

      assert {:ok, grant} = PersonalGrant.from_api(%{"id" => "abc", "canDelegate" => true})
      assert grant.can_delegate?
    end

    test "refuses a grant with no id, since it could never be revoked" do
      assert {:error, error} = PersonalGrant.from_api(%{"permissionScope" => "InvoiceRead"})
      assert error.kind == :api
      assert error.raw == %{"permissionScope" => "InvoiceRead"}

      assert {:error, _error} = PersonalGrant.from_api(%{"id" => nil})
    end
  end

  describe "EhKsef.Permissions.PersonDetails" do
    test "decodes the fields only a person with no NIP or PESEL carries" do
      details =
        PersonDetails.from_api(%{
          "subjectDetailsType" => "PersonByFingerprintWithoutIdentifier",
          "firstName" => "Jan",
          "lastName" => "Nowak",
          "birthDate" => "1988-10-23",
          "idDocument" => %{"type" => "Passport", "number" => "ZS1234567", "country" => "PL"}
        })

      assert details.kind == :person_by_fingerprint_without_identifier
      assert details.birth_date == ~D[1988-10-23]
      assert details.id_document.number == "ZS1234567"
      assert details.identifier == nil
    end

    test "an unusable birth date is nil rather than a crash" do
      details = PersonDetails.from_api(%{"birthDate" => "not a date"})

      assert details.birth_date == nil
    end

    test "full_name/1 copes with either half missing" do
      assert PersonDetails.full_name(%PersonDetails{first_name: "Anna"}) == "Anna"
      assert PersonDetails.full_name(%PersonDetails{last_name: "Kowalska"}) == "Kowalska"
      assert PersonDetails.full_name(%PersonDetails{}) == nil
    end

    test "an unrecognized subject kind is carried" do
      details = PersonDetails.from_api(%{"subjectDetailsType" => "PersonByTelepathy"})

      assert details.kind == {:unknown, "PersonByTelepathy"}
    end
  end

  describe "EhKsef.Permissions.EntityDetails" do
    test "carries the display name and the address" do
      details =
        EntityDetails.from_api(%{
          "subjectDetailsType" => "EntityByFingerprint",
          "fullName" => "Acme sp. z o.o.",
          "address" => "ul. Testowa 1, 00-001 Warszawa"
        })

      assert details.kind == :entity_by_fingerprint
      assert details.full_name == "Acme sp. z o.o."
      assert details.address == "ul. Testowa 1, 00-001 Warszawa"
    end
  end

  describe "EhKsef.Permissions.Operation" do
    test "a revocation response carries a reference number and no status yet" do
      assert {:ok, operation} = Operation.from_api(%{"referenceNumber" => "ref"})

      assert operation.status_code == nil
      refute Operation.settled?(operation)
      refute Operation.successful?(operation)
    end

    test "refuses a response with no reference number" do
      assert {:error, error} = Operation.from_api(%{})
      assert error.kind == :api
    end

    test "settled? and successful? part ways on a failure code" do
      failed = %Operation{reference_number: "ref", status_code: 440}

      assert Operation.settled?(failed)
      refute Operation.successful?(failed)
    end

    test "status details are always a list" do
      assert {:ok, operation} =
               Operation.status_from_api(%{"status" => %{"code" => 400}}, "ref")

      assert operation.status_details == []

      assert {:ok, wrapped} =
               Operation.status_from_api(
                 %{"status" => %{"code" => 400, "details" => "one thing"}},
                 "ref"
               )

      assert wrapped.status_details == ["one thing"]
    end
  end

  describe "EhKsef.Permissions.EntityGrant and PersonGrant" do
    test "both refuse a grant with no id" do
      for module <- [EntityGrant, PersonGrant] do
        assert {:error, error} = module.from_api(%{"permissionScope" => "InvoiceRead"})
        assert error.kind == :api
        assert error.message =~ "no `id`"
      end
    end

    test "both tolerate everything but the id being absent" do
      for module <- [EntityGrant, PersonGrant] do
        assert {:ok, grant} = module.from_api(%{"id" => "abc"})

        assert grant.id == "abc"
        assert grant.scope == nil
        assert grant.context == nil
        assert grant.can_delegate? == false
      end
    end

    test "an entity grant has no state field at all, by design" do
      assert {:ok, grant} = EntityGrant.from_api(%{"id" => "abc", "permissionState" => "Active"})

      # KSeF does not send one here, so there is nothing to hold it. A field that
      # were always nil would be indistinguishable from an omitted real value.
      refute Map.has_key?(grant, :state)
    end

    test "a person grant carries the author an entity grant does not" do
      assert {:ok, grant} =
               PersonGrant.from_api(%{
                 "id" => "abc",
                 "authorIdentifier" => %{"type" => "Nip", "value" => "5265877635"}
               })

      assert grant.author == %Identifier{type: :nip, value: "5265877635"}
    end
  end

  describe "EhKsef.Permissions.EntityDetails tolerance" do
    test "is absent rather than an empty struct when KSeF omits it" do
      assert EntityDetails.from_api(nil) == nil
      assert EntityDetails.from_api("Acme") == nil
    end

    test "an unrecognized entity kind is carried" do
      details = EntityDetails.from_api(%{"subjectDetailsType" => "EntityByVibes"})

      assert details.kind == {:unknown, "EntityByVibes"}
    end
  end

  describe "EhKsef.Permissions.Page" do
    # Its `Enumerable` implementation is covered with the other page wrappers above.
    test "reads the array under whichever key KSeF used" do
      # The permissions family names this array three ways; the page does not care.
      for key <- ["permissions", "authorizationGrants", "roles"] do
        assert {:ok, page} =
                 PermissionsPage.from_api(
                   %{key => [%{"id" => "a"}]},
                   key,
                   &PersonalGrant.from_api/1
                 )

        assert length(page.items) == 1
      end
    end

    test "only an explicit false ends the paging loop" do
      for value <- [nil, false] do
        assert {:ok, page} =
                 PermissionsPage.from_api(
                   %{"hasMore" => value},
                   "permissions",
                   &PersonalGrant.from_api/1
                 )

        refute page.has_more?
      end

      # Not a boolean, so KSeF is misbehaving — but guessing "no more pages" would
      # drop rows silently, and guessing "more" costs one empty request.
      assert {:ok, page} =
               PermissionsPage.from_api(
                 %{"hasMore" => "true"},
                 "permissions",
                 &PersonalGrant.from_api/1
               )

      assert page.has_more?
    end

    test "a single object where an array was expected is still decoded" do
      assert {:ok, page} =
               PermissionsPage.from_api(
                 %{"permissions" => %{"id" => "a"}},
                 "permissions",
                 &PersonalGrant.from_api/1
               )

      assert length(page.items) == 1
    end
  end
end
