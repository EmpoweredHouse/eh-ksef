defmodule EhKsef.PermissionsTest do
  use EhKsef.Case, async: true

  doctest EhKsef.Permissions
  doctest EhKsef.Permissions.Identifier
  doctest EhKsef.Permissions.Scope
  doctest EhKsef.Permissions.State
  doctest EhKsef.Permissions.Page
  doctest EhKsef.Permissions.Operation
  doctest EhKsef.Permissions.PersonalGrant
  doctest EhKsef.Permissions.EntityGrant
  doctest EhKsef.Permissions.PersonGrant
  doctest EhKsef.Permissions.PersonDetails
  doctest EhKsef.Permissions.EntityDetails
  doctest EhKsef.Permissions.PersonalQuery
  doctest EhKsef.Permissions.EntityQuery
  doctest EhKsef.Permissions.PersonQuery

  alias EhKsef.Permissions

  alias EhKsef.Permissions.{
    EntityGrant,
    EntityQuery,
    Identifier,
    Operation,
    Page,
    PersonalGrant,
    PersonalQuery,
    PersonGrant,
    PersonQuery
  }

  @id "0f8b2c1e-4a5d-4c9e-8b7a-1d2e3f4a5b6c"

  setup do: {:ok, session: %EhKsef.Session{access_token: "access-token"}}

  describe "query_personal_grants/4" do
    test "sends the filters in the body and the paging in the query string", ctx do
      stub_with(fn conn ->
        assert conn.method == "POST"
        assert conn.request_path == "/v2/permissions/query/personal/grants"
        assert Conn.get_req_header(conn, "authorization") == ["Bearer access-token"]

        assert conn.query_string =~ "pageOffset=2"
        assert conn.query_string =~ "pageSize=25"

        # The filter/paging split is the thing the OpenAPI spec makes easy to
        # reverse: filters belong in the body, paging in the query string.
        refute conn.query_string =~ "permissionState"
        refute conn.query_string =~ "contextIdentifier"

        {:ok, raw, conn} = Conn.read_body(conn)
        body = Jason.decode!(raw)

        assert body == %{
                 "contextIdentifier" => %{"type" => "Nip", "value" => "5265877635"},
                 "permissionTypes" => ["InvoiceRead"],
                 "permissionState" => "Active"
               }

        Req.Test.json(conn, %{"permissions" => [], "hasMore" => false})
      end)

      assert {:ok, %Page{}} =
               Permissions.query_personal_grants(
                 ctx.config,
                 ctx.session,
                 [
                   context: Identifier.nip("5265877635"),
                   scopes: [:invoice_read],
                   state: :active
                 ],
                 page_offset: 2,
                 page_size: 25
               )
    end

    test "an omitted filter is absent from the body, not null", ctx do
      stub_with(fn conn ->
        {:ok, raw, conn} = Conn.read_body(conn)
        body = Jason.decode!(raw)

        refute Map.has_key?(body, "targetIdentifier")
        refute Map.has_key?(body, "permissionState")
        assert body == %{}

        Req.Test.json(conn, %{"permissions" => [], "hasMore" => false})
      end)

      assert {:ok, %Page{items: [], has_more?: false}} =
               Permissions.query_personal_grants(ctx.config, ctx.session)
    end

    test "defaults to the largest page KSeF allows", ctx do
      stub_with(fn conn ->
        assert conn.query_string =~ "pageOffset=0"
        assert conn.query_string =~ "pageSize=100"

        Req.Test.json(conn, %{"permissions" => []})
      end)

      assert {:ok, %Page{}} = Permissions.query_personal_grants(ctx.config, ctx.session)
    end

    test "decodes a page of grants", ctx do
      stub_json(%{
        "permissions" => [
          %{
            "id" => @id,
            "permissionScope" => "InvoiceRead",
            "permissionState" => "Active",
            "description" => "Biuro rachunkowe",
            "canDelegate" => true,
            "startDate" => "2026-08-01T09:00:00Z",
            "contextIdentifier" => %{"type" => "Nip", "value" => "5265877635"},
            "subjectEntityDetails" => %{
              "subjectDetailsType" => "EntityByIdentifier",
              "fullName" => "Acme sp. z o.o."
            }
          },
          %{"id" => "second", "permissionScope" => "InvoiceWrite"}
        ],
        "hasMore" => true
      })

      assert {:ok, page} = Permissions.query_personal_grants(ctx.config, ctx.session)
      assert page.has_more?
      assert [%PersonalGrant{} = first, %PersonalGrant{} = second] = page.items

      assert first.scope == :invoice_read
      assert first.state == :active
      assert first.can_delegate?
      assert first.start_date == ~U[2026-08-01 09:00:00Z]
      assert first.context == %Identifier{type: :nip, value: "5265877635"}
      assert first.entity_details.full_name == "Acme sp. z o.o."

      # An absent `canDelegate` is `false`, not `nil` — a permission is not
      # delegable until KSeF says it is.
      refute second.can_delegate?
      assert second.state == nil
    end

    test "a page is Enumerable over its items", ctx do
      stub_json(%{
        "permissions" => [
          %{"id" => "a", "canDelegate" => true},
          %{"id" => "b", "canDelegate" => false}
        ]
      })

      assert {:ok, page} = Permissions.query_personal_grants(ctx.config, ctx.session)
      assert Enum.count(page) == 2
      assert [%PersonalGrant{id: "a"}] = Enum.filter(page, & &1.can_delegate?)
    end

    test "one undecodable row fails the whole page", ctx do
      stub_json(%{"permissions" => [%{"id" => @id}, %{"permissionScope" => "InvoiceRead"}]})

      assert {:error, %Error{kind: :api} = error} =
               Permissions.query_personal_grants(ctx.config, ctx.session)

      assert error.message =~ "no `id`"
    end

    test "accepts an already-built filter struct", ctx do
      stub_json(%{"permissions" => []})

      filters = PersonalQuery.new(state: :inactive)

      assert {:ok, %Page{}} =
               Permissions.query_personal_grants(ctx.config, ctx.session, filters)
    end

    test "surfaces a KSeF rejection", ctx do
      stub_json(%{"detail" => "Brak uprawnień", "errors" => [%{"code" => 21_177}]}, status: 403)

      assert {:error, %Error{kind: :forbidden, code: 21_177}} =
               Permissions.query_personal_grants(ctx.config, ctx.session)
    end

    test "reports the gov.pl HTML interstitial as itself", ctx do
      stub_raw(
        "<!DOCTYPE html><html><head><title>Error</title></head><body>Blocked</body></html>",
        content_type: "text/html",
        status: 403
      )

      assert {:error, %Error{kind: :html_response}} =
               Permissions.query_personal_grants(ctx.config, ctx.session)
    end
  end

  describe "query_entity_grants/4" do
    test "sends only the context, and no state filter is accepted", ctx do
      stub_with(fn conn ->
        assert conn.request_path == "/v2/permissions/query/entities/grants"

        {:ok, raw, conn} = Conn.read_body(conn)

        assert Jason.decode!(raw) == %{
                 "contextIdentifier" => %{"type" => "InternalId", "value" => "5265877635-00001"}
               }

        Req.Test.json(conn, %{"permissions" => []})
      end)

      assert {:ok, %Page{}} =
               Permissions.query_entity_grants(ctx.config, ctx.session,
                 context: Identifier.internal_id("5265877635-00001")
               )
    end

    test "decodes grants that carry no state, because the endpoint has none", ctx do
      stub_json(%{
        "permissions" => [
          %{
            "id" => @id,
            "permissionScope" => "InvoiceWrite",
            "canDelegate" => true,
            "contextIdentifier" => %{"type" => "Nip", "value" => "5265877635"}
          }
        ]
      })

      assert {:ok, page} = Permissions.query_entity_grants(ctx.config, ctx.session)
      assert [%EntityGrant{} = grant] = page.items
      assert grant.scope == :invoice_write
      assert grant.can_delegate?
      refute Map.has_key?(grant, :state)
    end

    test "rejects a filter that belongs to another permissions query", ctx do
      _ = ctx

      assert {:error, %NimbleOptions.ValidationError{key: [:state]}} =
               EntityQuery.new_safe(state: :active)
    end
  end

  describe "query_person_grants/4" do
    test "sends the required query type and the identifiers", ctx do
      stub_with(fn conn ->
        assert conn.request_path == "/v2/permissions/query/persons/grants"

        {:ok, raw, conn} = Conn.read_body(conn)

        assert Jason.decode!(raw) == %{
                 "queryType" => "PermissionsGrantedInCurrentContext",
                 "authorizedIdentifier" => %{"type" => "Pesel", "value" => "88102341294"}
               }

        Req.Test.json(conn, %{"permissions" => []})
      end)

      assert {:ok, %Page{}} =
               Permissions.query_person_grants(ctx.config, ctx.session,
                 query_type: :granted_in_current_context,
                 authorized: Identifier.pesel("88102341294")
               )
    end

    test "decodes the System author and the person's display name", ctx do
      stub_json(%{
        "permissions" => [
          %{
            "id" => @id,
            "permissionScope" => "CredentialsManage",
            "permissionState" => "Inactive",
            "authorIdentifier" => %{"type" => "System"},
            "authorizedIdentifier" => %{"type" => "Pesel", "value" => "88102341294"},
            "subjectPersonDetails" => %{
              "subjectDetailsType" => "PersonByIdentifier",
              "firstName" => "Anna",
              "lastName" => "Kowalska"
            }
          }
        ]
      })

      assert {:ok, page} =
               Permissions.query_person_grants(ctx.config, ctx.session,
                 query_type: :in_current_context
               )

      assert [%PersonGrant{} = grant] = page.items
      assert grant.author == %Identifier{type: :system, value: nil}
      assert grant.state == :inactive
      assert EhKsef.Permissions.PersonDetails.full_name(grant.person_details) == "Anna Kowalska"
    end

    test "refuses to call KSeF without a query type", ctx do
      # No stub is set: if a request were made, Req.Test would fail for lack of one.
      assert {:error, %NimbleOptions.ValidationError{key: :query_type}} =
               Permissions.query_person_grants(ctx.config, ctx.session, [])
    end

    test "refuses a scope a person permission cannot carry", ctx do
      assert {:error, %NimbleOptions.ValidationError{key: :scopes}} =
               Permissions.query_person_grants(ctx.config, ctx.session,
                 query_type: :in_current_context,
                 scopes: [:vat_ue_manage]
               )
    end
  end

  describe "identifiers on the wire" do
    test "absent, all-partners and a named target are three distinct shapes", ctx do
      test_pid = self()

      stub_with(fn conn ->
        {:ok, raw, conn} = Conn.read_body(conn)
        send(test_pid, {:body, Jason.decode!(raw)})
        Req.Test.json(conn, %{"permissions" => []})
      end)

      {:ok, _page} = Permissions.query_personal_grants(ctx.config, ctx.session)
      assert_received {:body, absent}
      refute Map.has_key?(absent, "targetIdentifier")

      {:ok, _page} =
        Permissions.query_personal_grants(ctx.config, ctx.session,
          target: Identifier.all_partners()
        )

      assert_received {:body, general}
      assert general["targetIdentifier"] == %{"type" => "AllPartners"}
      refute Map.has_key?(general["targetIdentifier"], "value")

      {:ok, _page} =
        Permissions.query_personal_grants(ctx.config, ctx.session,
          target: Identifier.nip("5265877635")
        )

      assert_received {:body, selective}
      assert selective["targetIdentifier"] == %{"type" => "Nip", "value" => "5265877635"}
    end

    test "an identifier type KSeF has added arrives as data, not as a hole", ctx do
      stub_json(%{
        "permissions" => [
          %{
            "id" => @id,
            "permissionScope" => "TimeTravel",
            "permissionState" => "Schroedinger",
            "contextIdentifier" => %{"type" => "Martian", "value" => "x"}
          }
        ]
      })

      before = :erlang.system_info(:atom_count)

      assert {:ok, page} = Permissions.query_personal_grants(ctx.config, ctx.session)
      assert [grant] = page.items

      assert grant.scope == {:unknown, "TimeTravel"}
      assert grant.state == {:unknown, "Schroedinger"}
      assert grant.context == %Identifier{type: {:unknown, "Martian"}, value: "x"}

      # Nothing here may reach `String.to_atom/1`: a hostile or merely new payload
      # must not be able to grow the atom table. Bounded rather than exact because the
      # counter is VM-global and this module is async — a concurrent test interning an
      # atom would otherwise fail this for a reason unrelated to the decoder. The
      # decode rule itself is proven above, by the `{:unknown, _}` assertions.
      assert :erlang.system_info(:atom_count) - before < 10
    end

    test "rejects an identifier type the field does not accept, without calling KSeF", ctx do
      assert {:error, %Error{kind: :validation} = error} =
               Permissions.query_personal_grants(ctx.config, ctx.session,
                 context: Identifier.pesel("88102341294")
               )

      assert error.message == "context accepts :nip, :internal_id, got :pesel"
    end

    test "the same identifier is valid at one field and not another", ctx do
      _ = ctx
      pesel = Identifier.pesel("88102341294")

      assert {:ok, _filters} =
               PersonQuery.new_safe(query_type: :in_current_context, authorized: pesel)

      assert {:error, %Error{kind: :validation}} =
               PersonQuery.new_safe(query_type: :in_current_context, context: pesel)
    end
  end

  describe "page size" do
    test "refuses a page below KSeF's minimum, without calling KSeF", ctx do
      assert {:error, %Error{kind: :validation} = error} =
               Permissions.query_personal_grants(ctx.config, ctx.session, [], page_size: 5)

      assert error.message == "page_size must be between 10 and 100, got 5"
    end

    test "refuses a page above KSeF's maximum", ctx do
      assert {:error, %Error{kind: :validation} = error} =
               Permissions.query_personal_grants(ctx.config, ctx.session, [], page_size: 250)

      assert error.message == "page_size must be between 10 and 100, got 250"
    end
  end

  describe "revoke/3" do
    test "deletes by permission id and returns an accepted operation", ctx do
      stub_with(fn conn ->
        assert conn.method == "DELETE"
        assert conn.request_path == "/v2/permissions/common/grants/#{@id}"
        assert Conn.get_req_header(conn, "authorization") == ["Bearer access-token"]

        conn
        |> Conn.put_status(202)
        |> Req.Test.json(%{"referenceNumber" => "20260902-PS-ABC-1"})
      end)

      assert {:ok, %Operation{} = operation} = Permissions.revoke(ctx.config, ctx.session, @id)
      assert operation.reference_number == "20260902-PS-ABC-1"

      # 202 means accepted, not done. Nothing here may look settled.
      refute Operation.settled?(operation)
      refute Operation.successful?(operation)
    end

    test "reports a response with no reference number", ctx do
      stub_json(%{}, status: 202)

      assert {:error, %Error{kind: :api}} = Permissions.revoke(ctx.config, ctx.session, @id)
    end

    test "surfaces a rejection", ctx do
      stub_json(%{"detail" => "Brak uprawnień", "errors" => [%{"code" => 21_177}]}, status: 403)

      assert {:error, %Error{kind: :forbidden}} = Permissions.revoke(ctx.config, ctx.session, @id)
    end
  end

  describe "operation_status/3" do
    test "reads the status by reference number", ctx do
      stub_with(fn conn ->
        assert conn.method == "GET"
        assert conn.request_path == "/v2/permissions/operations/20260902-PS-ABC-1"

        Req.Test.json(conn, %{"status" => %{"code" => 200, "description" => "Sukces"}})
      end)

      assert {:ok, %Operation{} = operation} =
               Permissions.operation_status(ctx.config, ctx.session, "20260902-PS-ABC-1")

      assert operation.status_code == 200
      assert Operation.successful?(operation)
    end

    test "accepts the operation struct instead of its reference number", ctx do
      stub_with(fn conn ->
        assert conn.request_path == "/v2/permissions/operations/20260902-PS-ABC-1"
        Req.Test.json(conn, %{"status" => %{"code" => 100, "description" => "Przyjęto"}})
      end)

      operation = %Operation{reference_number: "20260902-PS-ABC-1"}

      assert {:ok, %Operation{status_code: 100} = polled} =
               Permissions.operation_status(ctx.config, ctx.session, operation)

      refute Operation.settled?(polled)
    end

    test "an in-body failure is an error, not an ok with a bad code", ctx do
      # This is the trap: KSeF answers HTTP 200 for a failed operation. Returning
      # `{:ok, _}` here would report a revocation that never happened as success.
      stub_json(%{
        "status" => %{
          "code" => 420,
          "description" => "Użyte poświadczenia nie mają uprawnień do wykonania tej operacji"
        }
      })

      assert {:error, %Error{} = error} =
               Permissions.operation_status(ctx.config, ctx.session, "ref")

      assert error.code == 420
      assert error.message =~ "uprawnień"
    end

    test "in-body 410 and HTTP 410 are different failures", ctx do
      stub_json(%{"status" => %{"code" => 410, "description" => "Identyfikatory niezgodne"}})

      assert {:error, %Error{code: 410} = mismatch} =
               Permissions.operation_status(ctx.config, ctx.session, "ref")

      assert mismatch.message =~ "niezgodne"
      refute mismatch.kind == :gone

      stub_json(%{"detail" => "Status wygasł"}, status: 410)

      assert {:error, %Error{kind: :gone}} =
               Permissions.operation_status(ctx.config, ctx.session, "ref")
    end

    test "reports a status response with no code", ctx do
      stub_json(%{"status" => %{"description" => "?"}})

      assert {:error, %Error{kind: :api} = error} =
               Permissions.operation_status(ctx.config, ctx.session, "ref")

      assert error.message =~ "no code"
    end

    test "reports a response with no status at all", ctx do
      stub_json(%{})

      assert {:error, %Error{kind: :api}} =
               Permissions.operation_status(ctx.config, ctx.session, "ref")
    end
  end

  describe "await_operation/4" do
    test "polls until the operation settles", ctx do
      counter = :counters.new(1, [])

      stub_with(fn conn ->
        code = if :counters.get(counter, 1) == 0, do: 100, else: 200
        :counters.add(counter, 1, 1)

        Req.Test.json(conn, %{"status" => %{"code" => code, "description" => "x"}})
      end)

      assert {:ok, %Operation{status_code: 200}} =
               Permissions.await_operation(ctx.config, ctx.session, "ref", interval: 1)

      assert :counters.get(counter, 1) == 2
    end

    test "a failed operation is an error, not a settled ok", ctx do
      stub_json(%{"status" => %{"code" => 440, "description" => "Niedozwolone powiązanie"}})

      assert {:error, %Error{code: 440}} =
               Permissions.await_operation(ctx.config, ctx.session, "ref", interval: 1)
    end

    test "times out without claiming failure", ctx do
      stub_json(%{"status" => %{"code" => 100, "description" => "Przyjęto"}})

      assert {:error, %Error{kind: :timeout} = error} =
               Permissions.await_operation(ctx.config, ctx.session, "ref",
                 interval: 1,
                 timeout: 2
               )

      assert error.message =~ "still processing"
    end
  end

  describe "the vocabulary refuses to guess" do
    test "rendering an unknown scope or state raises rather than sending a guess", ctx do
      _ = ctx

      assert_raise ArgumentError, ~r/unknown permission scope/, fn ->
        EhKsef.Permissions.Scope.param(:teleport)
      end

      assert_raise ArgumentError, ~r/unknown permission state/, fn ->
        EhKsef.Permissions.State.param(:pending)
      end
    end

    test "the bang constructors raise what their safe siblings return", ctx do
      _ = ctx

      assert_raise NimbleOptions.ValidationError, fn -> PersonQuery.new([]) end
      assert_raise NimbleOptions.ValidationError, fn -> PersonalQuery.new(scopes: [:teleport]) end
      assert_raise NimbleOptions.ValidationError, fn -> EntityQuery.new(state: :active) end

      assert_raise EhKsef.Error, fn ->
        PersonalQuery.new(context: Identifier.pesel("88102341294"))
      end
    end

    test "each query exposes its schema", ctx do
      _ = ctx

      assert PersonalQuery.schema()[:context][:type] == {:struct, Identifier}
      assert EntityQuery.schema()[:context][:type] == {:struct, Identifier}
      assert PersonQuery.schema()[:query_type][:required]

      # The person query cannot carry the eighth scope; the personal one can.
      {:list, {:in, person_scopes}} = PersonQuery.schema()[:scopes][:type]
      {:list, {:in, personal_scopes}} = PersonalQuery.schema()[:scopes][:type]

      refute :vat_ue_manage in person_scopes
      assert :vat_ue_manage in personal_scopes
    end

    test "details decode to a struct with a nil kind when KSeF omits the type", ctx do
      _ = ctx

      assert %{kind: nil} = EhKsef.Permissions.PersonDetails.from_api(%{"firstName" => "Anna"})
      assert %{kind: nil} = EhKsef.Permissions.EntityDetails.from_api(%{"fullName" => "Acme"})

      # A non-string type is as good as absent — never a crash, never an atom.
      assert %{kind: nil} =
               EhKsef.Permissions.EntityDetails.from_api(%{"subjectDetailsType" => 7})
    end

    test "an identifier survives a round trip through from_context/1", ctx do
      _ = ctx

      for context <- [
            EhKsef.Context.nip("5265877635"),
            EhKsef.Context.internal_id("5265877635-00001"),
            EhKsef.Context.nip_vat_ue("5265877635-DE123456789"),
            EhKsef.Context.peppol_id("PPL0000001")
          ] do
        identifier = Identifier.from_context(context)

        assert identifier.type == context.type
        assert identifier.value == context.value
        refute Identifier.valueless?(identifier)
      end
    end
  end
end
