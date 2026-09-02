defmodule EhKsef.PermissionsIntegrationTest do
  @moduledoc """
  Permission reads against the real KSeF TEST environment.

  The offline suite proves we decode our own stubs. Only the server can settle the
  things the specification merely asserts, and each of these has a plausible way to be
  wrong:

    * that `pageOffset` and `pageSize` really are query parameters here rather than
      body fields — the OpenAPI document says so, but the three query endpoints put
      their filters in the body, which makes the split easy to get backwards;
    * that a session authenticated with a certificate can read its own permissions at
      all. The specification names `CredentialsRead` or `CredentialsManage`, and this
      library already records one case (`EhKsef.Tokens`) where the Ministry's stated
      permission was not the one enforced;
    * that the eight scope strings and the identifier type strings are spelled the way
      the schema claims. A drift shows up here as `{:unknown, _}` in a struct rather
      than as a silent `nil`, which is the whole reason that decode rule exists.

  Nothing here writes. Revocation is not exercised: it needs a grant to destroy, and
  creating one needs two cooperating contexts — `POST /permissions/entities/grants`
  requires the *client* to grant the *bureau*. When granting is wrapped, the way to
  test the full chain is to mint two self-signed identities and hold two sessions in
  one test, which works because `EhKsef.Config` is the first argument of every
  function and carries no global state.

  What is exercised is that a failed operation lookup fails **loudly** — the trap
  being that `GET /permissions/operations/{ref}` answers HTTP 200 for failures too.
  """

  use EhKsef.IntegrationCase

  alias EhKsef.Permissions
  alias EhKsef.Permissions.{EntityGrant, Identifier, Page, PersonalGrant, PersonGrant}

  @moduletag timeout: :timer.minutes(10)

  setup_all %{config: config, nip: nip} do
    {session, ^nip} = authenticate!(config, nip)

    {:ok, session: session}
  end

  describe "reading permissions" do
    test "the context owner's own right is not a permission row",
         %{config: config, session: session} do
      assert {:ok, %Page{items: [], has_more?: false}} =
               Permissions.query_personal_grants(config, session, [], page_size: 10)

      # Measured, and the opposite of what we assumed when writing this: a
      # self-signed TEST identity authenticating into its own NIP context holds no
      # permission *row* at all. KSeF's permission tables record only what has been
      # granted; the owner's own right is implicit and invisible here.
      #
      # It matters for the accounting-bureau use case: `query_personal_grants/4`
      # returns the clients whose access was granted, and never the authenticated
      # subject's own context. A client list built from it is correct; a caller who
      # expected their own NIP in the results would be surprised.
      #
      # If this ever starts returning a row, the assertion above fails and the
      # documentation in `EhKsef.Permissions` needs revisiting.
    end

    test "whatever a page does return decodes into the documented shape",
         %{config: config, session: session, nip: nip} do
      assert {:ok, %Page{} = page} =
               Permissions.query_personal_grants(config, session, [], page_size: 10)

      for %PersonalGrant{} = grant <- page.items do
        assert is_binary(grant.id)
        assert byte_size(grant.id) == 36, "permission ids are documented as 36-char UUIDs"

        # An atom, never `{:unknown, _}`: if this fails, KSeF has changed a scope or
        # identifier spelling and the vocabulary in this library is stale.
        assert is_atom(grant.scope), "unfamiliar scope: #{inspect(grant.scope)}"
        assert grant.scope in EhKsef.Permissions.Scope.scopes()

        assert grant.state in [:active, :inactive, nil],
               "unfamiliar state: #{inspect(grant.state)}"

        assert %DateTime{} = grant.start_date
        assert is_boolean(grant.can_delegate?)

        if grant.context do
          assert %Identifier{type: :nip, value: ^nip} = grant.context
        end
      end
    end

    test "paging parameters are accepted, and the local guard matches KSeF's range",
         %{config: config, session: session} do
      assert {:ok, %Page{}} =
               Permissions.query_personal_grants(config, session, [], page_size: 10)

      assert {:ok, %Page{}} =
               Permissions.query_personal_grants(config, session, [],
                 page_offset: 0,
                 page_size: 100
               )

      # Below KSeF's minimum. Refused locally, so no request is made — the point is
      # that our bound agrees with the server's rather than being invented.
      assert {:error, %Error{kind: :validation}} =
               Permissions.query_personal_grants(config, session, [], page_size: 9)

      assert {:error, %Error{kind: :validation}} =
               Permissions.query_personal_grants(config, session, [], page_size: 101)
    end

    test "an offset past the end is an empty page, not an error",
         %{config: config, session: session} do
      assert {:ok, %Page{items: [], has_more?: false}} =
               Permissions.query_personal_grants(config, session, [],
                 page_offset: 500,
                 page_size: 10
               )
    end

    test "filters are accepted and narrow rather than fail",
         %{config: config, session: session} do
      assert {:ok, %Page{} = active} =
               Permissions.query_personal_grants(config, session, [state: :active], page_size: 10)

      assert {:ok, %Page{} = read_only} =
               Permissions.query_personal_grants(config, session, [scopes: [:invoice_read]],
                 page_size: 10
               )

      assert Enum.all?(active.items, &(&1.state == :active))
      assert Enum.all?(read_only.items, &(&1.scope == :invoice_read))
    end

    test "the entity and person queries answer in the same shape",
         %{config: config, session: session} do
      assert {:ok, %Page{} = entities} =
               Permissions.query_entity_grants(config, session, [], page_size: 10)

      for %EntityGrant{} = grant <- entities.items do
        assert is_binary(grant.id)
        assert grant.scope in [:invoice_read, :invoice_write]
        assert is_boolean(grant.can_delegate?)
      end

      assert {:ok, %Page{} = people} =
               Permissions.query_person_grants(
                 config,
                 session,
                 [query_type: :in_current_context],
                 page_size: 10
               )

      for %PersonGrant{} = grant <- people.items do
        assert is_binary(grant.id)
        assert grant.scope in EhKsef.Permissions.Scope.person_scopes()
        assert grant.authorized == nil or match?(%Identifier{}, grant.authorized)
        assert grant.author == nil or match?(%Identifier{}, grant.author)
      end
    end

    test "the required query type is enforced by us, not discovered at the server",
         %{config: config, session: session} do
      assert {:error, %NimbleOptions.ValidationError{key: :query_type}} =
               Permissions.query_person_grants(config, session, [])
    end

    test "an identifier type the field rejects never reaches KSeF",
         %{config: config, session: session} do
      assert {:error, %Error{kind: :validation}} =
               Permissions.query_personal_grants(config, session,
                 context: Identifier.pesel("88102341294")
               )
    end
  end

  describe "operation status" do
    test "an unknown reference number fails rather than reporting success",
         %{config: config, session: session} do
      reference = "20260101-PS-#{System.unique_integer([:positive])}-0000000000-00"

      # The trap this guards: the endpoint answers HTTP 200 for failures, so a decoder
      # that ignored `status.code` would report a revocation that never happened as
      # done. Whether KSeF calls this 400, 404 or 410 is its business — that it is an
      # error, and not `{:ok, _}`, is ours.
      assert {:error, %Error{}} = Permissions.operation_status(config, session, reference)
    end
  end
end
