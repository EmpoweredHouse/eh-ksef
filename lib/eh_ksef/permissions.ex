defmodule EhKsef.Permissions do
  @moduledoc """
  Reading and revoking KSeF permissions.

  KSeF separates *who is authenticating* from *whose books they are working with* —
  see `EhKsef.Context`. A permission is what links the two, and this module is how you
  find out which links exist.

  ## Which query answers which question

  | Function | Answers |
  | --- | --- |
  | `query_personal_grants/4` | "What am I allowed to do, and for whom?" |
  | `query_entity_grants/4` | "Which organisations may act for this taxpayer?" |
  | `query_person_grants/4` | "Which people hold permissions here, or were granted them by me?" |

  ## The accounting-bureau chain

  An accounting bureau authenticates with one certificate and works in the context of
  each client's NIP. Getting there takes two grants, and the order matters:

  1. **Client → bureau.** In the *client's* context, `POST /permissions/entities/grants`
     gives the bureau `:invoice_read` / `:invoice_write`, each with a `canDelegate`
     flag. `query_entity_grants/4` is how you see these, and
     `EhKsef.Permissions.EntityGrant`'s `:can_delegate?` is the field that matters.
  2. **Bureau → its staff.** In the *bureau's* context,
     `POST /permissions/indirect/grants` passes the right on, either generally (every
     client) or selectively (one named client). **A selective grant is refused unless
     step 1 carried `canDelegate`** — so a bureau that can act for a client but cannot
     delegate has an incomplete chain, and its employees will be refused.

  A general indirect grant shows up as
  `EhKsef.Permissions.Identifier.all_partners/0` in the `:target` field; a selective
  one as that client's NIP.

  **Granting is not yet wrapped by this library** — `POST /permissions/entities/grants`
  and `POST /permissions/indirect/grants` have to be called directly or clicked in the
  taxpayer portal. Reading and revoking are here.

  ## Your own context is not in the results

  Measured against the TEST environment: a subject authenticating into its own NIP
  context holds **no permission row at all**. KSeF's permission tables record only
  what has been *granted*; the owner's own right is implicit and invisible to every
  one of these queries.

  So `query_personal_grants/4` returns the contexts someone granted you access to,
  and never your own. For an accounting bureau that is exactly the client list. For
  anyone expecting to find their own NIP among the results, it is a surprise, and an
  empty page is the correct answer rather than a permissions problem.

  ## Revoking is asynchronous

  `revoke/3` answers HTTP 202: KSeF has *accepted* the revocation, and the permission
  is still in force. `await_operation/4` polls until it settles. Anything else is
  wishful thinking — see `EhKsef.Permissions.Operation` for why the status code that
  matters arrives inside an HTTP 200 body.

  ## Example: the clients a bureau can act for

      {:ok, page} = EhKsef.Permissions.query_personal_grants(config, session, state: :active)

      page
      |> Enum.filter(&(&1.scope in [:invoice_read, :invoice_write]))
      |> Enum.group_by(& &1.context.value)

  ## Reference

    * [Uprawnienia](https://github.com/CIRFMF/ksef-api/blob/main/uprawnienia.md)
    * [Wyszukiwanie nadanych uprawnień](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Wyszukiwanie-nadanych-uprawnien)
  """

  alias EhKsef.HTTP.{Request, Response}

  alias EhKsef.Permissions.{
    EntityGrant,
    EntityQuery,
    Operation,
    Page,
    PersonalGrant,
    PersonalQuery,
    PersonGrant,
    PersonQuery
  }

  alias EhKsef.Session

  @default_page_size 100
  @default_poll_interval 2_000
  @default_timeout 60_000

  @doc """
  Returns one page of the permissions the authenticated subject holds.

  Calls `POST /permissions/query/personal/grants`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Wyszukiwanie-nadanych-uprawnien/paths/~1permissions~1query~1personal~1grants/post)).
  Requires the `CredentialsRead` or `CredentialsManage` permission.

  This is the query that answers "whose books can I touch?". `:context` on each grant
  is the taxpayer who granted it, so grouping a page by `context.value` gives the
  client list.

  Filters are an `EhKsef.Permissions.PersonalQuery` or a keyword list — see that
  module for the options. Pass `[]` for all of them.

  ## Options

    * `:page_offset` — zero-based **page** number, not a record offset. Default `0`.
    * `:page_size` — between 10 and 100; see `EhKsef.Limits.page_size_max/1`.
      Default #{@default_page_size}, rather than KSeF's own default of 10, so a
      bureau with a long client list does not page through it ten at a time by
      accident.

  ## Examples

      {:ok, page} = EhKsef.Permissions.query_personal_grants(config, session, state: :active)

      if page.has_more? do
        EhKsef.Permissions.query_personal_grants(config, session, [state: :active],
          page_offset: 1
        )
      end
  """
  @spec query_personal_grants(
          EhKsef.Config.t(),
          Session.t(),
          PersonalQuery.t() | keyword(),
          keyword()
        ) :: {:ok, Page.t(PersonalGrant.t())} | {:error, EhKsef.Error.t()}
  def query_personal_grants(
        %EhKsef.Config{} = config,
        %Session{} = session,
        filters \\ [],
        opts \\ []
      ) do
    with {:ok, filters} <- PersonalQuery.new_safe(filters),
         {:ok, query} <- paging(opts) do
      "/permissions/query/personal/grants"
      |> Request.post(
        access_token: session.access_token,
        body: {:json, PersonalQuery.to_params(filters)},
        query: query,
        # A read, despite the POST — the filter set travels in the body.
        idempotent?: true
      )
      |> EhKsef.HTTP.request(config)
      |> decode_with(fn body -> Page.from_api(body, "permissions", &PersonalGrant.from_api/1) end)
    end
  end

  @doc """
  Returns one page of the invoice permissions granted to *organisations* in the
  current context.

  Calls `POST /permissions/query/entities/grants`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Wyszukiwanie-nadanych-uprawnien/paths/~1permissions~1query~1entities~1grants/post)).
  Requires the `CredentialsRead` or `CredentialsManage` permission.

  Run in a taxpayer's context, this lists the accounting bureaux and other entities
  acting on its behalf. `:can_delegate?` on each grant is what decides whether that
  entity may pass the right on to its own staff.

  Options are as for `query_personal_grants/4`.

  ## Examples

      {:ok, page} = EhKsef.Permissions.query_entity_grants(config, session)

      Enum.filter(page, & &1.can_delegate?)
  """
  @spec query_entity_grants(
          EhKsef.Config.t(),
          Session.t(),
          EntityQuery.t() | keyword(),
          keyword()
        ) :: {:ok, Page.t(EntityGrant.t())} | {:error, EhKsef.Error.t()}
  def query_entity_grants(
        %EhKsef.Config{} = config,
        %Session{} = session,
        filters \\ [],
        opts \\ []
      ) do
    with {:ok, filters} <- EntityQuery.new_safe(filters),
         {:ok, query} <- paging(opts) do
      "/permissions/query/entities/grants"
      |> Request.post(
        access_token: session.access_token,
        body: {:json, EntityQuery.to_params(filters)},
        query: query,
        # A read, despite the POST.
        idempotent?: true
      )
      |> EhKsef.HTTP.request(config)
      |> decode_with(fn body -> Page.from_api(body, "permissions", &EntityGrant.from_api/1) end)
    end
  end

  @doc """
  Returns one page of the permissions held by, or granted to, people and organisations
  in the current context.

  Calls `POST /permissions/query/persons/grants`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Wyszukiwanie-nadanych-uprawnien/paths/~1permissions~1query~1persons~1grants/post)).
  Requires the `CredentialsRead` or `CredentialsManage` permission.

  `:query_type` is **required** and decides what the endpoint means — see
  `EhKsef.Permissions.PersonQuery`. For an accounting bureau,
  `:granted_in_current_context` is the staff list.

  Options are as for `query_personal_grants/4`.

  ## Examples

      {:ok, page} =
        EhKsef.Permissions.query_person_grants(config, session,
          query_type: :granted_in_current_context
        )

      Enum.map(page, &EhKsef.Permissions.PersonDetails.full_name(&1.person_details))
  """
  @spec query_person_grants(
          EhKsef.Config.t(),
          Session.t(),
          PersonQuery.t() | keyword(),
          keyword()
        ) :: {:ok, Page.t(PersonGrant.t())} | {:error, EhKsef.Error.t()}
  def query_person_grants(%EhKsef.Config{} = config, %Session{} = session, filters, opts \\ []) do
    with {:ok, filters} <- PersonQuery.new_safe(filters),
         {:ok, query} <- paging(opts) do
      "/permissions/query/persons/grants"
      |> Request.post(
        access_token: session.access_token,
        body: {:json, PersonQuery.to_params(filters)},
        query: query,
        # A read, despite the POST.
        idempotent?: true
      )
      |> EhKsef.HTTP.request(config)
      |> decode_with(fn body -> Page.from_api(body, "permissions", &PersonGrant.from_api/1) end)
    end
  end

  @doc """
  Revokes one permission, by the identifier a query returned.

  Calls `DELETE /permissions/common/grants/{permissionId}`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Odbieranie-uprawnien/paths/~1permissions~1common~1grants~1%7BpermissionId%7D/delete)).
  Requires `CredentialsManage`, `VatUeManage` **or** `SubunitManage` — any one of the
  three.

  **Returns an accepted operation, not a completed one.** KSeF answers HTTP 202 and
  performs the revocation afterwards; the permission is still in force when this
  returns. Follow with `await_operation/4`, or `operation_status/3` if you would
  rather not block.

  There is no way to name a permission by its subject and scope — read it with one of
  the query functions first and pass `grant.id`.

  Not retried on failure, unlike the queries: a retry after a response that was
  actually delivered would target a permission that no longer exists.

  ## Examples

      {:ok, page} = EhKsef.Permissions.query_person_grants(config, session,
        query_type: :granted_in_current_context)

      grant = Enum.find(page, &(&1.description == "Nightly sync"))

      {:ok, operation} = EhKsef.Permissions.revoke(config, session, grant.id)
      {:ok, operation} = EhKsef.Permissions.await_operation(config, session, operation)
  """
  @spec revoke(EhKsef.Config.t(), Session.t(), EhKsef.Types.permission_id()) ::
          {:ok, Operation.t()} | {:error, EhKsef.Error.t()}
  def revoke(%EhKsef.Config{} = config, %Session{} = session, permission_id)
      when is_binary(permission_id) do
    "/permissions/common/grants/#{permission_id}"
    |> Request.delete(access_token: session.access_token)
    |> EhKsef.HTTP.request(config)
    |> decode_with(&Operation.from_api/1)
  end

  @doc """
  Reports on a grant or revocation.

  Calls `GET /permissions/operations/{referenceNumber}`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Operacje/paths/~1permissions~1operations~1%7BreferenceNumber%7D/get)).

  Accepts an `EhKsef.Permissions.Operation` or a bare reference number, so a caller
  who stored only the number need not keep the struct.

  **KSeF answers HTTP 200 whether the operation succeeded or failed.** This
  interprets the status code in the body, so a failure comes back as
  `{:error, %EhKsef.Error{}}` carrying KSeF's own description — you never see an
  `{:ok, _}` for a revocation that did not happen. A code below 200 means still
  processing and returns `{:ok, operation}` with `settled?/1` false.

  A reference number older than
  `EhKsef.Limits.permission_operation_retention_days/0` days is gone, and KSeF says so
  with HTTP 410 — surfacing as an error of kind `:gone`. That is distinct from the
  in-body code 410, which means the identifiers given were inconsistent.

  ## Examples

      {:ok, operation} = EhKsef.Permissions.operation_status(config, session, operation)

      if EhKsef.Permissions.Operation.settled?(operation), do: :done, else: :keep_waiting
  """
  @spec operation_status(
          EhKsef.Config.t(),
          Session.t(),
          Operation.t() | EhKsef.Types.reference_number()
        ) :: {:ok, Operation.t()} | {:error, EhKsef.Error.t()}
  def operation_status(config, session, operation_or_reference)

  def operation_status(%EhKsef.Config{} = config, %Session{} = session, %Operation{} = operation),
    do: operation_status(config, session, operation.reference_number)

  def operation_status(%EhKsef.Config{} = config, %Session{} = session, reference)
      when is_binary(reference) do
    "/permissions/operations/#{reference}"
    |> Request.get(access_token: session.access_token)
    |> EhKsef.HTTP.request(config)
    |> decode_with(fn body ->
      with {:ok, operation} <- Operation.status_from_api(body, reference) do
        interpret(operation)
      end
    end)
  end

  @doc """
  Polls `operation_status/3` until the operation settles or the deadline passes.

  Blocks the calling process. A failed operation returns its error rather than an
  `{:ok, _}`, so a successful return means the grant or revocation actually happened.

  Returns an error of kind `:timeout` if the operation is still processing when the
  deadline passes — which is not failure: it may yet complete, and
  `operation_status/3` will say so.

  ## Options

    * `:timeout` — total milliseconds to wait (default #{@default_timeout}).
    * `:interval` — milliseconds between polls (default #{@default_poll_interval}).

  ## Examples

      with {:ok, operation} <- EhKsef.Permissions.revoke(config, session, grant.id),
           {:ok, _settled} <- EhKsef.Permissions.await_operation(config, session, operation) do
        :revoked
      end
  """
  @spec await_operation(
          EhKsef.Config.t(),
          Session.t(),
          Operation.t() | EhKsef.Types.reference_number(),
          keyword()
        ) :: {:ok, Operation.t()} | {:error, EhKsef.Error.t()}
  def await_operation(
        %EhKsef.Config{} = config,
        %Session{} = session,
        operation_or_reference,
        opts \\ []
      ) do
    interval = Keyword.get(opts, :interval, @default_poll_interval)
    deadline = System.monotonic_time(:millisecond) + Keyword.get(opts, :timeout, @default_timeout)

    poll(config, session, operation_or_reference, interval, deadline)
  end

  # --- Private --------------------------------------------------------------

  @spec poll(
          EhKsef.Config.t(),
          Session.t(),
          Operation.t() | EhKsef.Types.reference_number(),
          pos_integer(),
          integer()
        ) :: {:ok, Operation.t()} | {:error, EhKsef.Error.t()}
  defp poll(config, session, operation_or_reference, interval, deadline) do
    with {:ok, operation} <- operation_status(config, session, operation_or_reference) do
      cond do
        Operation.settled?(operation) ->
          {:ok, operation}

        System.monotonic_time(:millisecond) + interval > deadline ->
          {:error,
           EhKsef.Error.new(
             :timeout,
             "permissions operation #{operation.reference_number} was still processing " <>
               "when the deadline passed"
           )}

        true ->
          Process.sleep(interval)
          poll(config, session, operation_or_reference, interval, deadline)
      end
    end
  end

  # KSeF answers HTTP 200 for a failed operation too; the real outcome is the
  # `status.code` in the body. Below 200 means still processing.
  @spec interpret(Operation.t()) :: {:ok, Operation.t()} | {:error, EhKsef.Error.t()}
  defp interpret(%Operation{status_code: code} = operation) when is_integer(code) do
    if code < 300 do
      {:ok, operation}
    else
      {:error,
       EhKsef.Error.from_status(%{
         "code" => code,
         "description" => operation.status_description,
         "details" => operation.status_details
       })}
    end
  end

  defp interpret(%Operation{} = operation),
    do:
      {:error,
       EhKsef.Error.new(
         :api,
         "the status of operation #{operation.reference_number} carried no code"
       )}

  @spec paging(keyword()) :: {:ok, keyword()} | {:error, EhKsef.Error.t()}
  defp paging(opts) do
    page_size = Keyword.get(opts, :page_size, @default_page_size)

    with :ok <- EhKsef.Limits.check_page_size(page_size, :permissions) do
      {:ok, [pageOffset: Keyword.get(opts, :page_offset, 0), pageSize: page_size]}
    end
  end

  @spec decode_with({:ok, Response.t()} | {:error, EhKsef.Error.t()}, (map() -> term())) :: term()
  defp decode_with({:ok, %Response{} = response}, decoder) do
    with {:ok, body} <- ensure_success(response), do: decoder.(body)
  end

  defp decode_with({:error, _reason} = error, _decoder), do: error

  @spec ensure_success(Response.t()) :: {:ok, map()} | {:error, EhKsef.Error.t()}
  defp ensure_success(%Response{status: status, body: body})
       when status in 200..299 and is_map(body),
       do: {:ok, body}

  defp ensure_success(%Response{status: status, body: body}) when status in 200..299,
    do: {:error, EhKsef.Error.new(:api, "expected a JSON object, got #{inspect(body, limit: 5)}")}

  defp ensure_success(%Response{} = response),
    do: {:error, EhKsef.Error.from_response(response.status, response.body, response.headers)}
end
