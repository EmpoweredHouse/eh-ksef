defmodule EhKsef.Permissions.PersonalGrant do
  @moduledoc """
  One permission *you* hold, from `POST /permissions/query/personal/grants`.

  This is the answer to "what am I allowed to do, and whose books can I touch?" —
  the query an accounting bureau's client list is built from. `:context` is the
  taxpayer who granted it, so grouping a page by `context.value` yields the clients
  the authenticated subject can act for.

  ## Fields worth reading twice

    * `:id` — the only handle that identifies this grant to
      `EhKsef.Permissions.revoke/3`. There is no way to name a grant by its subject
      and scope, so read before revoking.
    * `:target` — set only on grants received *indirectly*, through a delegating
      chain. `EhKsef.Permissions.Identifier.all_partners/0` there means the grant
      covers every client of the delegating entity; a `nil` target means it covers
      none by delegation. The two are different, and neither is an error.
    * `:state` — `:inactive` is not revoked. An indirect grant lies dormant until the
      delegating grant behind it exists, and becomes `:active` without being
      re-granted.
    * `:person_details` / `:entity_details` — display data for the authorized party,
      populated only when it is someone other than the authenticated client. KSeF
      sets at most one, and which one says whether the subject is a person or a
      company.

  Only `:id` is required to decode; every other field tolerates absence, because
  KSeF's payloads vary by how the permission was granted.

  See [Uprawnienia](https://github.com/CIRFMF/ksef-api/blob/main/uprawnienia.md#pobranie-listy-w%C5%82asnych-uprawnie%C5%84).
  """

  alias EhKsef.Permissions.{EntityDetails, Identifier, PersonDetails, Scope, State}

  @typedoc "A permission held by the authenticated subject."
  @type t :: %__MODULE__{
          id: EhKsef.Types.permission_id(),
          scope: Scope.t() | {:unknown, String.t()} | nil,
          state: EhKsef.Types.permission_state() | {:unknown, String.t()} | nil,
          description: String.t() | nil,
          can_delegate?: boolean(),
          start_date: DateTime.t() | nil,
          context: Identifier.t() | nil,
          authorized: Identifier.t() | nil,
          target: Identifier.t() | nil,
          person_details: PersonDetails.t() | nil,
          entity_details: EntityDetails.t() | nil
        }

  @enforce_keys [:id]
  defstruct [
    :id,
    :scope,
    :state,
    :description,
    :start_date,
    :context,
    :authorized,
    :target,
    :person_details,
    :entity_details,
    can_delegate?: false
  ]

  @doc """
  Decodes one item of `POST /permissions/query/personal/grants`.

  Fails only when `id` is absent: a grant without its identifier cannot be revoked
  and cannot be told apart from another with the same scope, so returning it would be
  worse than failing.

  ## Examples

      iex> {:ok, grant} =
      ...>   EhKsef.Permissions.PersonalGrant.from_api(%{
      ...>     "id" => "0f8b2c1e-4a5d-4c9e-8b7a-1d2e3f4a5b6c",
      ...>     "permissionScope" => "InvoiceRead",
      ...>     "permissionState" => "Active",
      ...>     "canDelegate" => true,
      ...>     "contextIdentifier" => %{"type" => "Nip", "value" => "5265877635"}
      ...>   })
      iex> {grant.scope, grant.state, grant.can_delegate?, grant.context.value}
      {:invoice_read, :active, true, "5265877635"}
  """
  @spec from_api(map()) :: {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_api(%{"id" => id} = body) when is_binary(id) do
    {:ok,
     %__MODULE__{
       id: id,
       scope: Scope.parse(body["permissionScope"]),
       state: State.parse(body["permissionState"]),
       description: body["description"],
       can_delegate?: body["canDelegate"] == true,
       start_date: EhKsef.Util.parse_datetime(body["startDate"]),
       context: Identifier.from_api(body["contextIdentifier"]),
       authorized: Identifier.from_api(body["authorizedIdentifier"]),
       target: Identifier.from_api(body["targetIdentifier"]),
       person_details: PersonDetails.from_api(body["subjectPersonDetails"]),
       entity_details: EntityDetails.from_api(body["subjectEntityDetails"])
     }}
  end

  def from_api(body),
    do: {:error, EhKsef.Error.new(:api, "a personal permission grant carried no `id`", raw: body)}
end
