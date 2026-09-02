defmodule EhKsef.Permissions.PersonGrant do
  @moduledoc """
  A permission held by, or granted to, a person or organisation in this context —
  from `POST /permissions/query/persons/grants`.

  Which of those two it is depends on the query: `:in_current_context` lists every
  permission effective here, `:granted_in_current_context` only what this client
  granted. For an accounting bureau the second is the staff list — who in the office
  can act, and for which clients.

  ## `:author` can be KSeF itself

  `EhKsef.Permissions.Identifier.system/0` as the author means KSeF created the
  permission rather than a person granting it — a taxpayer's own owner permission,
  for instance. Like `:all_partners`, it is a type with no value, so match on the
  struct rather than reading `value`.

  ## The rest

    * `:id` — the handle for `EhKsef.Permissions.revoke/3`.
    * `:target` — set on indirectly granted permissions; `:all_partners` there means
      general (every client), a NIP means selective (that one client).
    * `:state` — `:inactive` means dormant, not revoked. See
      `EhKsef.Permissions.State`.
    * `:person_details` / `:entity_details` — the display name. This is the field a
      staff list is rendered from; the identifier alone is a PESEL or a NIP.

  See [Uprawnienia](https://github.com/CIRFMF/ksef-api/blob/main/uprawnienia.md#nadanie-osobom-fizycznym-uprawnie%C5%84-do-pracy-w-ksef).
  """

  alias EhKsef.Permissions.{EntityDetails, Identifier, PersonDetails, Scope, State}

  @typedoc "A permission naming a person or organisation."
  @type t :: %__MODULE__{
          id: EhKsef.Types.permission_id(),
          scope: Scope.t() | {:unknown, String.t()} | nil,
          state: EhKsef.Types.permission_state() | {:unknown, String.t()} | nil,
          description: String.t() | nil,
          can_delegate?: boolean(),
          start_date: DateTime.t() | nil,
          author: Identifier.t() | nil,
          authorized: Identifier.t() | nil,
          context: Identifier.t() | nil,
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
    :author,
    :authorized,
    :context,
    :target,
    :person_details,
    :entity_details,
    can_delegate?: false
  ]

  @doc """
  Decodes one item of `POST /permissions/query/persons/grants`.

  Fails only when `id` is absent — see `EhKsef.Permissions.PersonalGrant.from_api/1`
  for why.

  ## Examples

      iex> {:ok, grant} =
      ...>   EhKsef.Permissions.PersonGrant.from_api(%{
      ...>     "id" => "0f8b2c1e-4a5d-4c9e-8b7a-1d2e3f4a5b6c",
      ...>     "permissionScope" => "CredentialsManage",
      ...>     "permissionState" => "Inactive",
      ...>     "authorIdentifier" => %{"type" => "System"},
      ...>     "authorizedIdentifier" => %{"type" => "Pesel", "value" => "88102341294"}
      ...>   })
      iex> {grant.scope, grant.state, grant.author.type, grant.authorized.type}
      {:credentials_manage, :inactive, :system, :pesel}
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
       author: Identifier.from_api(body["authorIdentifier"]),
       authorized: Identifier.from_api(body["authorizedIdentifier"]),
       context: Identifier.from_api(body["contextIdentifier"]),
       target: Identifier.from_api(body["targetIdentifier"]),
       person_details: PersonDetails.from_api(body["subjectPersonDetails"]),
       entity_details: EntityDetails.from_api(body["subjectEntityDetails"])
     }}
  end

  def from_api(body),
    do: {:error, EhKsef.Error.new(:api, "a person permission grant carried no `id`", raw: body)}
end
