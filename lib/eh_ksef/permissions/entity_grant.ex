defmodule EhKsef.Permissions.EntityGrant do
  @moduledoc """
  A permission this context granted to another *organisation*, from
  `POST /permissions/query/entities/grants`.

  This is the bureau side of the accounting chain: when a client grants a bureau
  `:invoice_read` with `can_delegate?: true`, that grant is what this endpoint
  returns when queried in the client's context.

  ## Only two scopes, and no state

  `:scope` is always `:invoice_read` or `:invoice_write` — KSeF does not let an
  entity grant confer anything else. There is deliberately **no `:state` field**:
  `EntityPermissionItem` has no `permissionState`, and a field that were always `nil`
  would be indistinguishable from KSeF having omitted a real value.

  ## `:can_delegate?` is the whole point

  Without it the bureau can act for the client but cannot pass that right to its own
  staff — `POST /permissions/indirect/grants` refuses a selective grant unless a
  delegating grant already exists. So this flag is what decides whether the bureau's
  employees can be given access at all.

  See [Uprawnienia](https://github.com/CIRFMF/ksef-api/blob/main/uprawnienia.md#nadanie-podmiotom-uprawnie%C5%84-do-obs%C5%82ugi-faktur).
  """

  alias EhKsef.Permissions.{Identifier, Scope}

  @typedoc "A permission granted to an organisation."
  @type t :: %__MODULE__{
          id: EhKsef.Types.permission_id(),
          scope: Scope.t() | {:unknown, String.t()} | nil,
          description: String.t() | nil,
          can_delegate?: boolean(),
          start_date: DateTime.t() | nil,
          context: Identifier.t() | nil
        }

  @enforce_keys [:id]
  defstruct [:id, :scope, :description, :start_date, :context, can_delegate?: false]

  @doc """
  Decodes one item of `POST /permissions/query/entities/grants`.

  Fails only when `id` is absent — see `EhKsef.Permissions.PersonalGrant.from_api/1`
  for why that one field is not tolerated.

  ## Examples

      iex> {:ok, grant} =
      ...>   EhKsef.Permissions.EntityGrant.from_api(%{
      ...>     "id" => "0f8b2c1e-4a5d-4c9e-8b7a-1d2e3f4a5b6c",
      ...>     "permissionScope" => "InvoiceWrite",
      ...>     "canDelegate" => true,
      ...>     "contextIdentifier" => %{"type" => "Nip", "value" => "5265877635"}
      ...>   })
      iex> {grant.scope, grant.can_delegate?, grant.context.type}
      {:invoice_write, true, :nip}
  """
  @spec from_api(map()) :: {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_api(%{"id" => id} = body) when is_binary(id) do
    {:ok,
     %__MODULE__{
       id: id,
       scope: Scope.parse(body["permissionScope"]),
       description: body["description"],
       can_delegate?: body["canDelegate"] == true,
       start_date: EhKsef.Util.parse_datetime(body["startDate"]),
       context: Identifier.from_api(body["contextIdentifier"])
     }}
  end

  def from_api(body),
    do: {:error, EhKsef.Error.new(:api, "an entity permission grant carried no `id`", raw: body)}
end
