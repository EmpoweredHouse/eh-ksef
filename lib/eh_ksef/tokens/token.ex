defmodule EhKsef.Tokens.Token do
  @moduledoc """
  Metadata for one KSeF token.

  Note what is *not* here: the token's secret value. `POST /tokens` returns it
  once and never again, so it is carried by `EhKsef.Tokens.Generated` at creation
  and nowhere afterwards. Everything else about a token can be read back at any
  time.

  ## Reference

    * [Zarządzanie tokenami KSeF](https://github.com/CIRFMF/ksef-api/blob/main/tokeny-ksef.md)
    * [Tokeny KSeF](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Tokeny-KSeF)
  """

  @typedoc """
  A token's lifecycle state.

    * `:pending` — accepted, not yet usable.
    * `:active` — usable for authentication. **A token only works in this state.**
    * `:revoking` — revocation in progress.
    * `:revoked` — permanently unusable.
    * `:failed` — generation failed; `status_details` says why.
  """
  @type status :: :pending | :active | :revoking | :revoked | :failed

  @typedoc """
  What a token is allowed to do. Fixed at creation — changing them means creating
  a new token.

    * `:invoice_read` / `:invoice_write` — fetch and send invoices.
    * `:credentials_read` / `:credentials_manage` — read and manage permissions,
      certificates and other tokens.
    * `:subunit_manage` — administer subordinate units.
    * `:enforcement_operations` — act as an enforcement authority.
    * `:introspection` — read the entity's own audit data.

  These seven are what a *token* may carry, and the list is deliberately not the same
  as `EhKsef.Permissions.Scope`, which has an eighth (`:vat_ue_manage`) that a token
  cannot. The atoms coincide, so `:invoice_read` off a token and `:invoice_read` off a
  grant compare equal; only the types differ.
  """
  @type permission ::
          :invoice_read
          | :invoice_write
          | :credentials_read
          | :credentials_manage
          | :subunit_manage
          | :enforcement_operations
          | :introspection

  @typedoc """
  Who created a token, or which entity it acts for. `:type` is `{:unknown, word}` for a
  kind of identifier this release does not know.
  """
  @type subject :: %{type: atom() | {:unknown, String.t()}, value: String.t()}

  @typedoc "A KSeF token's metadata."
  @type t :: %__MODULE__{
          reference_number: EhKsef.Types.reference_number(),
          description: String.t() | nil,
          permissions: [permission() | {:unknown, String.t()}],
          status: status() | {:unknown, String.t()} | nil,
          status_details: [String.t()],
          author: subject() | nil,
          context: subject() | nil,
          created_at: DateTime.t() | nil,
          last_used_at: DateTime.t() | nil
        }

  @enforce_keys [:reference_number]
  defstruct [
    :reference_number,
    :description,
    :status,
    :author,
    :context,
    :created_at,
    :last_used_at,
    permissions: [],
    status_details: []
  ]

  @permissions %{
    "InvoiceRead" => :invoice_read,
    "InvoiceWrite" => :invoice_write,
    "CredentialsRead" => :credentials_read,
    "CredentialsManage" => :credentials_manage,
    "SubunitManage" => :subunit_manage,
    "EnforcementOperations" => :enforcement_operations,
    "Introspection" => :introspection
  }

  @statuses %{
    "Pending" => :pending,
    "Active" => :active,
    "Revoking" => :revoking,
    "Revoked" => :revoked,
    "Failed" => :failed
  }

  @author_types %{"Nip" => :nip, "Pesel" => :pesel, "Fingerprint" => :fingerprint}

  @context_types %{
    "Nip" => :nip,
    "InternalId" => :internal_id,
    "NipVatUe" => :nip_vat_ue,
    "PeppolId" => :peppol_id
  }

  @doc """
  Decodes one token's metadata from `GET /tokens` or `GET /tokens/{referenceNumber}`.

  ## Examples

      iex> {:ok, token} =
      ...>   EhKsef.Tokens.Token.from_api(%{
      ...>     "referenceNumber" => "20260901-TK-ABC",
      ...>     "description" => "Odczyt faktur",
      ...>     "requestedPermissions" => ["InvoiceRead"],
      ...>     "status" => "Active",
      ...>     "dateCreated" => "2026-09-01T10:00:00+00:00",
      ...>     "contextIdentifier" => %{"type" => "Nip", "value" => "5265877635"}
      ...>   })
      iex> {token.status, token.permissions, token.context.value}
      {:active, [:invoice_read], "5265877635"}
  """
  @spec from_api(map()) :: {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_api(%{"referenceNumber" => reference} = body) when is_binary(reference) do
    {:ok,
     %__MODULE__{
       reference_number: reference,
       description: body["description"],
       permissions: permissions(body["requestedPermissions"]),
       status: word(@statuses, body["status"]),
       status_details: body |> Map.get("statusDetails", []) |> List.wrap(),
       author: subject(body["authorIdentifier"], @author_types),
       context: subject(body["contextIdentifier"], @context_types),
       created_at: EhKsef.Util.parse_datetime(body["dateCreated"]),
       last_used_at: EhKsef.Util.parse_datetime(body["lastUseDate"])
     }}
  end

  def from_api(body),
    do: {:error, EhKsef.Error.new(:api, "a token has no `referenceNumber`", raw: body)}

  @doc """
  Whether the token can be used to authenticate right now.

  Only `:active` counts. A freshly created token is `:pending` and will be
  rejected until KSeF activates it — see `EhKsef.Tokens.await/4`.

  ## Examples

      iex> EhKsef.Tokens.Token.usable?(%EhKsef.Tokens.Token{reference_number: "x", status: :active})
      true

      iex> EhKsef.Tokens.Token.usable?(%EhKsef.Tokens.Token{reference_number: "x", status: :pending})
      false
  """
  @spec usable?(t()) :: boolean()
  def usable?(%__MODULE__{status: :active}), do: true
  def usable?(%__MODULE__{}), do: false

  @doc """
  Whether KSeF has finished deciding this token's fate, either way.

  Used by `EhKsef.Tokens.await/4` to stop polling.

  ## Examples

      iex> EhKsef.Tokens.Token.settled?(%EhKsef.Tokens.Token{reference_number: "x", status: :active})
      true

      iex> EhKsef.Tokens.Token.settled?(%EhKsef.Tokens.Token{reference_number: "x", status: :pending})
      false
  """
  @spec settled?(t()) :: boolean()
  def settled?(%__MODULE__{status: status}), do: status in [:active, :revoked, :failed]

  @doc """
  Translates a permission atom into the string KSeF expects.

  ## Examples

      iex> EhKsef.Tokens.Token.permission_param(:invoice_write)
      "InvoiceWrite"

      iex> EhKsef.Tokens.Token.permission_param(:credentials_manage)
      "CredentialsManage"
  """
  @spec permission_param(permission()) :: String.t()
  def permission_param(permission) do
    @permissions
    |> Enum.find(fn {_string, atom} -> atom == permission end)
    |> case do
      {string, _atom} -> string
      nil -> raise ArgumentError, "unknown token permission #{inspect(permission)}"
    end
  end

  @doc """
  Translates a status atom into the string KSeF expects as a query filter.

  ## Examples

      iex> EhKsef.Tokens.Token.status_param(:active)
      "Active"
  """
  @spec status_param(status()) :: String.t()
  def status_param(status) do
    @statuses
    |> Enum.find(fn {_string, atom} -> atom == status end)
    |> case do
      {string, _atom} -> string
      nil -> raise ArgumentError, "unknown token status #{inspect(status)}"
    end
  end

  @doc """
  Every permission a token may carry.

  ## Examples

      iex> :invoice_read in EhKsef.Tokens.Token.permissions()
      true
      iex> length(EhKsef.Tokens.Token.permissions())
      7
  """
  @spec permissions() :: [permission()]
  def permissions, do: Map.values(@permissions)

  # A permission KSeF adds is kept as `{:unknown, word}`, not dropped: a listing that
  # silently shortens a token's permissions misstates what the token can do.
  @spec permissions(term()) :: [permission() | {:unknown, String.t()}]
  defp permissions(values),
    do: values |> List.wrap() |> Enum.map(&word(@permissions, &1)) |> Enum.reject(&is_nil/1)

  @spec subject(term(), map()) :: subject() | nil
  defp subject(%{"type" => type, "value" => value}, types),
    do: %{type: word(types, type), value: value}

  defp subject(_absent, _types), do: nil

  @spec word(%{String.t() => atom()}, term()) :: atom() | {:unknown, String.t()} | nil
  defp word(known, word) when is_binary(word), do: Map.get(known, word, {:unknown, word})
  defp word(_known, _word), do: nil
end
