defmodule EhKsef.Permissions.Scope do
  @moduledoc """
  What a granted permission lets its holder do.

  | Scope | Confers |
  | --- | --- |
  | `:invoice_read` | Fetching invoices |
  | `:invoice_write` | Issuing invoices |
  | `:credentials_read` | Reading permissions |
  | `:credentials_manage` | Granting and revoking permissions |
  | `:introspection` | Reading the context's own operational data |
  | `:subunit_manage` | Administering subordinate units |
  | `:enforcement_operations` | Enforcement-authority operations |
  | `:vat_ue_manage` | Administering an EU entity |

  Every permission endpoint accepts a **subset** of these eight: entity and indirect
  grants carry only `:invoice_read` and `:invoice_write`, a subunit grant only
  `:credentials_manage`, and person grants everything but `:vat_ue_manage`. Which
  subset applies is declared by the query or grant function that uses it, so a scope
  KSeF would reject fails locally instead of as an opaque code 21405.

  ## Not `t:EhKsef.Tokens.Token.permission/0`

  The two vocabularies overlap in seven of eight values and the atoms are identical,
  so `:invoice_read` read off a grant compares equal to `:invoice_read` read off a
  token. They stay separate types deliberately: a KSeF token genuinely cannot carry
  `:vat_ue_manage`, so widening the token type to match this one would let a call
  typecheck and then fail at the server.

  ## Two names for one enum

  KSeF calls this `permissionScope` in responses and `permissionTypes` in requests.
  Same values, two spellings; the request builders bridge it.

  See [Uprawnienia](https://github.com/CIRFMF/ksef-api/blob/main/uprawnienia.md).
  """

  @typedoc "One access scope. See the table in the module documentation."
  @type t ::
          :credentials_manage
          | :credentials_read
          | :invoice_write
          | :invoice_read
          | :introspection
          | :subunit_manage
          | :enforcement_operations
          | :vat_ue_manage

  @wire_names %{
    credentials_manage: "CredentialsManage",
    credentials_read: "CredentialsRead",
    invoice_write: "InvoiceWrite",
    invoice_read: "InvoiceRead",
    introspection: "Introspection",
    subunit_manage: "SubunitManage",
    enforcement_operations: "EnforcementOperations",
    vat_ue_manage: "VatUeManage"
  }

  @atoms Map.new(@wire_names, fn {atom, string} -> {string, atom} end)

  @doc """
  Every scope this library knows.

  ## Examples

      iex> :vat_ue_manage in EhKsef.Permissions.Scope.scopes()
      true

      iex> length(EhKsef.Permissions.Scope.scopes())
      8
  """
  @spec scopes() :: [t()]
  def scopes, do: Map.keys(@wire_names)

  @doc """
  Every scope except `:vat_ue_manage`, which person grants cannot carry.

  ## Examples

      iex> :vat_ue_manage in EhKsef.Permissions.Scope.person_scopes()
      false

      iex> length(EhKsef.Permissions.Scope.person_scopes())
      7
  """
  @spec person_scopes() :: [t()]
  def person_scopes, do: scopes() -- [:vat_ue_manage]

  @doc """
  Translates a scope atom into the string KSeF expects.

  ## Examples

      iex> EhKsef.Permissions.Scope.param(:credentials_manage)
      "CredentialsManage"
  """
  @spec param(t()) :: String.t()
  def param(scope) do
    case Map.fetch(@wire_names, scope) do
      {:ok, wire} -> wire
      :error -> raise ArgumentError, "unknown permission scope #{inspect(scope)}"
    end
  end

  @doc """
  Decodes a scope from a KSeF response.

  An unrecognised value becomes `{:unknown, string}` rather than `nil`: this is the
  field a caller branches on, so a scope added since this release must arrive as
  something they can see and log.

  ## Examples

      iex> EhKsef.Permissions.Scope.parse("InvoiceRead")
      :invoice_read

      iex> EhKsef.Permissions.Scope.parse("TimeTravel")
      {:unknown, "TimeTravel"}

      iex> EhKsef.Permissions.Scope.parse(nil)
      nil
  """
  @spec parse(String.t() | nil) :: t() | {:unknown, String.t()} | nil
  def parse(nil), do: nil
  def parse(wire) when is_binary(wire), do: Map.get(@atoms, wire) || {:unknown, wire}
end
