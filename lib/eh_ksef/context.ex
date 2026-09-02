defmodule EhKsef.Context do
  @moduledoc """
  The entity an operation is performed on behalf of.

  KSeF separates *who is authenticating* from *whose invoices they are working
  with*. The authenticating subject comes from the signing certificate or the KSeF
  token; the **context** is this — the taxpayer whose books you are touching.

  An accountant with a personal qualified certificate authenticates as themselves
  but works in the context of each client's NIP, and KSeF checks they hold a
  permission linking the two.

  ## Context types

  | Constructor | KSeF type | Identifies |
  | --- | --- | --- |
  | `nip/1` | `Nip` | A Polish taxpayer, by 10-digit NIP |
  | `internal_id/1` | `InternalId` | A subordinate unit, `NIP-NNNNN` |
  | `nip_vat_ue/1` | `NipVatUe` | An EU entity, `NIP-<EU VAT number>` |
  | `peppol_id/1` | `PeppolId` | A Peppol service provider, `PXXNNNNNN` |

  A context is not the only thing a permission names. The permissions endpoints also
  identify people by PESEL, certificates by fingerprint, and KSeF itself as an author —
  none of which is ever a context. Those use `EhKsef.Permissions.Identifier`, which
  `EhKsef.Permissions.Identifier.from_context/1` builds from one of these.

  See [Uwierzytelnianie](https://github.com/CIRFMF/ksef-api/blob/main/uwierzytelnianie.md).
  """

  @typedoc "The entity an operation acts on behalf of."
  @type t :: %__MODULE__{type: EhKsef.Types.context_type(), value: String.t()}

  @enforce_keys [:type, :value]
  defstruct [:type, :value]

  @element_names %{
    nip: "Nip",
    internal_id: "InternalId",
    nip_vat_ue: "NipVatUe",
    peppol_id: "PeppolId"
  }

  @doc """
  A context identified by a Polish NIP.

  Validated against the schema's pattern — ten digits, not all zeros in the
  leading positions — but *not* against the NIP checksum; KSeF does that.

  ## Examples

      iex> EhKsef.Context.nip("5265877635")
      %EhKsef.Context{type: :nip, value: "5265877635"}
  """
  @spec nip(EhKsef.Types.nip()) :: t()
  def nip(value) when is_binary(value), do: %__MODULE__{type: :nip, value: value}

  @doc """
  A context identified by the internal identifier of a subordinate unit.

  The format is a 10-digit NIP, a hyphen, and five digits.

  ## Examples

      iex> EhKsef.Context.internal_id("5265877635-00001")
      %EhKsef.Context{type: :internal_id, value: "5265877635-00001"}
  """
  @spec internal_id(String.t()) :: t()
  def internal_id(value) when is_binary(value),
    do: %__MODULE__{type: :internal_id, value: value}

  @doc """
  A composite context for an EU entity: a NIP and an EU VAT number.

  ## Examples

      iex> EhKsef.Context.nip_vat_ue("5265877635-DE123456789")
      %EhKsef.Context{type: :nip_vat_ue, value: "5265877635-DE123456789"}
  """
  @spec nip_vat_ue(String.t()) :: t()
  def nip_vat_ue(value) when is_binary(value),
    do: %__MODULE__{type: :nip_vat_ue, value: value}

  @doc """
  A context identified by a Peppol service provider identifier.

  ## Examples

      iex> EhKsef.Context.peppol_id("PPL000001")
      %EhKsef.Context{type: :peppol_id, value: "PPL000001"}
  """
  @spec peppol_id(String.t()) :: t()
  def peppol_id(value) when is_binary(value), do: %__MODULE__{type: :peppol_id, value: value}

  @doc """
  The XML element name for this context inside `ContextIdentifier`.

  ## Examples

      iex> EhKsef.Context.element_name(EhKsef.Context.nip("5265877635"))
      "Nip"

      iex> EhKsef.Context.element_name(EhKsef.Context.nip_vat_ue("5265877635-DE123456789"))
      "NipVatUe"
  """
  @spec element_name(t()) :: String.t()
  def element_name(%__MODULE__{type: type}), do: Map.fetch!(@element_names, type)

  @doc """
  The JSON representation KSeF expects in `contextIdentifier`.

  ## Examples

      iex> EhKsef.Context.to_params(EhKsef.Context.nip("5265877635"))
      %{"type" => "Nip", "value" => "5265877635"}
  """
  @spec to_params(t()) :: map()
  def to_params(%__MODULE__{value: value} = context),
    do: %{"type" => element_name(context), "value" => value}
end
