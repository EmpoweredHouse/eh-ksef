defmodule EhKsef.Permissions.Identifier do
  @moduledoc """
  Who a permission names — the taxpayer, person or system on one side of a grant.

  KSeF's specification declares twenty-two separate identifier-type enums across the
  permissions endpoints, but they resolve to only eight distinct values, and several
  are byte-identical under different names. This module is the single vocabulary; the
  subset each field accepts is enforced where that field is declared, by the query
  module that owns it.

  | Constructor | KSeF type | Identifies |
  | --- | --- | --- |
  | `nip/1` | `Nip` | A Polish taxpayer, by 10-digit NIP |
  | `internal_id/1` | `InternalId` | A subordinate unit, `NIP-NNNNN` |
  | `nip_vat_ue/1` | `NipVatUe` | An EU entity |
  | `peppol_id/1` | `PeppolId` | A Peppol service provider |
  | `pesel/1` | `Pesel` | A natural person, by 11-digit PESEL |
  | `fingerprint/1` | `Fingerprint` | A certificate, by its fingerprint |
  | `all_partners/0` | `AllPartners` | *Every* client — a general indirect grant |
  | `system/0` | `System` | KSeF itself, as the author of a grant |

  ## The two that carry no value

  `all_partners/0` and `system/0` are a type with no value, and that is not the same
  as no identifier at all. A grant whose target is `all_partners/0` covers every
  client an accounting bureau serves; a grant with no target covers none of them by
  delegation. Both constructors take no argument, so neither can be produced by
  passing `nil` to the others — `nip/1` and its siblings require a binary.

      iex> EhKsef.Permissions.Identifier.all_partners()
      %EhKsef.Permissions.Identifier{type: :all_partners, value: nil}

  On the wire the difference is just as explicit: an absent identifier omits its key
  entirely, while `all_partners/0` sends `%{"type" => "AllPartners"}` with no
  `"value"` key at all.

  ## Not `EhKsef.Context`

  `EhKsef.Context` is the *authentication* context and guarantees a value. A PESEL, a
  certificate fingerprint and `System` are never that, so the two stay separate. Use
  `from_context/1` where you already hold one.

  See [Uprawnienia](https://github.com/CIRFMF/ksef-api/blob/main/uprawnienia.md).
  """

  @typedoc """
  An identifier type.

  `{:unknown, String.t()}` is what an identifier type KSeF has added since this
  release decodes to. It never comes back from a constructor, and `to_params/1`
  refuses it — it exists so a new value arrives as data rather than as a silent
  `nil`.
  """
  @type type ::
          :nip
          | :internal_id
          | :nip_vat_ue
          | :peppol_id
          | :pesel
          | :fingerprint
          | :all_partners
          | :system

  @typedoc "One side of a permission grant."
  @type t :: %__MODULE__{type: type() | {:unknown, String.t()}, value: String.t() | nil}

  @enforce_keys [:type]
  defstruct [:type, :value]

  @wire_names %{
    nip: "Nip",
    internal_id: "InternalId",
    nip_vat_ue: "NipVatUe",
    peppol_id: "PeppolId",
    pesel: "Pesel",
    fingerprint: "Fingerprint",
    all_partners: "AllPartners",
    system: "System"
  }

  @atoms Map.new(@wire_names, fn {atom, string} -> {string, atom} end)

  @valueless [:all_partners, :system]

  @doc """
  A Polish taxpayer, by NIP.

  ## Examples

      iex> EhKsef.Permissions.Identifier.nip("5265877635")
      %EhKsef.Permissions.Identifier{type: :nip, value: "5265877635"}
  """
  @spec nip(EhKsef.Types.nip()) :: t()
  def nip(value) when is_binary(value), do: %__MODULE__{type: :nip, value: value}

  @doc """
  A subordinate unit, by internal identifier (`NIP-NNNNN`).

  ## Examples

      iex> EhKsef.Permissions.Identifier.internal_id("5265877635-00001")
      %EhKsef.Permissions.Identifier{type: :internal_id, value: "5265877635-00001"}
  """
  @spec internal_id(String.t()) :: t()
  def internal_id(value) when is_binary(value),
    do: %__MODULE__{type: :internal_id, value: value}

  @doc """
  An EU entity, by composite NIP and EU VAT identifier.

  ## Examples

      iex> EhKsef.Permissions.Identifier.nip_vat_ue("5265877635-DE123456789")
      %EhKsef.Permissions.Identifier{type: :nip_vat_ue, value: "5265877635-DE123456789"}
  """
  @spec nip_vat_ue(String.t()) :: t()
  def nip_vat_ue(value) when is_binary(value),
    do: %__MODULE__{type: :nip_vat_ue, value: value}

  @doc """
  A Peppol service provider.

  ## Examples

      iex> EhKsef.Permissions.Identifier.peppol_id("PPL0000001")
      %EhKsef.Permissions.Identifier{type: :peppol_id, value: "PPL0000001"}
  """
  @spec peppol_id(String.t()) :: t()
  def peppol_id(value) when is_binary(value), do: %__MODULE__{type: :peppol_id, value: value}

  @doc """
  A natural person, by PESEL.

  ## Examples

      iex> EhKsef.Permissions.Identifier.pesel("88102341294")
      %EhKsef.Permissions.Identifier{type: :pesel, value: "88102341294"}
  """
  @spec pesel(String.t()) :: t()
  def pesel(value) when is_binary(value), do: %__MODULE__{type: :pesel, value: value}

  @doc """
  A certificate, by its fingerprint.

  This is how KSeF names someone whose certificate carries neither a NIP nor a PESEL.

  ## Examples

      iex> EhKsef.Permissions.Identifier.fingerprint("A1B2C3")
      %EhKsef.Permissions.Identifier{type: :fingerprint, value: "A1B2C3"}
  """
  @spec fingerprint(String.t()) :: t()
  def fingerprint(value) when is_binary(value),
    do: %__MODULE__{type: :fingerprint, value: value}

  @doc """
  Every client, as the target of a general indirect grant.

  Takes no argument: the type *is* the whole identifier. See the module documentation
  for why this is not the same as omitting the identifier.

  ## Examples

      iex> EhKsef.Permissions.Identifier.all_partners()
      %EhKsef.Permissions.Identifier{type: :all_partners, value: nil}
  """
  @spec all_partners() :: t()
  def all_partners, do: %__MODULE__{type: :all_partners}

  @doc """
  KSeF itself, as the author of a grant it created rather than a person did.

  Appears on `EhKsef.Permissions.PersonGrant.author`; it is never something you send.

  ## Examples

      iex> EhKsef.Permissions.Identifier.system()
      %EhKsef.Permissions.Identifier{type: :system, value: nil}
  """
  @spec system() :: t()
  def system, do: %__MODULE__{type: :system}

  @doc """
  Converts an authentication context into a permission identifier.

  Every `EhKsef.Context` type is also an identifier type, so this never fails.

  ## Examples

      iex> EhKsef.Permissions.Identifier.from_context(EhKsef.Context.nip("5265877635"))
      %EhKsef.Permissions.Identifier{type: :nip, value: "5265877635"}
  """
  @spec from_context(EhKsef.Context.t()) :: t()
  def from_context(%EhKsef.Context{type: type, value: value}),
    do: %__MODULE__{type: type, value: value}

  @doc """
  Whether this identifier is one of the two that carry no value.

  ## Examples

      iex> EhKsef.Permissions.Identifier.valueless?(EhKsef.Permissions.Identifier.all_partners())
      true

      iex> EhKsef.Permissions.Identifier.valueless?(EhKsef.Permissions.Identifier.nip("5265877635"))
      false
  """
  @spec valueless?(t()) :: boolean()
  def valueless?(%__MODULE__{type: type}), do: type in @valueless

  @doc """
  Every identifier type this library knows.

  ## Examples

      iex> :all_partners in EhKsef.Permissions.Identifier.types()
      true

      iex> length(EhKsef.Permissions.Identifier.types())
      8
  """
  @spec types() :: [type()]
  def types, do: Map.keys(@wire_names)

  @doc """
  Checks an identifier against the types one field accepts.

  KSeF accepts a different subset at almost every field — a PESEL names an authorized
  person but never a context — and rejects the rest with an opaque code 21405. This
  turns that into a readable failure before the request is built. `field` only shapes
  the message.

  ## Examples

      iex> alias EhKsef.Permissions.Identifier
      iex> Identifier.validate(Identifier.nip("5265877635"), [:nip, :internal_id], :context)
      :ok

      iex> alias EhKsef.Permissions.Identifier
      iex> {:error, error} = Identifier.validate(Identifier.pesel("88102341294"), [:nip], :context)
      iex> error.message
      "context accepts :nip, got :pesel"
  """
  @spec validate(t(), [type()], atom()) :: :ok | {:error, EhKsef.Error.t()}
  def validate(%__MODULE__{type: type}, allowed, field) when is_list(allowed) do
    if type in allowed do
      :ok
    else
      {:error,
       EhKsef.Error.new(
         :validation,
         "#{field} accepts #{Enum.map_join(allowed, ", ", &inspect/1)}, got #{inspect(type)}"
       )}
    end
  end

  @doc """
  Renders an identifier as the object KSeF expects.

  A valueless identifier renders without a `"value"` key rather than with a null one —
  KSeF rejects the latter.

  Raises on an `{:unknown, _}` type, which can only come from a decoded response;
  every query module validates before reaching here.

  ## Examples

      iex> EhKsef.Permissions.Identifier.to_params(EhKsef.Permissions.Identifier.nip("5265877635"))
      %{"type" => "Nip", "value" => "5265877635"}

      iex> EhKsef.Permissions.Identifier.to_params(EhKsef.Permissions.Identifier.all_partners())
      %{"type" => "AllPartners"}
  """
  @spec to_params(t()) :: map()
  def to_params(%__MODULE__{type: type} = identifier) do
    wire = Map.fetch!(@wire_names, type)

    if valueless?(identifier) do
      %{"type" => wire}
    else
      %{"type" => wire, "value" => identifier.value}
    end
  end

  @doc """
  Decodes an identifier object from a KSeF response.

  Returns `nil` for an absent or shapeless identifier — whether a field may be absent
  is the surrounding grant's business, not this function's. An unrecognised type
  decodes to `{:unknown, string}` so a value KSeF added since this release arrives as
  data rather than as a hole.

  ## Examples

      iex> EhKsef.Permissions.Identifier.from_api(%{"type" => "Nip", "value" => "5265877635"})
      %EhKsef.Permissions.Identifier{type: :nip, value: "5265877635"}

      iex> EhKsef.Permissions.Identifier.from_api(%{"type" => "AllPartners"})
      %EhKsef.Permissions.Identifier{type: :all_partners, value: nil}

      iex> EhKsef.Permissions.Identifier.from_api(%{"type" => "Martian", "value" => "x"})
      %EhKsef.Permissions.Identifier{type: {:unknown, "Martian"}, value: "x"}

      iex> EhKsef.Permissions.Identifier.from_api(nil)
      nil
  """
  @spec from_api(map() | nil) :: t() | nil
  def from_api(%{"type" => wire} = body) when is_binary(wire) do
    %__MODULE__{type: Map.get(@atoms, wire) || {:unknown, wire}, value: body["value"]}
  end

  def from_api(_absent), do: nil
end
