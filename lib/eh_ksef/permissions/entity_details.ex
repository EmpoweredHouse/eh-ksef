defmodule EhKsef.Permissions.EntityDetails do
  @moduledoc """
  Display data for an organisation named by a permission.

  `:full_name` is the field an accounting bureau's client list is built from: the
  identifier on a grant is a NIP, and this is the only place the company's name
  appears.

  KSeF populates either this or `EhKsef.Permissions.PersonDetails`, never both, and
  which one it is tells you whether the subject is a company or a person.

  See [Uprawnienia](https://github.com/CIRFMF/ksef-api/blob/main/uprawnienia.md).
  """

  @typedoc """
  How the entity is identified.

    * `:entity_by_identifier` — by NIP.
    * `:entity_by_fingerprint` — by the fingerprint of a qualified seal. `:address`
      is populated only in this case.
  """
  @type kind :: :entity_by_identifier | :entity_by_fingerprint

  @typedoc "An organisation's display data."
  @type t :: %__MODULE__{
          kind: kind() | {:unknown, String.t()} | nil,
          full_name: String.t() | nil,
          address: String.t() | nil
        }

  defstruct [:kind, :full_name, :address]

  @kinds %{
    "EntityByIdentifier" => :entity_by_identifier,
    "EntityByFingerprint" => :entity_by_fingerprint
  }

  @doc """
  Decodes a `subjectEntityDetails` object.

  Returns `nil` when the field is absent.

  ## Examples

      iex> details =
      ...>   EhKsef.Permissions.EntityDetails.from_api(%{
      ...>     "subjectDetailsType" => "EntityByIdentifier",
      ...>     "fullName" => "Acme sp. z o.o."
      ...>   })
      iex> {details.kind, details.full_name}
      {:entity_by_identifier, "Acme sp. z o.o."}

      iex> EhKsef.Permissions.EntityDetails.from_api(nil)
      nil
  """
  @spec from_api(map() | nil) :: t() | nil
  def from_api(%{} = body) do
    %__MODULE__{
      kind: kind(body["subjectDetailsType"]),
      full_name: body["fullName"],
      address: body["address"]
    }
  end

  def from_api(_absent), do: nil

  @spec kind(term()) :: kind() | {:unknown, String.t()} | nil
  defp kind(nil), do: nil
  defp kind(wire) when is_binary(wire), do: Map.get(@kinds, wire) || {:unknown, wire}
  defp kind(_other), do: nil
end
