defmodule EhKsef.Permissions.PersonDetails do
  @moduledoc """
  Display data for a natural person named by a permission.

  KSeF returns this alongside a grant so a caller can show a name rather than a
  PESEL. It is the only place the person's own details appear — the identifier on the
  grant is just a number.

  ## This is personal data

  First name, surname, date of birth and identity-document details. Do not log a
  whole page of grants casually, and do not persist more of it than the screen needs.

  ## `:kind` says how the person proved who they are

    * `:person_by_identifier` — a Trusted Profile, or a certificate carrying a NIP or
      PESEL.
    * `:person_by_fingerprint_with_identifier` — a certificate carrying neither, for
      someone who does have a NIP or PESEL.
    * `:person_by_fingerprint_without_identifier` — a certificate carrying neither,
      for someone who has neither. This is the case where `:identifier` is `nil` and
      `:birth_date` and `:id_document` are how the person is told apart at all.

  See [Uprawnienia](https://github.com/CIRFMF/ksef-api/blob/main/uprawnienia.md).
  """

  alias EhKsef.Permissions.Identifier

  @typedoc "How the person authenticated, which decides which other fields are set."
  @type kind ::
          :person_by_identifier
          | :person_by_fingerprint_with_identifier
          | :person_by_fingerprint_without_identifier

  @typedoc "An identity document, present only for a person with no NIP or PESEL."
  @type id_document :: %{
          type: String.t() | nil,
          number: String.t() | nil,
          country: String.t() | nil
        }

  @typedoc "A natural person's display data."
  @type t :: %__MODULE__{
          kind: kind() | {:unknown, String.t()} | nil,
          first_name: String.t() | nil,
          last_name: String.t() | nil,
          identifier: Identifier.t() | nil,
          birth_date: Date.t() | nil,
          id_document: id_document() | nil
        }

  defstruct [:kind, :first_name, :last_name, :identifier, :birth_date, :id_document]

  @kinds %{
    "PersonByIdentifier" => :person_by_identifier,
    "PersonByFingerprintWithIdentifier" => :person_by_fingerprint_with_identifier,
    "PersonByFingerprintWithoutIdentifier" => :person_by_fingerprint_without_identifier
  }

  @doc """
  Decodes a `subjectPersonDetails` object.

  Returns `nil` when the field is absent, which is the common case — KSeF populates
  either this or `EhKsef.Permissions.EntityDetails`, never both.

  ## Examples

      iex> details =
      ...>   EhKsef.Permissions.PersonDetails.from_api(%{
      ...>     "subjectDetailsType" => "PersonByIdentifier",
      ...>     "firstName" => "Anna",
      ...>     "lastName" => "Kowalska",
      ...>     "personIdentifier" => %{"type" => "Pesel", "value" => "88102341294"}
      ...>   })
      iex> {details.kind, details.first_name, details.identifier.type}
      {:person_by_identifier, "Anna", :pesel}

      iex> EhKsef.Permissions.PersonDetails.from_api(nil)
      nil
  """
  @spec from_api(map() | nil) :: t() | nil
  def from_api(%{} = body) do
    %__MODULE__{
      kind: kind(body["subjectDetailsType"]),
      first_name: body["firstName"],
      last_name: body["lastName"],
      identifier: Identifier.from_api(body["personIdentifier"]),
      birth_date: EhKsef.Util.parse_date(body["birthDate"]),
      id_document: id_document(body["idDocument"])
    }
  end

  def from_api(_absent), do: nil

  @doc """
  The person's name as one string, or `nil` if KSeF gave neither part.

  ## Examples

      iex> details = %EhKsef.Permissions.PersonDetails{first_name: "Anna", last_name: "Kowalska"}
      iex> EhKsef.Permissions.PersonDetails.full_name(details)
      "Anna Kowalska"

      iex> EhKsef.Permissions.PersonDetails.full_name(%EhKsef.Permissions.PersonDetails{})
      nil
  """
  @spec full_name(t()) :: String.t() | nil
  def full_name(%__MODULE__{first_name: nil, last_name: nil}), do: nil

  def full_name(%__MODULE__{} = details),
    do: [details.first_name, details.last_name] |> Enum.reject(&is_nil/1) |> Enum.join(" ")

  @spec kind(term()) :: kind() | {:unknown, String.t()} | nil
  defp kind(nil), do: nil
  defp kind(wire) when is_binary(wire), do: Map.get(@kinds, wire) || {:unknown, wire}
  defp kind(_other), do: nil

  @spec id_document(term()) :: id_document() | nil
  defp id_document(%{} = document),
    do: %{
      type: document["type"],
      number: document["number"],
      country: document["country"]
    }

  defp id_document(_absent), do: nil
end
