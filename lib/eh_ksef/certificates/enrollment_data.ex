defmodule EhKsef.Certificates.EnrollmentData do
  @moduledoc """
  The identity KSeF will put in a certificate, as returned by
  `GET /certificates/enrollments/data`.

  These attributes are read from the certificate you *authenticated* with, and they
  are not negotiable: KSeF rejects any certificate request whose distinguished name
  differs from what it issued here. Build the CSR subject from this struct and
  nothing else — see `EhKsef.Certificates.CSR.build/2`, which does exactly that and
  gives callers no way to override it.

  Which fields are present depends on what you authenticated with:

  | Attribute | OID | Natural person | Company seal |
  | --- | --- | :---: | :---: |
  | `commonName` | 2.5.4.3 | ✔ | ✔ |
  | `countryName` | 2.5.4.6 | ✔ | ✔ |
  | `surname` | 2.5.4.4 | ✔ | — |
  | `givenName` | 2.5.4.42 | ✔ | — |
  | `serialNumber` | 2.5.4.5 | ✔ | — |
  | `organizationName` | 2.5.4.10 | — | ✔ |
  | `organizationIdentifier` | 2.5.4.97 | — | ✔ |
  | `uniqueIdentifier` | 2.5.4.45 | optional | optional |

  `givenName` may legitimately repeat, for someone with several forenames, so it is
  held as a list.

  **This endpoint requires signature-based authentication.** A session authenticated
  with a KSeF token cannot request a certificate, because there is no certificate to
  derive this data from.

  See [Certyfikaty KSeF](https://github.com/CIRFMF/ksef-api/blob/main/certyfikaty-KSeF.md#2-pobranie-danych-do-wniosku-certyfikacyjnego).
  """

  @typedoc "Subject attributes for a certificate request."
  @type t :: %__MODULE__{
          common_name: String.t(),
          country_name: String.t(),
          given_names: [String.t()],
          surname: String.t() | nil,
          serial_number: String.t() | nil,
          unique_identifier: String.t() | nil,
          organization_name: String.t() | nil,
          organization_identifier: String.t() | nil
        }

  @enforce_keys [:common_name, :country_name]
  defstruct [
    :common_name,
    :country_name,
    :surname,
    :serial_number,
    :unique_identifier,
    :organization_name,
    :organization_identifier,
    given_names: []
  ]

  @doc """
  Decodes the body of `GET /certificates/enrollments/data`.

  ## Examples

      iex> body = %{
      ...>   "commonName" => "Jan Kowalski",
      ...>   "countryName" => "PL",
      ...>   "givenName" => ["Jan", "Maria"],
      ...>   "surname" => "Kowalski",
      ...>   "serialNumber" => "PNOPL-88102341294"
      ...> }
      iex> {:ok, data} = EhKsef.Certificates.EnrollmentData.from_api(body)
      iex> {data.common_name, data.given_names}
      {"Jan Kowalski", ["Jan", "Maria"]}

  A single `givenName` is normalized to a list:

      iex> body = %{"commonName" => "Acme", "countryName" => "PL", "givenName" => "Jan"}
      iex> {:ok, data} = EhKsef.Certificates.EnrollmentData.from_api(body)
      iex> data.given_names
      ["Jan"]
  """
  @spec from_api(map()) :: {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_api(%{"commonName" => common_name, "countryName" => country} = body)
      when is_binary(common_name) and is_binary(country) do
    {:ok,
     %__MODULE__{
       common_name: common_name,
       country_name: country,
       given_names: body |> Map.get("givenName") |> List.wrap(),
       surname: body["surname"],
       serial_number: body["serialNumber"],
       unique_identifier: body["uniqueIdentifier"],
       organization_name: body["organizationName"],
       organization_identifier: body["organizationIdentifier"]
     }}
  end

  def from_api(body) do
    {:error,
     EhKsef.Error.new(
       :api,
       "the enrollment data is missing `commonName` or `countryName`",
       raw: body
     )}
  end

  @doc """
  Whether these attributes describe an organization rather than a natural person.

  ## Examples

      iex> data = %EhKsef.Certificates.EnrollmentData{
      ...>   common_name: "Acme", country_name: "PL", organization_identifier: "VATPL-5265877635"
      ...> }
      iex> EhKsef.Certificates.EnrollmentData.organization?(data)
      true

      iex> data = %EhKsef.Certificates.EnrollmentData{common_name: "Jan", country_name: "PL"}
      iex> EhKsef.Certificates.EnrollmentData.organization?(data)
      false
  """
  @spec organization?(t()) :: boolean()
  def organization?(%__MODULE__{} = data),
    do: not is_nil(data.organization_identifier) or not is_nil(data.organization_name)

  @doc """
  Returns the attributes as `{oid, value}` pairs, in the order they must appear in
  the certificate request's distinguished name.

  Absent attributes are omitted; a repeated `givenName` yields one pair each.

  ## Examples

      iex> data = %EhKsef.Certificates.EnrollmentData{
      ...>   common_name: "Jan Kowalski",
      ...>   country_name: "PL",
      ...>   given_names: ["Jan", "Maria"],
      ...>   surname: "Kowalski"
      ...> }
      iex> EhKsef.Certificates.EnrollmentData.attributes(data)
      [
        {{2, 5, 4, 6}, "PL"},
        {{2, 5, 4, 3}, "Jan Kowalski"},
        {{2, 5, 4, 4}, "Kowalski"},
        {{2, 5, 4, 42}, "Jan"},
        {{2, 5, 4, 42}, "Maria"}
      ]
  """
  @spec attributes(t()) :: [{tuple(), String.t()}]
  def attributes(%__MODULE__{} = data) do
    given = Enum.map(data.given_names, &{{2, 5, 4, 42}, &1})

    [
      {{2, 5, 4, 6}, data.country_name},
      {{2, 5, 4, 3}, data.common_name},
      {{2, 5, 4, 4}, data.surname},
      {{2, 5, 4, 5}, data.serial_number},
      {{2, 5, 4, 10}, data.organization_name},
      {{2, 5, 4, 97}, data.organization_identifier},
      {{2, 5, 4, 45}, data.unique_identifier}
    ]
    |> Enum.reject(fn {_oid, value} -> is_nil(value) end)
    |> Enum.concat(given)
    |> Enum.sort_by(fn {oid, _value} -> order(oid) end)
  end

  # Country first, then common name, then the rest — the conventional DN order.
  @spec order(tuple()) :: integer()
  defp order({2, 5, 4, 6}), do: 0
  defp order({2, 5, 4, 3}), do: 1
  defp order({2, 5, 4, 4}), do: 2
  defp order({2, 5, 4, 42}), do: 3
  defp order({2, 5, 4, 5}), do: 4
  defp order({2, 5, 4, 10}), do: 5
  defp order({2, 5, 4, 97}), do: 6
  defp order({2, 5, 4, 45}), do: 7
  defp order(_oid), do: 8
end
