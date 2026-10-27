defmodule EhKsef.Certificates.Certificate do
  @moduledoc """
  A KSeF certificate — either its metadata, from `POST /certificates/query`, or the
  certificate itself, from `POST /certificates/retrieve`.

  ## What a KSeF certificate is

  It carries the **identity** of the subject that requested it (usually a PESEL or
  NIP, sometimes a certificate fingerprint) and nothing else. It conveys **no KSeF
  permissions** and is **not bound to any context**: permissions live in KSeF's own
  model and are checked at authentication time. So a certificate is a credential,
  not an authorization, and the same certificate works for every context its subject
  is entitled to act in.

  ## Types

  A certificate has exactly one type, fixed at issue:

  | Type | Purpose | `keyUsage` |
  | --- | --- | --- |
  | `:authentication` | Authenticating to KSeF | Digital Signature |
  | `:offline` | Signing offline-issued invoices' QR codes | Non-Repudiation |

  An `:offline` certificate **cannot authenticate**, and an `:authentication`
  certificate cannot sign offline QR codes. There is no combined type.

  See [Certyfikaty KSeF](https://github.com/CIRFMF/ksef-api/blob/main/certyfikaty-KSeF.md).
  """

  @typedoc """
  How the certificate's subject is identified: `:nip`, `:pesel` or `:fingerprint`, or
  `{:unknown, word}` for a kind this release does not know.
  """
  @type subject_identifier :: %{
          type: :nip | :pesel | :fingerprint | {:unknown, String.t()} | nil,
          value: String.t()
        }

  @typedoc """
  A certificate's metadata, and its DER when retrieved.

    * `:der` — the certificate itself, present only from `retrieve/3`.
    * `:status` — `:active`, `:blocked`, `:revoked` or `:expired`, or `{:unknown, word}`
      for a state this release does not know. Only `:active` means usable: a caller
      deciding whether a certificate still works must not read an unknown state as an
      absent one, and `nil` means only that KSeF sent none.
    * `:type` — `:authentication` or `:offline`, or `{:unknown, word}` likewise.
  """
  @type t :: %__MODULE__{
          serial_number: EhKsef.Types.certificate_serial(),
          name: String.t() | nil,
          type: EhKsef.Types.certificate_type() | {:unknown, String.t()} | nil,
          status: EhKsef.Types.certificate_status() | {:unknown, String.t()} | nil,
          common_name: String.t() | nil,
          subject_identifier: subject_identifier() | nil,
          valid_from: DateTime.t() | nil,
          valid_to: DateTime.t() | nil,
          last_use_date: DateTime.t() | nil,
          request_date: DateTime.t() | nil,
          der: binary() | nil
        }

  @enforce_keys [:serial_number]
  defstruct [
    :serial_number,
    :name,
    :type,
    :status,
    :common_name,
    :subject_identifier,
    :valid_from,
    :valid_to,
    :last_use_date,
    :request_date,
    :der
  ]

  @types %{"Authentication" => :authentication, "Offline" => :offline}

  @statuses %{
    "Active" => :active,
    "Blocked" => :blocked,
    "Revoked" => :revoked,
    "Expired" => :expired
  }

  @identifier_types %{"Nip" => :nip, "Pesel" => :pesel, "Fingerprint" => :fingerprint}

  @doc """
  Decodes one entry from `POST /certificates/query`.

  ## Examples

      iex> body = %{
      ...>   "certificateSerialNumber" => "01ABCDEF",
      ...>   "name" => "Integration",
      ...>   "type" => "Authentication",
      ...>   "status" => "Active",
      ...>   "commonName" => "Jan Kowalski",
      ...>   "subjectIdentifier" => %{"type" => "Pesel", "value" => "88102341294"},
      ...>   "validFrom" => "2026-09-01T10:00:00+00:00",
      ...>   "validTo" => "2028-09-01T10:00:00+00:00",
      ...>   "requestDate" => "2026-09-01T09:00:00+00:00"
      ...> }
      iex> {:ok, certificate} = EhKsef.Certificates.Certificate.from_metadata(body)
      iex> {certificate.type, certificate.status, certificate.subject_identifier.type}
      {:authentication, :active, :pesel}
  """
  @spec from_metadata(map()) :: {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_metadata(%{"certificateSerialNumber" => serial} = body) when is_binary(serial) do
    {:ok,
     %__MODULE__{
       serial_number: serial,
       name: body["name"],
       type: word(@types, body["type"]),
       status: word(@statuses, body["status"]),
       common_name: body["commonName"],
       subject_identifier: subject_identifier(body["subjectIdentifier"]),
       valid_from: EhKsef.Util.parse_datetime(body["validFrom"]),
       valid_to: EhKsef.Util.parse_datetime(body["validTo"]),
       last_use_date: EhKsef.Util.parse_datetime(body["lastUseDate"]),
       request_date: EhKsef.Util.parse_datetime(body["requestDate"])
     }}
  end

  def from_metadata(body),
    do:
      {:error,
       EhKsef.Error.new(:api, "a certificate entry has no `certificateSerialNumber`", raw: body)}

  @doc """
  Decodes one entry from `POST /certificates/retrieve`.

  The `certificate` field is DER encoded in Base64, without PEM armour.

  ## Examples

      iex> der = X509.PrivateKey.new_ec(:secp256r1)
      ...>       |> X509.Certificate.self_signed("/C=PL/CN=Test")
      ...>       |> X509.Certificate.to_der()
      iex> body = %{
      ...>   "certificate" => Base.encode64(der),
      ...>   "certificateName" => "Integration",
      ...>   "certificateSerialNumber" => "01ABCDEF",
      ...>   "certificateType" => "Authentication"
      ...> }
      iex> {:ok, certificate} = EhKsef.Certificates.Certificate.from_retrieval(body)
      iex> {certificate.der == der, certificate.name, certificate.type}
      {true, "Integration", :authentication}
  """
  @spec from_retrieval(map()) :: {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_retrieval(%{"certificateSerialNumber" => serial, "certificate" => encoded} = body)
      when is_binary(serial) and is_binary(encoded) do
    case Base.decode64(encoded) do
      {:ok, der} -> {:ok, struct!(retrieved(serial, body), der: der)}
      :error -> {:error, EhKsef.Error.new(:api, "certificate #{serial} is not valid Base64")}
    end
  end

  # A metadata-only entry: KSeF listed the certificate but returned no bytes for it.
  def from_retrieval(%{"certificateSerialNumber" => serial} = body) when is_binary(serial),
    do: {:ok, retrieved(serial, body)}

  def from_retrieval(body),
    do:
      {:error,
       EhKsef.Error.new(:api, "a retrieved certificate has no `certificateSerialNumber`",
         raw: body
       )}

  @doc """
  Parses the certificate's DER into an `X509.Certificate`.

  ## Examples

      iex> der = X509.PrivateKey.new_ec(:secp256r1)
      ...>       |> X509.Certificate.self_signed("/C=PL/CN=Test")
      ...>       |> X509.Certificate.to_der()
      iex> certificate = %EhKsef.Certificates.Certificate{serial_number: "01AB", der: der}
      iex> {:ok, decoded} = EhKsef.Certificates.Certificate.decode(certificate)
      iex> decoded |> X509.Certificate.subject() |> EhKsef.X509.DN.to_rfc4514()
      "CN=Test,C=PL"

      iex> {:error, error} = EhKsef.Certificates.Certificate.decode(
      ...>   %EhKsef.Certificates.Certificate{serial_number: "01AB"}
      ...> )
      iex> error.kind
      :validation
  """
  @spec decode(t()) :: {:ok, term()} | {:error, EhKsef.Error.t()}
  def decode(%__MODULE__{der: nil}),
    do:
      {:error,
       EhKsef.Error.new(
         :validation,
         "this certificate carries only metadata; fetch it with EhKsef.Certificates.retrieve/3"
       )}

  def decode(%__MODULE__{der: der}) do
    case X509.Certificate.from_der(der) do
      {:ok, certificate} ->
        {:ok, certificate}

      {:error, reason} ->
        {:error, EhKsef.Error.new(:validation, "invalid certificate: #{inspect(reason)}")}
    end
  end

  @doc """
  Returns the certificate as a PEM string, for writing to disk.

  ## Examples

      iex> der = X509.PrivateKey.new_ec(:secp256r1)
      ...>       |> X509.Certificate.self_signed("/C=PL/CN=Test")
      ...>       |> X509.Certificate.to_der()
      iex> {:ok, pem} = EhKsef.Certificates.Certificate.to_pem(
      ...>   %EhKsef.Certificates.Certificate{serial_number: "01AB", der: der}
      ...> )
      iex> String.starts_with?(pem, "-----BEGIN CERTIFICATE-----")
      true
  """
  @spec to_pem(t()) :: {:ok, String.t()} | {:error, EhKsef.Error.t()}
  def to_pem(%__MODULE__{} = certificate) do
    with {:ok, decoded} <- decode(certificate), do: {:ok, X509.Certificate.to_pem(decoded)}
  end

  # `POST /certificates/retrieve` names its fields differently from
  # `POST /certificates/query` — `certificateName`/`certificateType` rather than
  # `name`/`type` — and dropping them left every retrieved certificate untyped.
  @spec retrieved(EhKsef.Types.certificate_serial(), map()) :: t()
  defp retrieved(serial, body) do
    %__MODULE__{
      serial_number: serial,
      name: body["certificateName"],
      type: word(@types, body["certificateType"])
    }
  end

  @spec subject_identifier(term()) :: subject_identifier() | nil
  defp subject_identifier(%{"type" => type, "value" => value}),
    do: %{type: word(@identifier_types, type), value: value}

  defp subject_identifier(_value), do: nil

  # A word KSeF adds arrives as `{:unknown, word}` rather than `nil`: a status dropped to
  # `nil` reads as "no status", which a caller checking for `:blocked` or `:revoked` takes
  # for a usable certificate.
  @spec word(%{String.t() => atom()}, term()) :: atom() | {:unknown, String.t()} | nil
  defp word(known, word) when is_binary(word), do: Map.get(known, word, {:unknown, word})
  defp word(_known, _word), do: nil

  @doc """
  Maps a certificate type atom to the string KSeF uses.

  ## Examples

      iex> EhKsef.Certificates.Certificate.type_param(:authentication)
      "Authentication"
  """
  @spec type_param(EhKsef.Types.certificate_type()) :: String.t()
  def type_param(:authentication), do: "Authentication"
  def type_param(:offline), do: "Offline"

  @doc """
  Maps a status atom to the string KSeF uses.

  ## Examples

      iex> EhKsef.Certificates.Certificate.status_param(:revoked)
      "Revoked"
  """
  @spec status_param(EhKsef.Types.certificate_status()) :: String.t()
  def status_param(status) do
    @statuses
    |> Enum.find(fn {_string, atom} -> atom == status end)
    |> elem(0)
  end
end
