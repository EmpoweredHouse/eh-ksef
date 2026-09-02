defmodule EhKsef.Certificates.Enrollment do
  @moduledoc """
  The state of a certificate request, from `POST /certificates/enrollments` and
  `GET /certificates/enrollments/{referenceNumber}`.

  Enrolment is asynchronous: submitting a CSR returns a reference number, and the
  certificate's serial number appears only once KSeF has issued it. Status is
  available for seven days.

  As elsewhere in KSeF, **failure is reported in the body**: the request answers
  HTTP 200 with a `status.code` of 400 or above. `EhKsef.Certificates.status/3`
  interprets that rather than handing back a misleading success.

  See [Certyfikaty KSeF](https://github.com/CIRFMF/ksef-api/blob/main/certyfikaty-KSeF.md).
  """

  @typedoc """
  A certificate request in flight, or finished.

    * `:certificate_serial_number` — present once issued; this is what
      `EhKsef.Certificates.retrieve/3` takes.
    * `:status_code` / `:status_description` — KSeF's own progress reporting.
  """
  @type t :: %__MODULE__{
          reference_number: EhKsef.Types.reference_number(),
          request_date: DateTime.t() | nil,
          certificate_serial_number: EhKsef.Types.certificate_serial() | nil,
          status_code: integer() | nil,
          status_description: String.t() | nil
        }

  @enforce_keys [:reference_number]
  defstruct [
    :reference_number,
    :request_date,
    :certificate_serial_number,
    :status_code,
    :status_description
  ]

  @doc """
  Decodes the body of `POST /certificates/enrollments`.

  ## Examples

      iex> body = %{"referenceNumber" => "20260901-CE-ABC", "timestamp" => "2026-09-01T10:00:00+00:00"}
      iex> {:ok, enrollment} = EhKsef.Certificates.Enrollment.from_submission(body)
      iex> {enrollment.reference_number, enrollment.request_date}
      {"20260901-CE-ABC", ~U[2026-09-01 10:00:00Z]}
  """
  @spec from_submission(map()) :: {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_submission(%{"referenceNumber" => reference_number} = body)
      when is_binary(reference_number) do
    {:ok,
     %__MODULE__{
       reference_number: reference_number,
       request_date: EhKsef.Util.parse_datetime(body["timestamp"])
     }}
  end

  def from_submission(body),
    do:
      {:error,
       EhKsef.Error.new(:api, "the enrollment response has no `referenceNumber`", raw: body)}

  @doc """
  Decodes the body of `GET /certificates/enrollments/{referenceNumber}`.

  ## Examples

      iex> body = %{
      ...>   "requestDate" => "2026-09-01T10:00:00+00:00",
      ...>   "status" => %{"code" => 200, "description" => "Wystawiony"},
      ...>   "certificateSerialNumber" => "01ABCDEF"
      ...> }
      iex> {:ok, enrollment} = EhKsef.Certificates.Enrollment.from_status(body, "20260901-CE-ABC")
      iex> {enrollment.certificate_serial_number, enrollment.status_code}
      {"01ABCDEF", 200}
  """
  @spec from_status(map(), EhKsef.Types.reference_number()) ::
          {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_status(%{} = body, reference_number) do
    status = Map.get(body, "status") || %{}

    {:ok,
     %__MODULE__{
       reference_number: reference_number,
       request_date: EhKsef.Util.parse_datetime(body["requestDate"]),
       certificate_serial_number: body["certificateSerialNumber"],
       status_code: status["code"],
       status_description: status["description"]
     }}
  end

  @doc """
  Whether KSeF has finished issuing the certificate.

  ## Examples

      iex> EhKsef.Certificates.Enrollment.issued?(%EhKsef.Certificates.Enrollment{
      ...>   reference_number: "r", status_code: 200, certificate_serial_number: "01AB"
      ...> })
      true

      iex> EhKsef.Certificates.Enrollment.issued?(%EhKsef.Certificates.Enrollment{
      ...>   reference_number: "r", status_code: 100
      ...> })
      false
  """
  @spec issued?(t()) :: boolean()
  def issued?(%__MODULE__{status_code: code, certificate_serial_number: serial})
      when is_integer(code),
      do: code in 200..299 and is_binary(serial)

  def issued?(%__MODULE__{}), do: false

  @doc """
  Whether KSeF rejected the request.

  ## Examples

      iex> EhKsef.Certificates.Enrollment.failed?(%EhKsef.Certificates.Enrollment{
      ...>   reference_number: "r", status_code: 415
      ...> })
      true
  """
  @spec failed?(t()) :: boolean()
  def failed?(%__MODULE__{status_code: code}) when is_integer(code), do: code >= 400
  def failed?(%__MODULE__{}), do: false
end
