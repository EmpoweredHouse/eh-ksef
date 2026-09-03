defmodule EhKsef.Sending.InvoiceStatus do
  @moduledoc """
  The outcome for one invoice submitted in a sending session, from
  `GET /sessions/{referenceNumber}/invoices` and its siblings.

  Accepting an invoice is not the same as accepting it *successfully*: KSeF
  validates asynchronously, so a document accepted by `send_invoice/5` may still be
  rejected minutes later. The KSeF number only appears once validation passes.

  See [Weryfikacja faktury](https://github.com/CIRFMF/ksef-api/blob/main/faktury/weryfikacja-faktury.md).
  """

  @typedoc """
  One invoice's processing outcome.

    * `:ksef_number` — assigned only on success.
    * `:status_code` — below 200 while processing, 200–299 accepted, 400 and above
      rejected.
    * `:errors` — validation failures, when rejected.
  """
  @type t :: %__MODULE__{
          reference_number: EhKsef.Types.reference_number(),
          ksef_number: EhKsef.Types.ksef_number() | nil,
          invoice_number: String.t() | nil,
          status_code: integer() | nil,
          status_description: String.t() | nil,
          errors: [String.t()],
          invoice_hash: String.t() | nil,
          acquisition_date: DateTime.t() | nil
        }

  @enforce_keys [:reference_number]
  defstruct [
    :reference_number,
    :ksef_number,
    :invoice_number,
    :status_code,
    :status_description,
    :invoice_hash,
    :acquisition_date,
    errors: []
  ]

  @doc """
  Decodes one invoice entry from a session response.

  ## Examples

      iex> body = %{
      ...>   "referenceNumber" => "20260901-EI-ABC",
      ...>   "ksefNumber" => "5265877635-20260901-01ABCDEF1234-7A",
      ...>   "invoiceNumber" => "FV/2026/09/001",
      ...>   "status" => %{"code" => 200, "description" => "Faktura przyjęta"}
      ...> }
      iex> {:ok, status} = EhKsef.Sending.InvoiceStatus.from_api(body)
      iex> {status.ksef_number, EhKsef.Sending.InvoiceStatus.accepted?(status)}
      {"5265877635-20260901-01ABCDEF1234-7A", true}
  """
  @spec from_api(map()) :: {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_api(%{"referenceNumber" => reference_number} = body)
      when is_binary(reference_number) do
    status = Map.get(body, "status") || %{}

    {:ok,
     %__MODULE__{
       reference_number: reference_number,
       ksef_number: body["ksefNumber"],
       invoice_number: body["invoiceNumber"],
       status_code: status["code"],
       status_description: status["description"],
       errors: status |> Map.get("details", []) |> List.wrap() |> Enum.map(&to_string/1),
       invoice_hash: body["invoiceHash"],
       acquisition_date: EhKsef.Util.parse_datetime(body["acquisitionDate"])
     }}
  end

  def from_api(body),
    do:
      {:error,
       EhKsef.Error.new(:api, "a session invoice entry has no `referenceNumber`", raw: body)}

  @doc """
  Whether KSeF accepted the invoice and assigned it a number.

  ## Examples

      iex> EhKsef.Sending.InvoiceStatus.accepted?(
      ...>   %EhKsef.Sending.InvoiceStatus{reference_number: "r", status_code: 200}
      ...> )
      true
  """
  @spec accepted?(t()) :: boolean()
  def accepted?(%__MODULE__{status_code: code}) when is_integer(code), do: code in 200..299
  def accepted?(%__MODULE__{}), do: false

  @doc """
  Whether KSeF rejected the invoice.

  ## Examples

      iex> EhKsef.Sending.InvoiceStatus.rejected?(
      ...>   %EhKsef.Sending.InvoiceStatus{reference_number: "r", status_code: 440}
      ...> )
      true
  """
  @spec rejected?(t()) :: boolean()
  def rejected?(%__MODULE__{status_code: code}) when is_integer(code), do: code >= 400
  def rejected?(%__MODULE__{}), do: false

  @doc """
  Whether KSeF is still validating the invoice.

  ## Examples

      iex> EhKsef.Sending.InvoiceStatus.pending?(
      ...>   %EhKsef.Sending.InvoiceStatus{reference_number: "r", status_code: 150}
      ...> )
      true
  """
  @spec pending?(t()) :: boolean()
  def pending?(%__MODULE__{status_code: code}) when is_integer(code), do: code < 200
  def pending?(%__MODULE__{status_code: nil}), do: true
  # `from_api/1` does not check the type of `status.code`, so a non-integer must not
  # raise here when `accepted?/1` and `rejected?/1` merely answer `false`.
  def pending?(%__MODULE__{}), do: false
end
