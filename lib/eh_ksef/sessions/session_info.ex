defmodule EhKsef.Sessions.SessionInfo do
  @moduledoc """
  The state of a sending session, from `GET /sessions/{referenceNumber}`.

  Covers both interactive and batch sessions. Invoice processing is asynchronous:
  a session accepts documents immediately and validates them afterwards, so the
  counts here are how you learn what actually succeeded.

  See [Sesja: sprawdzenie stanu i pobranie UPO](https://github.com/CIRFMF/ksef-api/blob/main/faktury/sesje/sesja-sprawdzenie-stanu-i-pobranie-upo.md).
  """

  @typedoc """
  A sending session.

    * `:successful_invoice_count` / `:failed_invoice_count` — how validation went.
      A closed session with failures still produces a UPO, covering only the
      invoices that passed.
    * `:upo_reference_numbers` — the collective UPO(s) for the session, available
      once it is closed and processing has finished.
  """
  @type t :: %__MODULE__{
          reference_number: EhKsef.Types.reference_number(),
          status_code: integer() | nil,
          status_description: String.t() | nil,
          valid_until: DateTime.t() | nil,
          invoice_count: integer() | nil,
          successful_invoice_count: integer() | nil,
          failed_invoice_count: integer() | nil,
          upo_reference_numbers: [String.t()]
        }

  @enforce_keys [:reference_number]
  defstruct [
    :reference_number,
    :status_code,
    :status_description,
    :valid_until,
    :invoice_count,
    :successful_invoice_count,
    :failed_invoice_count,
    upo_reference_numbers: []
  ]

  @doc """
  Decodes the body of `GET /sessions/{referenceNumber}`.

  ## Examples

      iex> body = %{
      ...>   "status" => %{"code" => 200, "description" => "Sesja przetworzona"},
      ...>   "invoiceCount" => 3,
      ...>   "successfulInvoiceCount" => 2,
      ...>   "failedInvoiceCount" => 1,
      ...>   "upo" => %{"pages" => [%{"referenceNumber" => "20260901-UP-ABC"}]}
      ...> }
      iex> {:ok, info} = EhKsef.Sessions.SessionInfo.from_api(body, "20260901-SE-ABC")
      iex> {info.successful_invoice_count, info.upo_reference_numbers}
      {2, ["20260901-UP-ABC"]}
  """
  @spec from_api(map(), EhKsef.Types.reference_number()) ::
          {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_api(%{} = body, reference_number) do
    status = Map.get(body, "status") || %{}

    {:ok,
     %__MODULE__{
       reference_number: reference_number,
       status_code: status["code"],
       status_description: status["description"],
       valid_until: EhKsef.Util.parse_datetime(body["validUntil"]),
       invoice_count: body["invoiceCount"],
       successful_invoice_count: body["successfulInvoiceCount"],
       failed_invoice_count: body["failedInvoiceCount"],
       upo_reference_numbers: upo_references(body)
     }}
  end

  @doc """
  Whether the session has finished processing.

  ## Examples

      iex> EhKsef.Sessions.SessionInfo.finished?(%EhKsef.Sessions.SessionInfo{reference_number: "r", status_code: 200})
      true

      iex> EhKsef.Sessions.SessionInfo.finished?(%EhKsef.Sessions.SessionInfo{reference_number: "r", status_code: 150})
      false
  """
  @spec finished?(t()) :: boolean()
  def finished?(%__MODULE__{status_code: code}) when is_integer(code), do: code >= 200
  def finished?(%__MODULE__{}), do: false

  @doc """
  Whether processing failed at the session level.

  This is distinct from individual invoices failing validation: a session can
  succeed while some of its invoices are rejected. See `:failed_invoice_count`.

  ## Examples

      iex> EhKsef.Sessions.SessionInfo.failed?(%EhKsef.Sessions.SessionInfo{reference_number: "r", status_code: 445})
      true
  """
  @spec failed?(t()) :: boolean()
  def failed?(%__MODULE__{status_code: code}) when is_integer(code), do: code >= 400
  def failed?(%__MODULE__{}), do: false

  @spec upo_references(map()) :: [String.t()]
  defp upo_references(%{"upo" => %{"pages" => pages}}) when is_list(pages),
    do: Enum.flat_map(pages, &List.wrap(&1["referenceNumber"]))

  defp upo_references(_body), do: []
end
