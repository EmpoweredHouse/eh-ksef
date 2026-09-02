defmodule EhKsef.Invoices.Metadata do
  @moduledoc """
  Summary information about one invoice, as returned by
  `POST /invoices/query/metadata` and carried in an export package's
  `_metadata.json`.

  Enough to decide whether you want the invoice itself, without downloading it.
  Fetch the XML with `EhKsef.Invoices.get/3` and parse it with
  `EhKsef.Invoice.Parser`.

  Amounts are `Decimal`, never floats — these are money.

  See [Pobieranie faktur](https://github.com/CIRFMF/ksef-api/blob/main/pobieranie-faktur/pobieranie-faktur.md).
  """

  @typedoc "An identified party on the invoice."
  @type party :: %{
          identifier_type: atom() | nil,
          identifier: String.t() | nil,
          name: String.t() | nil
        }

  @typedoc """
  One invoice's metadata.

    * `:permanent_storage_date` — when the invoice reached permanent storage. This
      is the cursor for incremental sync; see `EhKsef.Invoices.stream_metadata/3`.
    * `:invoice_hash` — SHA-256 of the invoice XML, Base64. Lets you verify a
      download without re-parsing it.
    * `:invoicing_mode` — `:online` or `:offline`.
  """
  @type t :: %__MODULE__{
          ksef_number: EhKsef.Types.ksef_number(),
          invoice_number: String.t() | nil,
          issue_date: Date.t() | nil,
          invoicing_date: DateTime.t() | nil,
          acquisition_date: DateTime.t() | nil,
          permanent_storage_date: DateTime.t() | nil,
          seller: party() | nil,
          buyer: party() | nil,
          net_amount: Decimal.t() | nil,
          gross_amount: Decimal.t() | nil,
          vat_amount: Decimal.t() | nil,
          currency: String.t() | nil,
          invoicing_mode: :online | :offline | nil,
          invoice_type: atom() | nil,
          form_code: map() | nil,
          self_invoicing?: boolean(),
          has_attachment?: boolean(),
          invoice_hash: String.t() | nil,
          hash_of_corrected_invoice: String.t() | nil
        }

  @enforce_keys [:ksef_number]
  defstruct [
    :ksef_number,
    :invoice_number,
    :issue_date,
    :invoicing_date,
    :acquisition_date,
    :permanent_storage_date,
    :seller,
    :buyer,
    :net_amount,
    :gross_amount,
    :vat_amount,
    :currency,
    :invoicing_mode,
    :invoice_type,
    :form_code,
    :invoice_hash,
    :hash_of_corrected_invoice,
    self_invoicing?: false,
    has_attachment?: false
  ]

  @invoice_types %{
    "Vat" => :vat,
    "Zal" => :advance,
    "Kor" => :correction,
    "Roz" => :settlement,
    "Upr" => :simplified,
    "KorZal" => :advance_correction,
    "KorRoz" => :settlement_correction,
    "VatPef" => :vat_pef,
    "VatPefSp" => :vat_pef_sp,
    "KorPef" => :correction_pef,
    "VatRr" => :vat_rr,
    "KorVatRr" => :correction_vat_rr
  }

  @identifier_types %{"Nip" => :nip, "VatUe" => :vat_ue, "Other" => :other, "None" => :none}

  @doc """
  Decodes one entry from an invoice metadata response.

  ## Examples

      iex> body = %{
      ...>   "ksefNumber" => "5265877635-20260901-01ABCDEF1234-7A",
      ...>   "invoiceNumber" => "FV/2026/09/001",
      ...>   "issueDate" => "2026-09-01",
      ...>   "permanentStorageDate" => "2026-09-01T12:00:00+00:00",
      ...>   "seller" => %{"nip" => "5265877635", "name" => "Acme"},
      ...>   "netAmount" => 1000.0,
      ...>   "grossAmount" => 1230.0,
      ...>   "vatAmount" => 230.0,
      ...>   "currency" => "PLN",
      ...>   "invoicingMode" => "Online",
      ...>   "invoiceType" => "Vat"
      ...> }
      iex> {:ok, metadata} = EhKsef.Invoices.Metadata.from_api(body)
      iex> {metadata.invoice_type, metadata.invoicing_mode, Decimal.to_string(metadata.gross_amount)}
      {:vat, :online, "1230.0"}
  """
  @spec from_api(map()) :: {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_api(%{"ksefNumber" => ksef_number} = body) when is_binary(ksef_number) do
    {:ok,
     %__MODULE__{
       ksef_number: ksef_number,
       invoice_number: body["invoiceNumber"],
       issue_date: parse_date(body["issueDate"]),
       invoicing_date: EhKsef.Util.parse_datetime(body["invoicingDate"]),
       acquisition_date: EhKsef.Util.parse_datetime(body["acquisitionDate"]),
       permanent_storage_date: EhKsef.Util.parse_datetime(body["permanentStorageDate"]),
       seller: seller(body["seller"]),
       buyer: buyer(body["buyer"]),
       net_amount: decimal(body["netAmount"]),
       gross_amount: decimal(body["grossAmount"]),
       vat_amount: decimal(body["vatAmount"]),
       currency: body["currency"],
       invoicing_mode: invoicing_mode(body["invoicingMode"]),
       invoice_type: Map.get(@invoice_types, body["invoiceType"]),
       form_code: body["formCode"],
       self_invoicing?: body["isSelfInvoicing"] == true,
       has_attachment?: body["hasAttachment"] == true,
       invoice_hash: body["invoiceHash"],
       hash_of_corrected_invoice: body["hashOfCorrectedInvoice"]
     }}
  end

  def from_api(body),
    do: {:error, EhKsef.Error.new(:api, "an invoice entry has no `ksefNumber`", raw: body)}

  @doc """
  Whether this is a correction of another invoice.

  ## Examples

      iex> EhKsef.Invoices.Metadata.correction?(%EhKsef.Invoices.Metadata{ksef_number: "x", invoice_type: :correction})
      true

      iex> EhKsef.Invoices.Metadata.correction?(%EhKsef.Invoices.Metadata{ksef_number: "x", invoice_type: :vat})
      false
  """
  @spec correction?(t()) :: boolean()
  def correction?(%__MODULE__{invoice_type: type}),
    do:
      type in [
        :correction,
        :advance_correction,
        :settlement_correction,
        :correction_pef,
        :correction_vat_rr
      ]

  # --- Private --------------------------------------------------------------

  @spec seller(term()) :: party() | nil
  defp seller(%{} = value),
    do: %{identifier_type: :nip, identifier: value["nip"], name: value["name"]}

  defp seller(_value), do: nil

  @spec buyer(term()) :: party() | nil
  defp buyer(%{} = value) do
    identifier = Map.get(value, "identifier") || %{}

    %{
      identifier_type: Map.get(@identifier_types, identifier["type"]),
      identifier: identifier["value"],
      name: value["name"]
    }
  end

  defp buyer(_value), do: nil

  @spec invoicing_mode(term()) :: :online | :offline | nil
  defp invoicing_mode("Online"), do: :online
  defp invoicing_mode("Offline"), do: :offline
  defp invoicing_mode(_value), do: nil

  # Amounts arrive as JSON numbers. Going through the string form keeps the exact
  # decimal the server sent, rather than a float's nearest representation.
  @spec decimal(term()) :: Decimal.t() | nil
  defp decimal(nil), do: nil
  defp decimal(value) when is_integer(value), do: Decimal.new(value)
  defp decimal(value) when is_float(value), do: Decimal.from_float(value)

  defp decimal(value) when is_binary(value) do
    case Decimal.parse(value) do
      {decimal, _rest} -> decimal
      :error -> nil
    end
  end

  defp decimal(%Decimal{} = value), do: value
  defp decimal(_value), do: nil

  @spec parse_date(term()) :: Date.t() | nil
  defp parse_date(value) when is_binary(value) do
    case Date.from_iso8601(value) do
      {:ok, date} -> date
      {:error, _reason} -> nil
    end
  end

  defp parse_date(_value), do: nil
end
