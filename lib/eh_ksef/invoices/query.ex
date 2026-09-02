defmodule EhKsef.Invoices.Query do
  @moduledoc """
  Filters for searching invoices, shared by `POST /invoices/query/metadata` and
  `POST /invoices/exports`.

  Options are validated here rather than at KSeF, so a mistyped filter is an
  immediate, readable error instead of an HTTP 400 with a Polish description.

  ## The two required filters

  **`:subject_type`** says how *you* relate to the invoices — this is the difference
  between your sales and your purchases:

  | Value | Returns invoices where you are |
  | --- | --- |
  | `:seller`, or `:subject1` | the seller — your outgoing invoices |
  | `:buyer`, or `:subject2` | the buyer — your incoming invoices |
  | `:subject3` | a third party named on the invoice |
  | `:subject_authorized` | an entity authorized to see it |

  `:subject1` and `:subject2` are KSeF's own names and say nothing to a reader;
  `:seller` and `:buyer` mean the same thing and are the better choice in code that
  someone else will have to understand. The numbered forms remain valid, and there is
  no alias for `:subject3` or `:subject_authorized`, whose meanings are not a simple
  pair.

  **`:date_from`** anchors the search, together with `:date_type`:

  | `:date_type` | Meaning |
  | --- | --- |
  | `:issue` | the date printed on the invoice (`P_1`) |
  | `:invoicing` | when KSeF accepted it |
  | `:permanent_storage` | when it reached permanent storage |

  ## Use `:permanent_storage` for incremental sync

  It is the only one that moves monotonically forward. An invoice issued last week
  can be sent to KSeF today, so a sync keyed on `:issue` or `:invoicing` will
  silently miss late arrivals — they appear *behind* a cursor that has already moved
  past them. `EhKsef.Invoices.stream_metadata/3` defaults to `:permanent_storage` for
  exactly this reason.

  ## Range width

  KSeF rejects a range wider than roughly three months
  (`EhKsef.Limits.max_date_range_days/0`). `stream_metadata/4` chunks longer spans for
  you; `query_metadata/4` rejects one locally rather than letting KSeF answer with an
  opaque code 21405. The width is not checked here, in `new/1`, because a wide range
  is exactly what `stream_metadata/4` is given.

  ## Example

      filters =
        EhKsef.Invoices.Query.new(
          subject_type: :buyer,
          date_from: ~D[2026-08-01],
          date_to: ~D[2026-08-31],
          date_type: :permanent_storage,
          currency_codes: ["PLN", "EUR"]
        )

      {:ok, page} = EhKsef.Invoices.query_metadata(config, session, filters)

  ## Reference

    * [Pobieranie faktur](https://github.com/CIRFMF/ksef-api/blob/main/pobieranie-faktur/pobieranie-faktur.md)
    * [Przyrostowe pobieranie faktur](https://github.com/CIRFMF/ksef-api/blob/main/pobieranie-faktur/przyrostowe-pobieranie-faktur.md)
  """

  @subject_types %{
    subject1: "Subject1",
    subject2: "Subject2",
    subject3: "Subject3",
    subject_authorized: "SubjectAuthorized"
  }

  @date_types %{issue: "Issue", invoicing: "Invoicing", permanent_storage: "PermanentStorage"}

  @amount_types %{gross: "Brutto", net: "Netto", vat: "Vat"}

  @buyer_identifier_types %{nip: "Nip", vat_ue: "VatUe", other: "Other", none: "None"}

  @invoicing_modes %{online: "Online", offline: "Offline"}

  @form_types %{fa: "FA", pef: "PEF", fa_rr: "FA_RR"}

  @invoice_types %{
    vat: "Vat",
    advance: "Zal",
    correction: "Kor",
    settlement: "Roz",
    simplified: "Upr",
    advance_correction: "KorZal",
    settlement_correction: "KorRoz",
    vat_pef: "VatPef",
    vat_pef_sp: "VatPefSp",
    correction_pef: "KorPef",
    vat_rr: "VatRr",
    correction_vat_rr: "KorVatRr"
  }

  @schema [
    subject_type: [
      type: {:in, [:subject1, :subject2, :subject3, :subject_authorized]},
      required: true,
      doc:
        "How the authenticated context relates to the invoices. `:seller` and `:buyer` are " <>
          "accepted as clearer names for `:subject1` (your sales) and `:subject2` " <>
          "(your purchases)."
    ],
    date_from: [
      type: {:struct, DateTime},
      required: true,
      doc:
        "Start of the range, inclusive. A `Date` is accepted and taken as the start of that " <>
          "day, UTC."
    ],
    date_to: [
      type: {:struct, DateTime},
      doc:
        "End of the range. A `Date` is accepted and taken as the *end* of that day, so a " <>
          "single-day range includes the whole day. Omit for an open-ended search up to now."
    ],
    date_type: [
      type: {:in, [:issue, :invoicing, :permanent_storage]},
      default: :permanent_storage,
      doc:
        "Which date to filter and sort on. `:permanent_storage` is the only one that moves " <>
          "monotonically forward, and the only safe choice for incremental sync."
    ],
    restrict_to_permanent_storage_hwm_date: [
      type: :boolean,
      doc:
        "Restricts results to the high-water mark KSeF reports, so a sync never reads past " <>
          "the point it can safely resume from."
    ],
    ksef_number: [type: :string, doc: "Exact KSeF number."],
    invoice_number: [type: :string, doc: "Exact invoice number as printed on the document."],
    seller_nip: [type: :string, doc: "Filter by the seller's NIP."],
    buyer_identifier_type: [
      type: {:in, [:nip, :vat_ue, :other, :none]},
      doc: "How the buyer is identified. Required alongside `:buyer_identifier`."
    ],
    buyer_identifier: [type: :string, doc: "The buyer's identifier value."],
    amount_type: [
      type: {:in, [:gross, :net, :vat]},
      doc: "Which total `:amount_from` and `:amount_to` apply to."
    ],
    amount_from: [type: {:or, [:float, :integer]}, doc: "Lower bound on the amount."],
    amount_to: [type: {:or, [:float, :integer]}, doc: "Upper bound on the amount."],
    currency_codes: [
      type: {:list, :string},
      doc: "ISO 4217 codes, e.g. `[\"PLN\", \"EUR\"]`."
    ],
    invoicing_mode: [
      type: {:in, [:online, :offline]},
      doc: "Whether the invoice was issued online or in offline mode."
    ],
    self_invoicing: [type: :boolean, doc: "Restrict to (or exclude) self-invoicing."],
    form_type: [type: {:in, [:fa, :pef, :fa_rr]}, doc: "Document family."],
    invoice_types: [
      type: {:list, {:in, Map.keys(@invoice_types)}},
      doc:
        "Document types, e.g. `[:vat, :correction]`. See the module documentation for the " <>
          "full list."
    ],
    has_attachment: [type: :boolean, doc: "Restrict to invoices with (or without) an attachment."]
  ]

  @typedoc "Validated invoice search filters."
  @type t :: %__MODULE__{options: keyword()}

  @enforce_keys [:options]
  defstruct [:options]

  @doc """
  Builds and validates filters, raising `NimbleOptions.ValidationError` on bad input.

  ## Options

  #{NimbleOptions.docs(@schema)}

  ## Examples

      iex> filters = EhKsef.Invoices.Query.new(subject_type: :subject2, date_from: ~U[2026-08-01 00:00:00Z])
      iex> filters.options[:date_type]
      :permanent_storage
  """
  @spec new(keyword() | t()) :: t()
  def new(%__MODULE__{} = filters), do: filters

  def new(opts) when is_list(opts) do
    case new_safe(opts) do
      {:ok, filters} -> filters
      {:error, exception} -> raise exception
    end
  end

  @doc """
  Like `new/1`, but returns a tuple instead of raising.

  ## Examples

      iex> {:ok, _filters} = EhKsef.Invoices.Query.new_safe(subject_type: :subject1, date_from: ~U[2026-08-01 00:00:00Z])
      iex> {:error, error} = EhKsef.Invoices.Query.new_safe(subject_type: :everyone, date_from: ~U[2026-08-01 00:00:00Z])
      iex> error.key
      :subject_type
  """
  @spec new_safe(keyword()) :: {:ok, t()} | {:error, Exception.t()}
  def new_safe(opts) when is_list(opts) do
    with {:ok, validated} <- opts |> normalize() |> NimbleOptions.validate(@schema),
         :ok <- check_range(validated) do
      {:ok, %__MODULE__{options: validated}}
    end
  end

  # Accepts the names a reader understands and the shapes a caller naturally has,
  # then hands NimbleOptions one canonical form so every later step — validation,
  # range checking, `to_params/1` — sees exactly one.
  @spec normalize(keyword()) :: keyword()
  defp normalize(opts) do
    opts
    |> Keyword.replace_lazy(:subject_type, &subject_alias/1)
    |> Keyword.replace_lazy(:date_from, &start_of_day/1)
    |> Keyword.replace_lazy(:date_to, &end_of_day/1)
  end

  @spec subject_alias(term()) :: term()
  defp subject_alias(:seller), do: :subject1
  defp subject_alias(:buyer), do: :subject2
  defp subject_alias(other), do: other

  @spec start_of_day(term()) :: term()
  defp start_of_day(%Date{} = date), do: DateTime.new!(date, ~T[00:00:00], "Etc/UTC")
  defp start_of_day(other), do: other

  # A `Date` as the end of a range means "including that day". Taking midnight
  # would silently exclude every invoice dated that day.
  @spec end_of_day(term()) :: term()
  defp end_of_day(%Date{} = date), do: DateTime.new!(date, ~T[23:59:59.999999], "Etc/UTC")
  defp end_of_day(other), do: other

  # A range that runs backwards matches nothing, so catching it here saves a
  # request and a Polish error message from KSeF.
  @spec check_range(keyword()) :: :ok | {:error, EhKsef.Error.t()}
  defp check_range(options) do
    from = Keyword.fetch!(options, :date_from)

    case Keyword.get(options, :date_to) do
      nil ->
        :ok

      to ->
        if DateTime.compare(to, from) == :lt do
          {:error,
           EhKsef.Error.new(
             :validation,
             "date_to (#{DateTime.to_iso8601(to)}) is before date_from " <>
               "(#{DateTime.to_iso8601(from)})"
           )}
        else
          :ok
        end
    end
  end

  @doc """
  Returns the option schema, for reuse and documentation.

  ## Examples

      iex> EhKsef.Invoices.Query.schema()[:subject_type][:required]
      true
  """
  @spec schema() :: NimbleOptions.schema()
  def schema, do: @schema

  @doc """
  Returns a copy with the date range replaced.

  Used by `EhKsef.Invoices.stream_metadata/3` to advance a cursor and to chunk a range
  wider than KSeF accepts.

  ## Examples

      iex> filters = EhKsef.Invoices.Query.new(subject_type: :subject1, date_from: ~U[2026-01-01 00:00:00Z])
      iex> updated = EhKsef.Invoices.Query.put_range(filters, ~U[2026-02-01 00:00:00Z], ~U[2026-03-01 00:00:00Z])
      iex> updated.options[:date_from]
      ~U[2026-02-01 00:00:00Z]
  """
  @spec put_range(t(), DateTime.t(), DateTime.t() | nil) :: t()
  def put_range(%__MODULE__{options: options}, from, to) do
    options =
      options
      |> Keyword.put(:date_from, from)
      |> then(fn opts -> if to, do: Keyword.put(opts, :date_to, to), else: opts end)

    %__MODULE__{options: options}
  end

  @doc """
  Returns the configured `{from, to}` range. `to` may be `nil`.

  ## Examples

      iex> filters = EhKsef.Invoices.Query.new(subject_type: :subject1, date_from: ~U[2026-01-01 00:00:00Z])
      iex> EhKsef.Invoices.Query.range(filters)
      {~U[2026-01-01 00:00:00Z], nil}
  """
  @spec range(t()) :: {DateTime.t(), DateTime.t() | nil}
  def range(%__MODULE__{options: options}),
    do: {Keyword.fetch!(options, :date_from), Keyword.get(options, :date_to)}

  @doc """
  Returns the date field being filtered on.

  ## Examples

      iex> filters = EhKsef.Invoices.Query.new(subject_type: :subject1, date_from: ~U[2026-01-01 00:00:00Z])
      iex> EhKsef.Invoices.Query.date_type(filters)
      :permanent_storage
  """
  @spec date_type(t()) :: EhKsef.Types.date_type()
  def date_type(%__MODULE__{options: options}), do: Keyword.fetch!(options, :date_type)

  @doc """
  Renders the filters as the JSON body KSeF expects.

  ## Examples

      iex> filters = EhKsef.Invoices.Query.new(
      ...>   subject_type: :subject2,
      ...>   date_from: ~U[2026-08-01 00:00:00Z],
      ...>   date_to: ~U[2026-08-31 23:59:59Z]
      ...> )
      iex> EhKsef.Invoices.Query.to_params(filters)
      %{
        "subjectType" => "Subject2",
        "dateRange" => %{
          "dateType" => "PermanentStorage",
          "from" => "2026-08-01T00:00:00Z",
          "to" => "2026-08-31T23:59:59Z"
        }
      }
  """
  @spec to_params(t()) :: map()
  def to_params(%__MODULE__{options: options}) do
    EhKsef.Util.compact(%{
      "subjectType" => Map.fetch!(@subject_types, Keyword.fetch!(options, :subject_type)),
      "dateRange" => date_range(options),
      "ksefNumber" => Keyword.get(options, :ksef_number),
      "invoiceNumber" => Keyword.get(options, :invoice_number),
      "sellerNip" => Keyword.get(options, :seller_nip),
      "buyerIdentifier" => buyer_identifier(options),
      "amount" => amount(options),
      "currencyCodes" => Keyword.get(options, :currency_codes),
      "invoicingMode" => lookup(@invoicing_modes, Keyword.get(options, :invoicing_mode)),
      "isSelfInvoicing" => Keyword.get(options, :self_invoicing),
      "formType" => lookup(@form_types, Keyword.get(options, :form_type)),
      "invoiceTypes" => invoice_types(options),
      "hasAttachment" => Keyword.get(options, :has_attachment)
    })
  end

  # --- Private --------------------------------------------------------------

  @spec date_range(keyword()) :: map()
  defp date_range(options) do
    EhKsef.Util.compact(%{
      "dateType" => Map.fetch!(@date_types, Keyword.fetch!(options, :date_type)),
      "from" => options |> Keyword.fetch!(:date_from) |> EhKsef.Util.format_datetime(),
      "to" => options |> Keyword.get(:date_to) |> optional_datetime(),
      "restrictToPermanentStorageHwmDate" =>
        Keyword.get(options, :restrict_to_permanent_storage_hwm_date)
    })
  end

  @spec buyer_identifier(keyword()) :: map() | nil
  defp buyer_identifier(options) do
    case Keyword.get(options, :buyer_identifier_type) do
      nil ->
        nil

      type ->
        EhKsef.Util.compact(%{
          "type" => Map.fetch!(@buyer_identifier_types, type),
          "value" => Keyword.get(options, :buyer_identifier)
        })
    end
  end

  @spec amount(keyword()) :: map() | nil
  defp amount(options) do
    case Keyword.get(options, :amount_type) do
      nil ->
        nil

      type ->
        EhKsef.Util.compact(%{
          "type" => Map.fetch!(@amount_types, type),
          "from" => Keyword.get(options, :amount_from),
          "to" => Keyword.get(options, :amount_to)
        })
    end
  end

  @spec invoice_types(keyword()) :: [String.t()] | nil
  defp invoice_types(options) do
    case Keyword.get(options, :invoice_types) do
      nil -> nil
      types -> Enum.map(types, &Map.fetch!(@invoice_types, &1))
    end
  end

  @spec lookup(map(), term()) :: String.t() | nil
  defp lookup(_mapping, nil), do: nil
  defp lookup(mapping, key), do: Map.fetch!(mapping, key)

  @spec optional_datetime(DateTime.t() | nil) :: String.t() | nil
  defp optional_datetime(nil), do: nil
  defp optional_datetime(datetime), do: EhKsef.Util.format_datetime(datetime)
end
