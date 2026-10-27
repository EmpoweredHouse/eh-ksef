defmodule EhKsef.Invoice do
  @moduledoc """
  A parsed structured invoice.

  Produced by `EhKsef.Invoice.Parser.parse/2` from FA(2) or FA(3) XML. Every monetary
  field is a `Decimal` — these are money, and floats would be wrong.

  The struct covers the fields an integration typically needs: identification,
  parties, totals, payment details, line items, and the correction fields that say
  what a corrective invoice refers to. It is deliberately *not* a complete mapping
  of the FA(3) schema, which has hundreds of optional elements; the original XML is
  kept in `:raw_xml` so nothing is lost, and you can reach for `SweetXml` when you
  need a field this does not carry.

  See `EhKsef.Invoice.Parser` for the field-by-field mapping.
  """

  defmodule Address do
    @moduledoc """
    A postal address from an invoice's `Adres` element.

    FA writes addresses as two free-text lines (`AdresL1`, `AdresL2`) rather than
    discrete fields, so street, postal code and city are recovered heuristically.
    See `EhKsef.Invoice.Parser` for what that means in practice.
    """

    @typedoc "A postal address, as far as it could be parsed."
    @type t :: %__MODULE__{
            street: String.t() | nil,
            city: String.t() | nil,
            postal_code: String.t() | nil,
            country: String.t() | nil,
            line1: String.t() | nil,
            line2: String.t() | nil
          }

    defstruct [:street, :city, :postal_code, :country, :line1, :line2]
  end

  defmodule Party do
    @moduledoc """
    A party to the invoice — the seller (`Podmiot1`), the buyer (`Podmiot2`), or a
    third party.

    `:name` is taken from `Nazwa` for an organization, or assembled from
    `ImiePierwsze` and `Nazwisko` for a natural person.
    """

    @typedoc "An identified party."
    @type t :: %__MODULE__{
            nip: EhKsef.Types.nip() | nil,
            name: String.t() | nil,
            address: EhKsef.Invoice.Address.t() | nil
          }

    defstruct [:nip, :name, :address]
  end

  defmodule Line do
    @moduledoc """
    One line of an invoice — an `FaWiersz` element.

    | Field | FA element |
    | --- | --- |
    | `:description` | `P_7` |
    | `:unit` | `P_8A` |
    | `:quantity` | `P_8B` |
    | `:unit_price` | `P_9A` |
    | `:net_amount` | `P_11` |
    | `:gross_unit_price` | `P_9B` |
    | `:gross_amount` | `P_11A` |
    | `:vat_rate` | `P_12` |

    A line priced net carries `:unit_price` and `:net_amount`. One priced gross, as art.
    106e(7) and (8) of the VAT Act allow a retailer, carries `:gross_unit_price` and
    `:gross_amount`, and usually leaves the net pair out, which is then `nil`. The schema does
    not make the pairs exclusive: each is read as written, and neither is derived from the
    other. `P_11Vat` (art. 106e(10)) is not read; it is in `:raw_xml`.

    `:vat_rate` is `nil` when the rate is not numeric — `"zw"` (exempt), `"np"` (not
    subject), `"oo"` (reverse charge). The literal is kept in `:vat_rate_code`, since
    "no rate" and "zero rate" are different things.
    """

    @typedoc "One invoice line."
    @type t :: %__MODULE__{
            number: integer() | nil,
            description: String.t() | nil,
            unit: String.t() | nil,
            quantity: Decimal.t() | nil,
            unit_price: Decimal.t() | nil,
            net_amount: Decimal.t() | nil,
            gross_unit_price: Decimal.t() | nil,
            gross_amount: Decimal.t() | nil,
            vat_rate: Decimal.t() | nil,
            vat_rate_code: String.t() | nil
          }

    defstruct [
      :number,
      :description,
      :unit,
      :quantity,
      :unit_price,
      :net_amount,
      :gross_unit_price,
      :gross_amount,
      :vat_rate,
      :vat_rate_code
    ]
  end

  defmodule Payment do
    @moduledoc """
    Payment details from the invoice's `Platnosc` element.

    | Field | FA element |
    | --- | --- |
    | `:status` | `Zaplacono` (`1` `:paid`), or `ZnacznikZaplatyCzesciowej` (`1` `:partially_paid`, `2` `:paid`, paid in full in parts) |
    | `:paid_on` | `DataZaplaty`; for a payment in parts, the latest `DataZaplatyCzesciowej` |
    | `:method` | `FormaPlatnosci`: `1` `:cash`, `2` `:card`, `3` `:voucher`, `4` `:cheque`, `5` `:credit`, `6` `:transfer`, `7` `:mobile`; or `:other` for `PlatnoscInna` |
    | `:method_description` | `OpisPlatnosci`, what the other method is |
    | `:due_date` | the first `TerminPlatnosci`'s `Termin` |
    | `:iban`, `:swift`, `:bank_name` | the first `RachunekBankowy` |

    `:status` is `nil` when the invoice says nothing of payment, which is not the same as
    unpaid: FA has no mark for unpaid. A code this release does not know is
    `{:unknown, code}`, never `nil`.

    `:partially_paid` says only that part was paid. How much each part was, and how, is not
    carried (`ZaplataCzesciowa`): read it from `:raw_xml`. Only the first bank account is
    carried; FA allows several.
    """

    @typedoc """
    How an invoice was paid, as `FormaPlatnosci` codes it, or `:other`; a code this release
    does not know is `{:unknown, code}`.
    """
    @type method ::
            :cash
            | :card
            | :voucher
            | :cheque
            | :credit
            | :transfer
            | :mobile
            | :other
            | {:unknown, String.t()}

    @typedoc "Payment status, terms and the first bank account named."
    @type t :: %__MODULE__{
            status: :paid | :partially_paid | {:unknown, String.t()} | nil,
            paid_on: Date.t() | nil,
            method: method() | nil,
            method_description: String.t() | nil,
            due_date: Date.t() | nil,
            iban: String.t() | nil,
            swift: String.t() | nil,
            bank_name: String.t() | nil
          }

    defstruct [
      :status,
      :paid_on,
      :method,
      :method_description,
      :due_date,
      :iban,
      :swift,
      :bank_name
    ]
  end

  @typedoc """
  The kind of document.

  Maps FA's `RodzajFaktury` codes: `VAT`, `KOR`, `ZAL`, `ROZ`, `UPR`, `KOR_ZAL`,
  `KOR_ROZ`. An unrecognized code is kept as a string rather than discarded.
  """
  @type kind ::
          :vat
          | :correction
          | :advance
          | :settlement
          | :simplified
          | :advance_correction
          | :settlement_correction
          | String.t()

  @typedoc "A parsed invoice."
  @type t :: %__MODULE__{
          number: String.t() | nil,
          ksef_number: EhKsef.Types.ksef_number() | nil,
          kind: kind(),
          issue_date: Date.t() | nil,
          sales_date: Date.t() | nil,
          currency: String.t(),
          seller: Party.t() | nil,
          buyer: Party.t() | nil,
          net_amount: Decimal.t() | nil,
          gross_amount: Decimal.t() | nil,
          vat_amount: Decimal.t() | nil,
          payment: Payment.t() | nil,
          lines: [Line.t()],
          purchase_order: String.t() | nil,
          corrected_invoice_number: String.t() | nil,
          corrected_invoice_ksef_number: EhKsef.Types.ksef_number() | nil,
          corrected_invoice_date: Date.t() | nil,
          correction_period_from: Date.t() | nil,
          correction_period_to: Date.t() | nil,
          correction_reason: String.t() | nil,
          correction_type: integer() | nil,
          schema: EhKsef.Types.form_code() | nil,
          raw_xml: binary() | nil
        }

  defstruct [
    :number,
    :ksef_number,
    :issue_date,
    :sales_date,
    :seller,
    :buyer,
    :net_amount,
    :gross_amount,
    :vat_amount,
    :payment,
    :purchase_order,
    :corrected_invoice_number,
    :corrected_invoice_ksef_number,
    :corrected_invoice_date,
    :correction_period_from,
    :correction_period_to,
    :correction_reason,
    :correction_type,
    :schema,
    :raw_xml,
    kind: :vat,
    currency: "PLN",
    lines: []
  ]

  @doc """
  Whether the invoice corrects another one.

  ## Examples

      iex> EhKsef.Invoice.correction?(%EhKsef.Invoice{kind: :correction})
      true

      iex> EhKsef.Invoice.correction?(%EhKsef.Invoice{kind: :vat})
      false
  """
  @spec correction?(t()) :: boolean()
  def correction?(%__MODULE__{kind: kind}),
    do: kind in [:correction, :advance_correction, :settlement_correction]

  @doc """
  Classifies the invoice relative to a NIP: `:sale` when that NIP is the seller,
  `:purchase` when it is the buyer.

  Returns `:unknown` when the NIP appears on neither side — which is a real case
  (a third party with read access), and worth distinguishing from a sale rather
  than defaulting to one.

  ## Examples

      iex> invoice = %EhKsef.Invoice{
      ...>   seller: %EhKsef.Invoice.Party{nip: "5265877635"},
      ...>   buyer: %EhKsef.Invoice.Party{nip: "1234567890"}
      ...> }
      iex> EhKsef.Invoice.direction(invoice, "5265877635")
      :sale
      iex> EhKsef.Invoice.direction(invoice, "1234567890")
      :purchase
      iex> EhKsef.Invoice.direction(invoice, "9999999999")
      :unknown
  """
  @spec direction(t(), EhKsef.Types.nip()) :: :sale | :purchase | :unknown
  def direction(%__MODULE__{} = invoice, nip) do
    cond do
      party_nip(invoice.seller) == nip -> :sale
      party_nip(invoice.buyer) == nip -> :purchase
      true -> :unknown
    end
  end

  @spec party_nip(Party.t() | nil) :: String.t() | nil
  defp party_nip(%Party{nip: nip}), do: nip
  defp party_nip(nil), do: nil
end
