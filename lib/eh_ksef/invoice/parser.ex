defmodule EhKsef.Invoice.Parser do
  @moduledoc """
  Parses FA(2) and FA(3) invoice XML into a `EhKsef.Invoice`.

  Every XPath matches on `local-name()`, ignoring namespaces entirely. That is
  deliberate: FA's namespace carries the schema's publication date
  (`http://crd.gov.pl/wzor/2025/06/25/13775/`) and changes with every revision, so
  namespace-aware paths break on a schema bump that changes nothing else. It also
  means one parser handles FA(2) and FA(3), whose element names largely coincide.

  ## What is extracted

  | Field | FA element |
  | --- | --- |
  | `:number` | `P_2` |
  | `:issue_date` | `P_1` |
  | `:sales_date` | `P_6` |
  | `:gross_amount` | `P_15` |
  | `:net_amount` | sum of the `P_13_*` net summary fields |
  | `:currency` | `KodWaluty`, defaulting to `PLN` |
  | `:kind` | `RodzajFaktury` |
  | `:seller` / `:buyer` | `Podmiot1` / `Podmiot2` |
  | `:payment` | `Platnosc` — status, date and method of payment, first `RachunekBankowy`, first `TerminPlatnosci` |
  | `:lines` | `FaWiersz` |

  ### Net total

  FA has no single net field. It reports net amounts broken down by VAT treatment
  across `P_13_1` (23%), `P_13_2` (8%), `P_13_3` (5%), `P_13_4` (taxi flat rate),
  `P_13_5` (special procedure), `P_13_6_1..3` (0% domestic, intra-EU, export),
  `P_13_7` (exempt), `P_13_8` (supply outside Poland), `P_13_9` (EU services),
  `P_13_10` (reverse charge) and `P_13_11` (margin scheme) — all optional. The net
  total is the sum of whichever are present, and `nil` when none are.

  `:vat_amount` is derived as gross minus net, since FA reports VAT per rate rather
  than as a single total.

  ### Addresses

  FA writes an address as two free-text lines, not discrete fields, so street,
  postal code and city are recovered heuristically: a Polish postal code
  (`NN-NNN`) in `AdresL2` splits it into code and city; failing that, a code inside
  `AdresL1` splits that. When neither pattern matches, the raw lines are preserved
  in `:line1` and `:line2` and the discrete fields are left `nil` rather than
  guessed at. Foreign addresses generally fall into this case.

  ### Purchase orders

  `:purchase_order` is a best-effort convenience, looked for in `NrZamowienia`,
  then the `DodatkowyOpis` key/value pairs, then `StopkaFaktury`. It is a heuristic
  over free text and should be treated as a hint.

  ## Fields this does not carry

  FA(3) has hundreds of optional elements and this maps the commonly needed ones.
  The original document is kept in `:raw_xml`, so nothing is lost — query it with
  `SweetXml` for anything else.

  ## Examples

      {:ok, xml} = EhKsef.Invoices.get(config, session, ksef_number)
      {:ok, invoice} = EhKsef.Invoice.Parser.parse(xml)

      invoice.number
      #=> "FV/2026/09/001"
  """

  import SweetXml, only: [sigil_x: 2, xpath: 2]

  alias EhKsef.Invoice
  alias EhKsef.Invoice.{Address, Line, Party, Payment}

  # A Polish postal code is exactly NN-NNN.
  @postal_in_line ~r/^(\d{2}-\d{3})\s+(.+)$/
  @full_address ~r/^(.+?),?\s*(\d{2}-\d{3})\s+([^,]+)/

  # Net amounts, split by VAT treatment. All optional; the total is their sum.
  @net_fields ~w[
    P_13_1 P_13_2 P_13_3 P_13_4 P_13_5
    P_13_6_1 P_13_6_2 P_13_6_3
    P_13_7 P_13_8 P_13_9 P_13_10 P_13_11
  ]

  @kinds %{
    "VAT" => :vat,
    "KOR" => :correction,
    "ZAL" => :advance,
    "ROZ" => :settlement,
    "UPR" => :simplified,
    "KOR_ZAL" => :advance_correction,
    "KOR_ROZ" => :settlement_correction
  }

  # Matched as whole words, not substrings: "po" occurs inside ordinary Polish
  # words such as "sposób" and "pozycja", and substring matching read a
  # `DodatkowyOpis` key of "Sposób płatności" as a purchase-order label.
  @purchase_order_words ~w[zamowienie zamówienie zamowienia zamówienia order po p.o.]

  @doc """
  Parses invoice XML into a `EhKsef.Invoice`.

  ## Options

    * `:ksef_number` — recorded on the result. The XML itself does not carry the
      KSeF number, since it is assigned after the document is signed.
    * `:keep_raw` — keep the original XML in `:raw_xml`. Default `true`; set it to
      `false` when parsing many invoices and memory matters.

  Malformed XML, and a document with a document type declaration (`<!DOCTYPE …>`),
  return `{:error, %EhKsef.Error{kind: :validation}}` rather than raising or exiting.

  ## Examples

      iex> xml = ~s(<Faktura xmlns="http://crd.gov.pl/wzor/2025/06/25/13775/"><Fa><P_1>2026-09-01</P_1><P_2>FV/2026/09/001</P_2><P_15>1230.00</P_15><P_13_1>1000.00</P_13_1></Fa></Faktura>)
      iex> {:ok, invoice} = EhKsef.Invoice.Parser.parse(xml)
      iex> {invoice.number, invoice.issue_date, Decimal.to_string(invoice.net_amount)}
      {"FV/2026/09/001", ~D[2026-09-01], "1000.00"}

      iex> {:error, error} = EhKsef.Invoice.Parser.parse("<not-xml")
      iex> error.kind
      :validation
  """
  @spec parse(binary(), keyword()) :: {:ok, Invoice.t()} | {:error, EhKsef.Error.t()}
  def parse(xml, opts \\ []) when is_binary(xml) do
    document = xml |> :erlang.binary_to_list() |> EhKsef.XML.scan!()

    {:ok, build(document, xml, opts)}
  rescue
    error ->
      {:error,
       EhKsef.Error.new(:validation, "invoice XML could not be parsed: #{message(error)}")}
  catch
    :exit, _reason ->
      {:error, EhKsef.Error.new(:validation, "invoice XML could not be parsed")}
  end

  @doc """
  Like `parse/2`, but raises `EhKsef.Error` on malformed XML.

  ## Examples

      iex> xml = ~s(<Faktura><Fa><P_2>FV/1</P_2></Fa></Faktura>)
      iex> EhKsef.Invoice.Parser.parse!(xml).number
      "FV/1"
  """
  @spec parse!(binary(), keyword()) :: Invoice.t()
  def parse!(xml, opts \\ []) do
    case parse(xml, opts) do
      {:ok, invoice} -> invoice
      {:error, error} -> raise error
    end
  end

  @doc """
  Returns the schema an invoice document declares, from `KodFormularza`'s
  `kodSystemowy` attribute.

  Returns `nil` when the document does not declare one.

  ## Examples

      iex> xml = ~s|<Faktura><Naglowek><KodFormularza kodSystemowy="FA (3)">FA</KodFormularza></Naglowek></Faktura>|
      iex> EhKsef.Invoice.Parser.schema(xml)
      :fa3

      iex> EhKsef.Invoice.Parser.schema(~s(<Faktura/>))
      nil
  """
  @spec schema(binary()) :: EhKsef.Types.form_code() | nil
  def schema(xml) when is_binary(xml) do
    xml
    |> :erlang.binary_to_list()
    |> EhKsef.XML.scan!()
    |> schema_from_document()
  rescue
    _error -> nil
  catch
    :exit, _reason -> nil
  end

  # --- Building -------------------------------------------------------------

  @spec build(term(), binary(), keyword()) :: Invoice.t()
  defp build(document, xml, opts) do
    net = sum_fields(document, @net_fields)
    gross = decimal(text(document, "P_15"))

    %Invoice{
      number: presence(text(document, "P_2")),
      ksef_number: Keyword.get(opts, :ksef_number),
      kind: kind(text(document, "RodzajFaktury")),
      issue_date: date(text(document, "P_1")),
      sales_date: date(text(document, "P_6")),
      currency: currency(text(document, "KodWaluty")),
      seller: party(document, "Podmiot1"),
      buyer: party(document, "Podmiot2"),
      net_amount: net,
      gross_amount: gross,
      vat_amount: subtract(gross, net),
      payment: payment(document),
      lines: lines(document),
      purchase_order: purchase_order(document),
      corrected_invoice_number: presence(text(document, "NrFaKorygowanej")),
      corrected_invoice_ksef_number: presence(text(document, "NrKSeFFaKorygowanej")),
      corrected_invoice_date: date(text(document, "DataFaKorygowanej")),
      correction_period_from: date(text(document, "OkresFaKorygowanejOd")),
      correction_period_to: date(text(document, "OkresFaKorygowanejDo")),
      correction_reason: presence(text(document, "PrzyczynaKorekty")),
      correction_type: integer(text(document, "TypKorekty")),
      schema: schema_from_document(document),
      raw_xml: if(Keyword.get(opts, :keep_raw, true), do: xml)
    }
  end

  @spec party(term(), String.t()) :: Party.t() | nil
  defp party(document, element) do
    nip = presence(text_in(document, element, "NIP"))
    name = party_name(document, element)
    address = address(document, element)

    if is_nil(nip) and is_nil(name) and is_nil(address) do
      nil
    else
      %Party{nip: nip, name: name, address: address}
    end
  end

  @spec party_name(term(), String.t()) :: String.t() | nil
  defp party_name(document, element) do
    case presence(text_in(document, element, "Nazwa")) do
      nil ->
        first = text_in(document, element, "ImiePierwsze")
        last = text_in(document, element, "Nazwisko")

        presence(String.trim("#{first} #{last}"))

      name ->
        name
    end
  end

  @spec address(term(), String.t()) :: Address.t() | nil
  defp address(document, element) do
    country = presence(address_field(document, element, "KodKraju"))
    line1 = String.trim(address_field(document, element, "AdresL1"))
    line2 = String.trim(address_field(document, element, "AdresL2"))

    {street, city, postal_code} = split_address(line1, line2)

    address = %Address{
      street: presence(street),
      city: presence(city),
      postal_code: presence(postal_code),
      country: country,
      line1: presence(line1),
      line2: presence(line2)
    }

    if address == %Address{}, do: nil, else: address
  end

  # FA gives two free-text lines rather than discrete fields. A Polish postal code
  # is the only reliable anchor; without one, the lines are preserved verbatim
  # rather than split on a guess.
  @spec split_address(String.t(), String.t()) ::
          {String.t() | nil, String.t() | nil, String.t() | nil}
  defp split_address(line1, "") do
    case Regex.run(@full_address, line1) do
      [_all, street, postal_code, city] -> {String.trim(street), String.trim(city), postal_code}
      _no_match -> {presence(line1), nil, nil}
    end
  end

  defp split_address(line1, line2) do
    case Regex.run(@postal_in_line, line2) do
      [_all, postal_code, city] -> {presence(line1), city, postal_code}
      _no_match -> {presence(line1), presence(line2), nil}
    end
  end

  @spec payment(term()) :: Payment.t() | nil
  defp payment(document) do
    account =
      xpath(
        document,
        ~x"//*[local-name()='Platnosc']/*[local-name()='RachunekBankowy'][1]"o
      )

    payment = %Payment{
      status: payment_status(document),
      paid_on: paid_on(document),
      method: payment_method(document),
      method_description: presence(platnosc_text(document, "OpisPlatnosci")),
      due_date:
        date(
          xpath(
            document,
            ~x"//*[local-name()='Platnosc']/*[local-name()='TerminPlatnosci'][1]/*[local-name()='Termin']/text()"s
          )
        ),
      iban: node_text(account, "NrRB"),
      swift: node_text(account, "SWIFT"),
      bank_name: node_text(account, "NazwaBanku")
    }

    if payment == %Payment{}, do: nil, else: payment
  end

  # A direct child of `Platnosc`: a partial payment's own `FormaPlatnosci` is not the invoice's.
  @spec platnosc_text(term(), String.t()) :: String.t()
  defp platnosc_text(document, element) do
    xpath(document, ~x"//*[local-name()='Platnosc']/*[local-name()='#{element}'][1]/text()"s)
  end

  # FA types these codes as integers, so `06` or ` 6 ` is the same code as `6`.
  @spec code(String.t()) :: integer() | String.t() | nil
  defp code(""), do: nil

  defp code(raw) do
    case raw |> String.trim() |> Integer.parse() do
      {code, ""} -> code
      _not_an_integer -> String.trim(raw)
    end
  end

  @spec payment_status(term()) :: :paid | :partially_paid | {:unknown, String.t()} | nil
  defp payment_status(document) do
    paid = platnosc_text(document, "Zaplacono")
    partial = platnosc_text(document, "ZnacznikZaplatyCzesciowej")

    case {code(paid), code(partial)} do
      {1, _partial} -> :paid
      {nil, 1} -> :partially_paid
      {nil, 2} -> :paid
      {nil, nil} -> nil
      {nil, _unknown} -> {:unknown, String.trim(partial)}
      {_unknown, _partial} -> {:unknown, String.trim(paid)}
    end
  end

  # The day it was paid; paid in parts, the latest part's, the last being the one that settles it.
  @spec paid_on(term()) :: Date.t() | nil
  defp paid_on(document) do
    case date(platnosc_text(document, "DataZaplaty")) do
      nil ->
        document
        |> xpath(
          ~x"//*[local-name()='Platnosc']/*[local-name()='ZaplataCzesciowa']/*[local-name()='DataZaplatyCzesciowej']/text()"ls
        )
        |> Enum.map(&date/1)
        |> Enum.reject(&is_nil/1)
        |> Enum.max(Date, fn -> nil end)

      day ->
        day
    end
  end

  @payment_methods %{
    1 => :cash,
    2 => :card,
    3 => :voucher,
    4 => :cheque,
    5 => :credit,
    6 => :transfer,
    7 => :mobile
  }

  @spec payment_method(term()) :: Payment.method() | nil
  defp payment_method(document) do
    method = platnosc_text(document, "FormaPlatnosci")
    other = platnosc_text(document, "PlatnoscInna")

    case {code(method), code(other)} do
      {nil, nil} -> nil
      {nil, 1} -> :other
      {nil, _unknown} -> {:unknown, String.trim(other)}
      {code, _other} -> Map.get(@payment_methods, code, {:unknown, String.trim(method)})
    end
  end

  @spec lines(term()) :: [Line.t()]
  defp lines(document) do
    document
    |> xpath(~x"//*[local-name()='FaWiersz']"l)
    |> Enum.map(fn node ->
      rate = node_text(node, "P_12")

      %Line{
        number: integer(node_text(node, "NrWierszaFa")),
        description: node_text(node, "P_7"),
        unit: node_text(node, "P_8A"),
        quantity: decimal(node_text(node, "P_8B")),
        unit_price: decimal(node_text(node, "P_9A")),
        net_amount: decimal(node_text(node, "P_11")),
        gross_unit_price: decimal(node_text(node, "P_9B")),
        gross_amount: decimal(node_text(node, "P_11A")),
        vat_rate: decimal(rate),
        vat_rate_code: rate
      }
    end)
  end

  @spec purchase_order(term()) :: String.t() | nil
  defp purchase_order(document) do
    from_order_number(document) || from_additional_description(document) || from_footer(document)
  end

  @spec from_order_number(term()) :: String.t() | nil
  defp from_order_number(document) do
    presence(xpath(document, ~x"//*[local-name()='Fa']//*[local-name()='NrZamowienia']/text()"s))
  end

  @spec from_additional_description(term()) :: String.t() | nil
  defp from_additional_description(document) do
    document
    |> xpath(~x"//*[local-name()='DodatkowyOpis']"l)
    |> Enum.find_value(fn entry ->
      key = node_text(entry, "Klucz") || ""
      value = node_text(entry, "Wartosc")

      if purchase_order_key?(key), do: presence(value)
    end)
  end

  @spec from_footer(term()) :: String.t() | nil
  defp from_footer(document) do
    document
    |> xpath(~x"//*[local-name()='StopkaFaktury']//text()"ls)
    |> Enum.find_value(&extract_order_reference/1)
  end

  @spec purchase_order_key?(String.t()) :: boolean()
  defp purchase_order_key?(key) do
    key
    |> String.downcase()
    |> String.split(~r/[^\p{L}\p{N}.]+/u, trim: true)
    |> Enum.any?(&(&1 in @purchase_order_words))
  end

  # The reference must look like an identifier — containing a digit — and the label
  # must be a whole word. Without both, prose like "Zapłata po terminie" produced
  # "terminie" as a purchase order.
  @order_reference ~r/\b(?:zam[oó]wienie(?:\s+nr)?|order|PO)\b[\s:#nr.]*([A-Za-z0-9][A-Za-z0-9\/\-_]*\d[A-Za-z0-9\/\-_]*)/iu

  @spec extract_order_reference(String.t()) :: String.t() | nil
  defp extract_order_reference(text) do
    case Regex.run(@order_reference, text) do
      [_all, reference] -> presence(reference)
      _no_match -> nil
    end
  end

  # --- XPath helpers --------------------------------------------------------

  # SweetXml's `s` modifier *concatenates* every matching text node rather than
  # taking the first, so a document that repeats an element name — a correction
  # block carrying its own `P_2`, say — produced values like "FV/REALFV/OLD".
  # Selecting a list and taking its head is the only form xmerl supports here;
  # it rejects the `(//X)[1]` predicate outright.
  # Every lookup selects a *list* and takes its head. SweetXml's `s` modifier
  # concatenates every matching text node instead of taking the first, so a
  # document repeating an element name — a correction block carrying its own
  # `P_2`, say — yielded values like "FV/REALFV/OLD". Taking the head is the only
  # form xmerl supports: it rejects the `(//X)[1]` predicate outright.
  @spec first([String.t()]) :: String.t()
  defp first([value | _rest]), do: value
  defp first(_none), do: ""

  @spec text(term(), String.t()) :: String.t()
  defp text(document, element),
    do: first(xpath(document, ~x"//*[local-name()='#{element}']/text()"ls))

  @spec text_in(term(), String.t(), String.t()) :: String.t()
  defp text_in(document, parent, element),
    do:
      first(
        xpath(
          document,
          ~x"//*[local-name()='#{parent}']//*[local-name()='#{element}']/text()"ls
        )
      )

  @spec address_field(term(), String.t(), String.t()) :: String.t()
  defp address_field(document, parent, element),
    do:
      first(
        xpath(
          document,
          ~x"//*[local-name()='#{parent}']//*[local-name()='Adres']//*[local-name()='#{element}']/text()"ls
        )
      )

  @spec node_text(term() | nil, String.t()) :: String.t() | nil
  defp node_text(nil, _element), do: nil

  defp node_text(node, element),
    do: presence(first(xpath(node, ~x"./*[local-name()='#{element}']/text()"ls)))

  @spec schema_from_document(term()) :: EhKsef.Types.form_code() | nil
  defp schema_from_document(document) do
    document
    |> xpath(~x"//*[local-name()='KodFormularza']/@kodSystemowy"ls)
    |> first()
    |> case do
      "FA (2)" -> :fa2
      "FA (3)" -> :fa3
      "FA_PEF (3)" -> :fa_pef3
      "FA_KOR_PEF (3)" -> :fa_kor_pef3
      "FA_RR (1)" -> :fa_rr
      _unknown -> nil
    end
  end

  # --- Conversions ----------------------------------------------------------

  @spec sum_fields(term(), [String.t()]) :: Decimal.t() | nil
  defp sum_fields(document, elements) do
    elements
    |> Enum.map(&decimal(text(document, &1)))
    |> Enum.reject(&is_nil/1)
    |> case do
      [] -> nil
      values -> Enum.reduce(values, Decimal.new(0), &Decimal.add/2)
    end
  end

  @spec subtract(Decimal.t() | nil, Decimal.t() | nil) :: Decimal.t() | nil
  defp subtract(nil, _net), do: nil
  defp subtract(_gross, nil), do: nil
  defp subtract(gross, net), do: Decimal.sub(gross, net)

  @spec presence(String.t() | nil) :: String.t() | nil
  defp presence(nil), do: nil
  defp presence(""), do: nil
  defp presence(value), do: value

  @spec date(String.t() | nil) :: Date.t() | nil
  defp date(value) when is_binary(value) and value != "" do
    case Date.from_iso8601(value) do
      {:ok, date} -> date
      {:error, _reason} -> nil
    end
  end

  defp date(_value), do: nil

  @spec decimal(String.t() | nil) :: Decimal.t() | nil
  defp decimal(value) when is_binary(value) and value != "" do
    case Decimal.parse(value) do
      {decimal, _rest} -> decimal
      :error -> nil
    end
  end

  defp decimal(_value), do: nil

  @spec integer(String.t() | nil) :: integer() | nil
  defp integer(value) when is_binary(value) and value != "" do
    case Integer.parse(value) do
      {integer, _rest} -> integer
      :error -> nil
    end
  end

  defp integer(_value), do: nil

  @spec currency(String.t()) :: String.t()
  defp currency(""), do: "PLN"
  defp currency(code), do: code

  @spec kind(String.t()) :: Invoice.kind()
  defp kind(""), do: :vat
  defp kind(code), do: Map.get(@kinds, code, code)

  @spec message(Exception.t()) :: String.t()
  defp message(error), do: Exception.message(error)
end
