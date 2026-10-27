defmodule EhKsef.Invoice.ParserTest do
  use ExUnit.Case, async: true

  doctest EhKsef.Invoice
  doctest EhKsef.Invoice.Number
  doctest EhKsef.Invoice.Parser

  alias EhKsef.Invoice
  alias EhKsef.Invoice.Parser

  defp fixture(name), do: File.read!(Path.join("test/support/fixtures", name))

  describe "FA(3) sale invoice" do
    setup do
      {:ok, invoice: Parser.parse!(fixture("fa3_sale.xml"))}
    end

    test "identifies the document", %{invoice: invoice} do
      assert invoice.number == "FV/2026/09/001"
      assert invoice.issue_date == ~D[2026-09-01]
      assert invoice.sales_date == ~D[2026-08-31]
      assert invoice.kind == :vat
      assert invoice.currency == "PLN"
      assert invoice.schema == :fa3
    end

    test "sums the net amount across VAT-rate buckets", %{invoice: invoice} do
      # FA has no single net field; it splits net by VAT treatment across P_13_*.
      assert Decimal.equal?(invoice.net_amount, Decimal.new("1500.00"))
      assert Decimal.equal?(invoice.gross_amount, Decimal.new("1770.00"))
      # VAT is derived, since FA reports it per rate rather than as one total.
      assert Decimal.equal?(invoice.vat_amount, Decimal.new("270.00"))
    end

    test "extracts both parties with addresses", %{invoice: invoice} do
      assert invoice.seller.nip == "5265877635"
      assert invoice.seller.name == "Acme sp. z o.o."
      assert invoice.seller.address.postal_code == "00-838"
      assert invoice.seller.address.city == "Warszawa"
      assert invoice.seller.address.street == "ul. Prosta 51"
      assert invoice.seller.address.country == "PL"

      assert invoice.buyer.nip == "1234567890"
      assert invoice.buyer.address.city == "Kraków"
    end

    test "extracts line items", %{invoice: invoice} do
      assert [first, second] = invoice.lines

      assert first.number == 1
      assert first.description == "Usługi programistyczne"
      assert first.unit == "godz."
      assert Decimal.equal?(first.quantity, Decimal.new("10"))
      assert Decimal.equal?(first.unit_price, Decimal.new("100.00"))
      assert Decimal.equal?(first.vat_rate, Decimal.new("23"))

      assert second.number == 2
      assert Decimal.equal?(second.vat_rate, Decimal.new("8"))
    end

    test "a line priced gross keeps its gross unit price and value, its net pair empty" do
      invoice = Parser.parse!(fixture("fa3_gross_paid.xml"))

      assert [first, second] = invoice.lines
      assert first.gross_unit_price == Decimal.new("419.9900")
      assert first.gross_amount == Decimal.new("419.99")
      assert {first.unit_price, first.net_amount} == {nil, nil}
      assert second.gross_amount == Decimal.new("1.99")
    end

    test "an invoice paid when issued says so, with the date and the method" do
      payment = Parser.parse!(fixture("fa3_gross_paid.xml")).payment

      assert payment.status == :paid
      assert payment.paid_on == ~D[2026-09-01]
      assert payment.method == :transfer
      assert payment.due_date == nil
    end

    test "a payment in part, by another method, and by a method this release does not know" do
      partial =
        ~s(<Faktura><Fa><Platnosc><ZnacznikZaplatyCzesciowej>1</ZnacznikZaplatyCzesciowej><ZaplataCzesciowa><KwotaZaplatyCzesciowej>10</KwotaZaplatyCzesciowej><DataZaplatyCzesciowej>2026-09-02</DataZaplatyCzesciowej><FormaPlatnosci>1</FormaPlatnosci></ZaplataCzesciowa><PlatnoscInna>1</PlatnoscInna><OpisPlatnosci>Kompensata</OpisPlatnosci></Platnosc></Fa></Faktura>)

      payment = Parser.parse!(partial).payment

      assert payment.status == :partially_paid
      # A partial payment's own method is not the invoice's.
      assert payment.method == :other
      assert payment.method_description == "Kompensata"

      in_full =
        ~s(<Faktura><Fa><Platnosc><ZnacznikZaplatyCzesciowej>2</ZnacznikZaplatyCzesciowej><FormaPlatnosci>9</FormaPlatnosci></Platnosc></Fa></Faktura>)

      payment = Parser.parse!(in_full).payment

      assert payment.status == :paid
      assert payment.method == {:unknown, "9"}
    end

    test "paid in full in parts: paid, on the day of the last part" do
      xml =
        ~s(<Faktura><Fa><Platnosc><ZnacznikZaplatyCzesciowej>2</ZnacznikZaplatyCzesciowej>) <>
          ~s(<ZaplataCzesciowa><KwotaZaplatyCzesciowej>10</KwotaZaplatyCzesciowej><DataZaplatyCzesciowej>2026-09-02</DataZaplatyCzesciowej></ZaplataCzesciowa>) <>
          ~s(<ZaplataCzesciowa><KwotaZaplatyCzesciowej>5</KwotaZaplatyCzesciowej><DataZaplatyCzesciowej>2026-09-20</DataZaplatyCzesciowej></ZaplataCzesciowa>) <>
          ~s(<FormaPlatnosci> 06 </FormaPlatnosci></Platnosc></Fa></Faktura>)

      payment = Parser.parse!(xml).payment

      assert payment.status == :paid
      assert payment.paid_on == ~D[2026-09-20]
      # FA types the code as an integer, so a padded one is the same code.
      assert payment.method == :transfer
    end

    test "a payment code this release does not know is kept, never read as nothing" do
      xml =
        ~s(<Faktura><Fa><Platnosc><Zaplacono>2</Zaplacono><PlatnoscInna>3</PlatnoscInna></Platnosc></Fa></Faktura>)

      payment = Parser.parse!(xml).payment

      assert payment.status == {:unknown, "2"}
      assert payment.method == {:unknown, "3"}
    end

    test "an invoice that says nothing of payment has no status", %{invoice: invoice} do
      assert invoice.payment.status == nil
      assert invoice.payment.method == nil
    end

    test "extracts payment details", %{invoice: invoice} do
      assert invoice.payment.due_date == ~D[2026-09-15]
      assert invoice.payment.iban == "PL61109010140000071219812874"
      assert invoice.payment.swift == "WBKPPLPP"
      assert invoice.payment.bank_name == "Bank Testowy"
    end

    test "finds the purchase order", %{invoice: invoice} do
      assert invoice.purchase_order == "PO-2026-4471"
    end

    test "classifies direction by NIP", %{invoice: invoice} do
      assert Invoice.direction(invoice, "5265877635") == :sale
      assert Invoice.direction(invoice, "1234567890") == :purchase
      # A third party with read access is neither, and saying :sale would be wrong.
      assert Invoice.direction(invoice, "9999999999") == :unknown
    end

    test "keeps the original XML by default", %{invoice: invoice} do
      assert invoice.raw_xml =~ "<P_2>FV/2026/09/001</P_2>"
    end

    test "keep_raw: false drops it" do
      invoice = Parser.parse!(fixture("fa3_sale.xml"), keep_raw: false)

      assert invoice.raw_xml == nil
      assert invoice.number == "FV/2026/09/001"
    end
  end

  describe "FA(3) correction" do
    setup do
      {:ok, invoice: Parser.parse!(fixture("fa3_correction.xml"))}
    end

    test "identifies it as a correction", %{invoice: invoice} do
      assert invoice.kind == :correction
      assert Invoice.correction?(invoice)
    end

    test "carries what it corrects", %{invoice: invoice} do
      assert invoice.corrected_invoice_number == "FV/2026/09/001"
      assert invoice.corrected_invoice_ksef_number == "5265877635-20260901-01ABCDEF1234-7A"
      assert invoice.corrected_invoice_date == ~D[2026-09-01]
      assert invoice.correction_reason == "Zwrot towaru"
      assert invoice.correction_type == 2
    end

    test "handles negative amounts", %{invoice: invoice} do
      assert Decimal.negative?(invoice.net_amount)
      assert Decimal.equal?(invoice.gross_amount, Decimal.new("-246.00"))
    end

    test "assembles a personal name from its parts", %{invoice: invoice} do
      assert invoice.buyer.name == "Jan Kowalski"
    end

    test "respects a non-default currency", %{invoice: invoice} do
      assert invoice.currency == "EUR"
    end
  end

  describe "FA(2)" do
    test "parses despite the different namespace and schema" do
      # Matching on local-name() is what makes one parser handle both schemas.
      invoice = Parser.parse!(fixture("fa2_simple.xml"))

      assert invoice.schema == :fa2
      assert invoice.number == "FV/2026/03/007"
      assert Decimal.equal?(invoice.gross_amount, Decimal.new("984.00"))
      assert invoice.seller.name == "Acme sp. z o.o."
    end
  end

  describe "addresses that do not fit the Polish pattern" do
    setup do
      {:ok, invoice: Parser.parse!(fixture("fa3_foreign_address.xml"))}
    end

    test "splits a postal code embedded in AdresL1", %{invoice: invoice} do
      assert invoice.seller.address.street == "ul. Prosta 51"
      assert invoice.seller.address.postal_code == "00-838"
      assert invoice.seller.address.city == "Warszawa"
    end

    test "preserves foreign addresses verbatim rather than guessing", %{invoice: invoice} do
      address = invoice.buyer.address

      assert address.country == "DE"
      assert address.line1 == "Musterstrasse 7"
      assert address.line2 == "10115 Berlin"
      # A German postal code is not NN-NNN, so no split is attempted.
      assert address.postal_code == nil
      assert address.city == "10115 Berlin"
    end

    test "keeps a non-numeric VAT rate as a code", %{invoice: invoice} do
      # "oo" is reverse charge — no rate at all, which is not the same as 0%.
      assert [line] = invoice.lines
      assert line.vat_rate == nil
      assert line.vat_rate_code == "oo"
    end

    test "finds a purchase order in the invoice footer", %{invoice: invoice} do
      assert invoice.purchase_order == "PO-EU-9912"
    end
  end

  describe "repeated element names" do
    test "takes the first match rather than concatenating every one" do
      # SweetXml's `s` modifier concatenates all matching text nodes, so a
      # correction block carrying its own P_2 produced "FV/REALFV/OLD".
      xml =
        ~s(<Faktura><Fa><P_2>FV/REAL</P_2><DaneFaKorygowanej><P_2>FV/OLD</P_2></DaneFaKorygowanej></Fa></Faktura>)

      assert Parser.parse!(xml).number == "FV/REAL"
    end

    test "amounts are not concatenated into nonsense" do
      xml =
        ~s(<Faktura><Fa><P_15>1230.00</P_15><Zalacznik><P_15>99.00</P_15></Zalacznik></Fa></Faktura>)

      assert Decimal.equal?(Parser.parse!(xml).gross_amount, Decimal.new("1230.00"))
    end

    test "a party's identifier is not merged with a nested one" do
      xml =
        ~s(<Faktura><Podmiot1><DaneIdentyfikacyjne><NIP>5265877635</NIP></DaneIdentyfikacyjne><PodmiotUpowazniony><NIP>1111111111</NIP></PodmiotUpowazniony></Podmiot1><Fa><P_2>FV/1</P_2></Fa></Faktura>)

      assert Parser.parse!(xml).seller.nip == "5265877635"
    end
  end

  describe "purchase order extraction is a heuristic, and must not over-reach" do
    test "ignores a DodatkowyOpis key that merely contains 'po' as a substring" do
      # "sposób" contains "po"; substring matching read payment terms as an order.
      xml =
        ~s(<Faktura><Fa><P_2>FV/1</P_2><DodatkowyOpis><Klucz>Sposób płatności</Klucz><Wartosc>przelew 14 dni</Wartosc></DodatkowyOpis></Fa></Faktura>)

      assert Parser.parse!(xml).purchase_order == nil
    end

    test "still reads a genuine order key" do
      xml =
        ~s(<Faktura><Fa><P_2>FV/1</P_2><DodatkowyOpis><Klucz>Zamówienie</Klucz><Wartosc>PO-2026-4471</Wartosc></DodatkowyOpis></Fa></Faktura>)

      assert Parser.parse!(xml).purchase_order == "PO-2026-4471"
    end

    test "ignores footer prose that happens to contain 'po'" do
      xml =
        ~s(<Faktura><Fa><P_2>FV/1</P_2><StopkaFaktury><Informacje><StopkaFaktury>Zapłata po terminie skutkuje odsetkami</StopkaFaktury></Informacje></StopkaFaktury></Fa></Faktura>)

      assert Parser.parse!(xml).purchase_order == nil
    end

    test "requires a reference to look like an identifier" do
      # A label followed by prose is not an order number.
      xml =
        ~s(<Faktura><Fa><P_2>FV/1</P_2><StopkaFaktury><Informacje><StopkaFaktury>Zamówienie zostało zrealizowane</StopkaFaktury></Informacje></StopkaFaktury></Fa></Faktura>)

      assert Parser.parse!(xml).purchase_order == nil
    end

    test "reads a labelled reference out of footer prose" do
      for text <- ["Zamówienie: PO-2026-4471", "Order 4471/A", "zamówienie nr 12345"] do
        xml =
          ~s(<Faktura><Fa><P_2>FV/1</P_2><StopkaFaktury><Informacje><StopkaFaktury>#{text}</StopkaFaktury></Informacje></StopkaFaktury></Fa></Faktura>)

        refute Parser.parse!(xml).purchase_order == nil, "failed for #{inspect(text)}"
      end
    end
  end

  describe "missing and malformed input" do
    test "reports malformed XML rather than raising" do
      assert {:error, %EhKsef.Error{kind: :validation}} = Parser.parse("<Faktura>")
      assert {:error, %EhKsef.Error{kind: :validation}} = Parser.parse("")
      assert {:error, %EhKsef.Error{kind: :validation}} = Parser.parse("plain text")
    end

    test "parse!/2 raises" do
      assert_raise EhKsef.Error, fn -> Parser.parse!("<Faktura>") end
    end

    test "an invoice with no amounts yields nil, not zero" do
      # nil and 0.00 mean different things on an invoice.
      invoice = Parser.parse!(~s(<Faktura><Fa><P_2>FV/1</P_2></Fa></Faktura>))

      assert invoice.net_amount == nil
      assert invoice.gross_amount == nil
      assert invoice.vat_amount == nil
    end

    test "absent parties are nil rather than empty structs" do
      invoice = Parser.parse!(~s(<Faktura><Fa><P_2>FV/1</P_2></Fa></Faktura>))

      assert invoice.seller == nil
      assert invoice.buyer == nil
      assert invoice.payment == nil
      assert invoice.lines == []
    end

    test "defaults the currency to PLN when absent" do
      assert Parser.parse!(~s(<Faktura><Fa><P_2>FV/1</P_2></Fa></Faktura>)).currency == "PLN"
    end

    test "keeps an unrecognized document kind rather than discarding it" do
      invoice = Parser.parse!(~s(<Faktura><Fa><RodzajFaktury>NOWY</RodzajFaktury></Fa></Faktura>))

      assert invoice.kind == "NOWY"
    end
  end

  describe "schema/1" do
    test "reads the declared schema" do
      assert Parser.schema(fixture("fa3_sale.xml")) == :fa3
      assert Parser.schema(fixture("fa2_simple.xml")) == :fa2
    end

    test "returns nil when the document declares none" do
      assert Parser.schema(fixture("fa3_foreign_address.xml")) == nil
      assert Parser.schema("<nonsense") == nil
    end
  end

  describe "ksef_number option" do
    test "records the number, which the XML itself does not carry" do
      invoice =
        Parser.parse!(fixture("fa3_sale.xml"),
          ksef_number: "5265877635-20260901-01ABCDEF1234-7A"
        )

      assert invoice.ksef_number == "5265877635-20260901-01ABCDEF1234-7A"
    end
  end
end
