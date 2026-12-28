defmodule EhKsef.Invoice.BuilderTest do
  use ExUnit.Case, async: true

  doctest EhKsef.Invoice.Builder
  doctest EhKsef.UPO

  alias EhKsef.Invoice.{Builder, Parser}

  @minimal [
    number: "FV/2026/09/001",
    issue_date: ~D[2026-09-01],
    seller: [nip: "5265877635", name: "Acme sp. z o.o.", address: [line1: "ul. Prosta 51"]],
    buyer: [nip: "1234567890", name: "Klient S.A.", address: [line1: "ul. Długa 1"]],
    lines: [[description: "Usługa", net_amount: "1000.00", vat_rate: "23"]]
  ]

  describe "build/1" do
    test "produces a document the parser reads back" do
      # The strongest check available without KSeF: the two halves agree.
      assert {:ok, xml} = Builder.build(@minimal)
      assert {:ok, invoice} = Parser.parse(xml)

      assert invoice.number == "FV/2026/09/001"
      assert invoice.issue_date == ~D[2026-09-01]
      assert invoice.schema == :fa3
      assert invoice.seller.nip == "5265877635"
      assert invoice.buyer.name == "Klient S.A."
      assert Decimal.equal?(invoice.net_amount, Decimal.new("1000.00"))
      assert Decimal.equal?(invoice.gross_amount, Decimal.new("1230.00"))
    end

    test "derives the VAT summary and gross total from the lines" do
      assert {:ok, xml} =
               Builder.build(
                 Keyword.put(@minimal, :lines, [
                   [description: "A", net_amount: "1000.00", vat_rate: "23"],
                   [description: "B", net_amount: "500.00", vat_rate: "8"]
                 ])
               )

      assert xml =~ "<P_13_1>1000.00</P_13_1>"
      assert xml =~ "<P_14_1>230.00</P_14_1>"
      assert xml =~ "<P_13_2>500.00</P_13_2>"
      assert xml =~ "<P_14_2>40.00</P_14_2>"
      # 1000 + 230 + 500 + 40
      assert xml =~ "<P_15>1770.00</P_15>"
    end

    test "sums several lines at the same rate into one summary entry" do
      assert {:ok, xml} =
               Builder.build(
                 Keyword.put(@minimal, :lines, [
                   [description: "A", net_amount: "100.00", vat_rate: "23"],
                   [description: "B", net_amount: "200.00", vat_rate: "23"]
                 ])
               )

      assert xml =~ "<P_13_1>300.00</P_13_1>"
      refute xml =~ "<P_13_1>100.00</P_13_1>"
    end

    test "requires the seller address that FA(3) mandates" do
      # Omitting it produces XML that passes every local check and is then
      # rejected by KSeF with status 450, "Błąd weryfikacji semantyki dokumentu
      # faktury: The element 'Podmiot1' has incomplete content ... 'Adres'".
      opts = Keyword.put(@minimal, :seller, nip: "5265877635", name: "Acme")

      assert {:error, %EhKsef.Error{kind: :validation, message: message}} = Builder.build(opts)
      assert message =~ "address"
    end

    test "the buyer address is optional, per art. 106e ust. 5 pkt 3" do
      opts = Keyword.put(@minimal, :buyer, nip: "1234567890", name: "Klient")

      assert {:ok, xml} = Builder.build(opts)

      refute xml =~
               "<Podmiot2><DaneIdentyfikacyjne><NIP>1234567890</NIP><Nazwa>Klient</Nazwa></DaneIdentyfikacyjne><Adres>"
    end

    test "emits the JST and GV flags FA(3) requires on the buyer" do
      # Both are mandatory with no schema default; omitting them is rejected by
      # KSeF with status 450 even though every local check passes.
      assert {:ok, xml} = Builder.build(@minimal)

      assert xml =~ "<JST>2</JST>"
      assert xml =~ "<GV>2</GV>"
      # And never on the seller, where the schema forbids them.
      assert [_, podmiot1] = Regex.run(~r|<Podmiot1>(.*?)</Podmiot1>|s, xml)
      refute podmiot1 =~ "<JST>"
      refute podmiot1 =~ "<GV>"
    end

    test "the JST and GV flags can be set" do
      opts = Keyword.put(@minimal, :buyer, nip: "1234567890", name: "K", jst: 1, vat_group: 1)

      assert {:ok, xml} = Builder.build(opts)
      assert xml =~ "<JST>1</JST>"
      assert xml =~ "<GV>1</GV>"
    end

    test "rejects flag values outside the schema enumeration" do
      opts = Keyword.put(@minimal, :buyer, nip: "1234567890", name: "K", jst: 0)

      assert {:error, %EhKsef.Error{kind: :validation}} = Builder.build(opts)
    end

    test "merges rates that share an FA field into one element" do
      # 22% and 23% both report through P_13_1/P_14_1. Emitting one element per
      # rate produced two <P_13_1> elements, which is not valid FA(3).
      assert {:ok, xml} =
               Builder.build(
                 Keyword.put(@minimal, :lines, [
                   [description: "Current rate", net_amount: "1000.00", vat_rate: "23"],
                   [description: "Historic rate", net_amount: "500.00", vat_rate: "22"]
                 ])
               )

      assert length(Regex.scan(~r|<P_13_1>|, xml)) == 1
      assert length(Regex.scan(~r|<P_14_1>|, xml)) == 1
      assert xml =~ "<P_13_1>1500.00</P_13_1>"
      # 230.00 + 110.00
      assert xml =~ "<P_14_1>340.00</P_14_1>"
      assert xml =~ "<P_15>1840.00</P_15>"
    end

    test "merges an explicit VAT summary that shares a field too" do
      opts =
        Keyword.put(@minimal, :vat_summary, [
          [rate: "23", net: "1000.00", vat: "230.00"],
          [rate: "22", net: "500.00", vat: "110.00"]
        ])

      assert {:ok, xml} = Builder.build(opts)
      assert length(Regex.scan(~r|<P_13_1>|, xml)) == 1
    end

    test "emits the summary fields in the order FA(3) declares them" do
      # The fields are an xs:sequence, so P_13_10 must follow P_13_2 — sorting the
      # names as strings puts it first, and KSeF rejects the document.
      assert {:ok, xml} =
               Builder.build(
                 Keyword.put(@minimal, :lines, [
                   [description: "Reverse charge", net_amount: "700.00", vat_rate: "oo"],
                   [description: "Standard", net_amount: "1000.00", vat_rate: "23"],
                   [description: "Reduced", net_amount: "500.00", vat_rate: "8"]
                 ])
               )

      positions =
        Enum.map(~w[P_13_1 P_14_1 P_13_2 P_14_2 P_13_10], &:binary.match(xml, "<#{&1}>"))

      refute Enum.any?(positions, &(&1 == :nomatch))
      assert positions == Enum.sort(positions)
    end

    test "rejects a VAT summary entry that is missing a total" do
      opts = Keyword.put(@minimal, :vat_summary, [[rate: "23"]])

      assert {:error, %EhKsef.Error{kind: :validation, message: message}} = Builder.build(opts)
      assert message =~ ":net"
    end

    test "rejects a float in the VAT summary rather than rounding it" do
      opts = Keyword.put(@minimal, :vat_summary, [[rate: "23", net: 1000.0, vat: "230.00"]])

      assert {:error, %EhKsef.Error{kind: :validation}} = Builder.build(opts)
    end

    test "keeps rates in different fields separate" do
      assert {:ok, xml} =
               Builder.build(
                 Keyword.put(@minimal, :lines, [
                   [description: "A", net_amount: "1000.00", vat_rate: "23"],
                   [description: "B", net_amount: "500.00", vat_rate: "8"],
                   [description: "C", net_amount: "100.00", vat_rate: "5"]
                 ])
               )

      assert xml =~ "<P_13_1>1000.00</P_13_1>"
      assert xml =~ "<P_13_2>500.00</P_13_2>"
      assert xml =~ "<P_13_3>100.00</P_13_3>"
    end

    test "treats non-numeric rates as having no VAT, not zero VAT" do
      # "zw" (exempt), "np" (not subject) and "oo" (reverse charge) are outside
      # the rate system; emitting a VAT amount for them would be wrong.
      assert {:ok, xml} =
               Builder.build(
                 Keyword.put(@minimal, :lines, [
                   [description: "Exempt", net_amount: "1000.00", vat_rate: "zw"]
                 ])
               )

      assert xml =~ "<P_13_7>1000.00</P_13_7>"
      refute xml =~ "<P_14_"
      assert xml =~ "<P_15>1000.00</P_15>"
    end

    test "numbers line items in order" do
      assert {:ok, xml} =
               Builder.build(
                 Keyword.put(@minimal, :lines, [
                   [description: "A", net_amount: "1.00", vat_rate: "23"],
                   [description: "B", net_amount: "2.00", vat_rate: "23"],
                   [description: "C", net_amount: "3.00", vat_rate: "23"]
                 ])
               )

      assert {:ok, invoice} = Parser.parse(xml)
      assert Enum.map(invoice.lines, & &1.number) == [1, 2, 3]
      assert Enum.map(invoice.lines, & &1.description) == ["A", "B", "C"]
    end

    test "includes addresses, payment terms and the order number" do
      opts =
        @minimal
        |> Keyword.put(:seller,
          nip: "5265877635",
          name: "Acme",
          address: [country: "PL", line1: "ul. Prosta 51", line2: "00-838 Warszawa"]
        )
        |> Keyword.merge(
          due_date: ~D[2026-09-15],
          iban: "PL61109010140000071219812874",
          order_number: "PO-2026-4471"
        )

      assert {:ok, xml} = Builder.build(opts)
      assert {:ok, invoice} = Parser.parse(xml)

      assert invoice.seller.address.city == "Warszawa"
      assert invoice.payment.due_date == ~D[2026-09-15]
      assert invoice.payment.iban == "PL61109010140000071219812874"
      assert invoice.purchase_order == "PO-2026-4471"
    end

    test "omits the payment block entirely when there is nothing to say" do
      assert {:ok, xml} = Builder.build(@minimal)
      refute xml =~ "<Platnosc>"
    end

    test "escapes XML metacharacters in names" do
      opts =
        Keyword.put(@minimal, :buyer,
          nip: "1234567890",
          name: "Smith & Sons <Ltd>",
          address: [line1: "ul. A & B 1"]
        )

      assert {:ok, xml} = Builder.build(opts)
      assert xml =~ "Smith &amp; Sons &lt;Ltd&gt;"

      assert {:ok, invoice} = Parser.parse(xml)
      assert invoice.buyer.name == "Smith & Sons <Ltd>"
    end

    test "handles Polish characters" do
      opts =
        Keyword.put(@minimal, :buyer,
          nip: "1234567890",
          name: "Żółć spółka z o.o.",
          address: [line1: "ul. Świętokrzyska 1"]
        )

      assert {:ok, xml} = Builder.build(opts)
      assert {:ok, invoice} = Parser.parse(xml)
      assert invoice.buyer.name == "Żółć spółka z o.o."
    end

    test "accepts Decimal amounts" do
      opts =
        Keyword.put(@minimal, :lines, [
          [description: "A", net_amount: Decimal.new("1234.56"), vat_rate: "23"]
        ])

      assert {:ok, xml} = Builder.build(opts)
      assert xml =~ "<P_11>1234.56</P_11>"
    end

    test "refuses float amounts rather than rounding them" do
      # Rounding an invoice total through a float is how a penny goes missing.
      opts =
        Keyword.put(@minimal, :lines, [[description: "A", net_amount: 1234.56, vat_rate: "23"]])

      assert {:error, %EhKsef.Error{kind: :validation}} = Builder.build(opts)
    end

    test "honours an explicit VAT summary and gross total" do
      opts =
        @minimal
        |> Keyword.put(:vat_summary, [[rate: "23", net: "1000.00", vat: "230.00"]])
        |> Keyword.put(:gross_amount, "1230.00")

      assert {:ok, xml} = Builder.build(opts)
      assert xml =~ "<P_15>1230.00</P_15>"
    end
  end

  describe "option validation" do
    test "requires the fields KSeF requires" do
      for missing <- [:number, :issue_date, :seller, :buyer, :lines] do
        assert {:error, %EhKsef.Error{kind: :validation}} =
                 Builder.build(Keyword.delete(@minimal, missing))
      end
    end

    test "requires a description, net amount and rate on every line" do
      for missing <- [:description, :net_amount, :vat_rate] do
        line = Keyword.delete([description: "A", net_amount: "1.00", vat_rate: "23"], missing)

        assert {:error, %EhKsef.Error{kind: :validation}} =
                 Builder.build(Keyword.put(@minimal, :lines, [line]))
      end
    end

    test "rejects unknown options rather than ignoring them" do
      assert {:error, %EhKsef.Error{kind: :validation}} =
               Builder.build(Keyword.put(@minimal, :totl, "1230.00"))
    end

    test "build!/1 raises" do
      assert_raise EhKsef.Error, fn -> Builder.build!([]) end
    end
  end

  describe "validate/2" do
    @mini_schema "test/support/fixtures/mini_fa.xsd"
    @namespace ~s( xmlns="http://crd.gov.pl/wzor/2025/06/25/13775/")

    defp document(fa) do
      "<Faktura#{@namespace}><Naglowek><WariantFormularza>3</WariantFormularza>" <>
        "</Naglowek><Fa>#{fa}</Fa></Faktura>"
    end

    # A throwaway file standing in for a schema that will not compile.
    defp write_temp(contents) do
      path =
        Path.join(System.tmp_dir!(), "eh_ksef-#{System.unique_integer([:positive])}.xsd")

      File.write!(path, contents)
      on_exit(fn -> File.rm(path) end)

      path
    end

    test "accepts a document the schema allows" do
      xml = document("<P_1>2026-09-01</P_1><P_2>FV/1</P_2>")

      assert :ok = Builder.validate(xml, schema: @mini_schema)
    end

    test "accepts Polish letters, and names them in a complaint" do
      assert :ok =
               "<P_1>2026-09-01</P_1><P_2>FV/ŻÓŁĆ/1 – €</P_2>"
               |> document()
               |> Builder.validate(schema: @mini_schema)

      assert {:error, error} =
               "<P_1>środa</P_1><P_2>FV/1</P_2>"
               |> document()
               |> Builder.validate(schema: @mini_schema)

      assert error.message =~ ~s(invalid date: "środa")
    end

    test "says where a mandatory element is missing, not just that one is" do
      xml = document("<P_1>2026-09-01</P_1>")

      assert {:error, error} = Builder.validate(xml, schema: @mini_schema)
      assert error.kind == :validation
      assert error.message =~ "Faktura/Fa/P_2: missing mandatory element"
    end

    # The failure the builder's own comments keep warning about: FA's content
    # models are xs:sequence, so out-of-order elements are rejected by KSeF as
    # status 450 minutes after it accepted the document. Locally it is immediate.
    test "rejects elements in the wrong order" do
      xml = document("<P_2>FV/1</P_2><P_1>2026-09-01</P_1>")

      assert {:error, error} = Builder.validate(xml, schema: @mini_schema)
      assert error.message =~ "Faktura/Fa/P_1"
    end

    test "reports an element the schema does not declare" do
      xml = document("<P_1>2026-09-01</P_1><P_2>FV/1</P_2><Nowe>x</Nowe>")

      assert {:error, error} = Builder.validate(xml, schema: @mini_schema)
      assert error.message =~ "Faktura/Fa/Nowe: unexpected element"
    end

    test "every complaint follows the same path-first format" do
      xml = "<Faktura#{@namespace}><Fa><P_1>2026-09-01</P_1></Fa></Faktura>"

      assert {:error, error} = Builder.validate(xml, schema: @mini_schema)
      assert error.details != []

      for %{description: description} <- error.details do
        assert description =~ ~r{^[A-Za-z_0-9/\[\]]+: [a-z]}
      end
    end

    # xmerl reports type failures without a location. That is worth a test of its
    # own: the format degrades to the problem alone rather than to an invented
    # path or a crash.
    test "reports a type failure without inventing a location for it" do
      xml = document("<P_1>wczoraj</P_1><P_2>FV/1</P_2>")

      assert {:error, error} = Builder.validate(xml, schema: @mini_schema)
      assert error.message =~ ~s(invalid date: "wczoraj")
    end

    test "a missing schema is unsupported, not a pass" do
      xml = document("<P_1>2026-09-01</P_1><P_2>FV/1</P_2>")

      assert {:error, error} = Builder.validate(xml)
      assert error.kind == :unsupported
      assert error.message =~ "no FA schema"
    end

    test "a schema path that does not exist names the path" do
      xml = document("<P_1>2026-09-01</P_1><P_2>FV/1</P_2>")

      assert {:error, error} = Builder.validate(xml, schema: "test/support/fixtures/nope.xsd")
      assert error.kind == :unsupported
      assert error.message =~ "nope.xsd"
    end

    test "rejects malformed XML as a validation error rather than exiting" do
      assert {:error, error} = Builder.validate("<Faktura", schema: @mini_schema)
      assert error.kind == :validation
      assert error.message =~ "not well-formed"
    end

    # `:xmerl_xsd.process_schema/1` does not confine itself to `{:error, _}` — it
    # exits. Both shapes below escaped as process exits, breaking validate/2's
    # contract, and both are ordinary misconfigurations: the wrong path in
    # `:fa_schema`, a truncated download of the 450 KB government file, or an HTTP
    # error page saved as `.xsd`.
    test "a file that is well-formed XML but not a schema is an error, not an exit" do
      path = write_temp("<hello>not a schema</hello>")

      assert {:error, error} = Builder.validate("<Faktura/>", schema: path)
      assert error.kind == :unsupported
      assert error.message =~ "could not be compiled"
      assert error.message =~ Path.basename(path)
    end

    # OTP's scanner reports this one to the log itself, and `:xmerl_xsd` rejects
    # `quiet: true` as an unknown option, so the report cannot be turned off —
    # only kept out of the suite's output.
    @tag :capture_log
    test "a file that is not XML at all is an error, not an exit" do
      path = write_temp("this is not xml{{{")

      assert {:error, error} = Builder.validate("<Faktura/>", schema: path)
      assert error.kind == :unsupported
      assert error.message =~ "could not be compiled"
    end

    test "a schema that fails to compile does not leave the caller unable to retry" do
      bad = write_temp("<hello>not a schema</hello>")
      xml = document("<P_1>2026-09-01</P_1><P_2>FV/1</P_2>")

      assert {:error, %{kind: :unsupported}} = Builder.validate(xml, schema: bad)

      # The failed compile must not poison the process it happened in.
      assert :ok = Builder.validate(xml, schema: @mini_schema)
    end

    # A compiled `:xmerl_xsd` schema lives in an ETS table owned by whoever
    # compiled it, so caching one across processes turns valid documents into
    # invalid ones — silently, as a wrong answer rather than an error. This is the
    # regression test for the day someone adds that cache back.
    test "validates correctly from separate processes" do
      xml = document("<P_1>2026-09-01</P_1><P_2>FV/1</P_2>")

      results =
        [xml, xml, xml]
        |> Task.async_stream(&Builder.validate(&1, schema: @mini_schema))
        |> Enum.map(fn {:ok, result} -> result end)

      assert results == [:ok, :ok, :ok]
    end
  end
end
