defmodule EhKsef.XMLTest do
  use ExUnit.Case, async: true

  alias EhKsef.Invoice.Builder
  alias EhKsef.Invoice.Parser
  alias EhKsef.Signer.Canonicalizer
  alias EhKsef.Signer.XmlDSig
  alias EhKsef.UPO

  @invoice File.read!("test/support/fixtures/fa3_sale.xml")
  @upo File.read!("test/support/fixtures/upo_session.xml")

  # Each one is refused on the declaration itself: none names a file that exists, so a
  # scanner that tried to read one would report a missing file instead.
  @declarations [
    bare: "<!DOCTYPE Faktura>",
    empty: "<!DOCTYPE Faktura []>",
    external: ~s(<!DOCTYPE Faktura SYSTEM "file:///nonexistent/a.dtd">),
    public: ~s(<!DOCTYPE Faktura PUBLIC "-//A//B" "http://127.0.0.1:1/a.dtd">),
    entity: ~s(<!DOCTYPE Faktura [<!ENTITY a "b">]>),
    external_entity: ~s(<!DOCTYPE Faktura [<!ENTITY a SYSTEM "file:///nonexistent/a">]>),
    parameter_entity: ~s(<!DOCTYPE Faktura [<!ENTITY % a SYSTEM "file:///nonexistent/a"> %a;]>),
    element: "<!DOCTYPE Faktura [<!ELEMENT Faktura ANY>]>",
    attribute: ~s(<!DOCTYPE Faktura [<!ATTLIST Faktura a CDATA "b">]>),
    after_comment: ~s(<!-- a --><!DOCTYPE Faktura SYSTEM "file:///nonexistent/a.dtd">)
  ]

  for {name, declaration} <- @declarations do
    describe "a document type declaration (#{name})" do
      @declaration declaration

      test "is refused by Invoice.Parser.parse/2" do
        assert {:error, %EhKsef.Error{kind: :validation} = error} =
                 Parser.parse(declare(@invoice, @declaration))

        assert error.message =~ "document type declaration"
      end

      test "gives no form code from Invoice.Parser.schema/1" do
        assert Parser.schema(@invoice) == :fa3
        assert Parser.schema(declare(@invoice, @declaration)) == nil
      end

      test "is refused by UPO.parse/1" do
        assert {:error, %EhKsef.Error{kind: :validation} = error} =
                 UPO.parse(declare(@upo, @declaration))

        assert error.message =~ "document type declaration"
      end

      test "is refused by Signer.Canonicalizer.parse/1" do
        assert {:error, %EhKsef.Error{kind: :signing} = error} =
                 Canonicalizer.parse(declare("<Faktura/>", @declaration))

        assert error.message =~ "document type declaration"
      end

      test "is refused by Invoice.Builder.validate/2" do
        assert {:error, %EhKsef.Error{kind: :validation} = error} =
                 Builder.validate(declare(@invoice, @declaration),
                   schema: "test/support/fixtures/mini_fa.xsd"
                 )

        assert error.message =~ "document type declaration"
      end
    end
  end

  test "a declaration in UTF-16 is refused too" do
    xml = ~s(<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE Faktura SYSTEM "a"><Faktura/>)
    utf16 = :unicode.characters_to_binary([0xFEFF, xml], :utf8, {:utf16, :big})

    assert {:error, %EhKsef.Error{message: message}} = Parser.parse(utf16)
    assert message =~ "document type declaration"
  end

  test "text that only looks like a declaration is read as text" do
    xml = "<Faktura><!-- <!DOCTYPE a> --><P_2><![CDATA[<!DOCTYPE a>]]></P_2></Faktura>"

    assert {:ok, %EhKsef.Invoice{raw_xml: ^xml}} = Parser.parse(xml)
  end

  describe "content after the root element" do
    # The scanner stops at the root's end and hands back the rest. Dropping it would call
    # a document read, or its signature verified, when part of it was never looked at.
    for {name, rest} <- [
          element: "<Faktura/>",
          text: "a",
          declaration: "<!DOCTYPE Faktura>"
        ] do
      @rest rest

      test "is refused by every parser (#{name})" do
        for {:error, error} <- [
              Parser.parse(@invoice <> @rest),
              UPO.parse(@upo <> @rest),
              Canonicalizer.parse("<Faktura/>" <> @rest),
              Builder.validate("<Faktura/>" <> @rest,
                schema: "test/support/fixtures/mini_fa.xsd"
              )
            ],
            reduce: 0 do
          count ->
            assert error.message =~ "after its root element"
            count + 1
        end
        |> then(&assert &1 == 4)
      end
    end

    test "may be white space, comments and processing instructions" do
      assert {:ok, _invoice} = Parser.parse(@invoice <> "\n<!-- a -->\n<?a b?>\n")
    end

    test "fails the verification of a signed document" do
      key = X509.PrivateKey.new_ec(:secp256r1)
      certificate = X509.Certificate.self_signed(key, "/C=PL/CN=Jan Kowalski")
      {:ok, signed} = XmlDSig.sign("<Root><A>1</A></Root>", key: key, certificate: certificate)

      assert :ok = XmlDSig.verify(signed, certificate)

      assert {:error, %EhKsef.Error{kind: :signing}} =
               XmlDSig.verify(signed <> "<Root><A>2</A></Root>", certificate)
    end
  end

  @tag :tmp_dir
  test "validation reads no schema that the document names", %{tmp_dir: dir} do
    schema = Path.join(dir, "open.xsd")
    named = Path.join(dir, "named.xsd")

    File.write!(schema, """
    <xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
      <xs:element name="Faktura"><xs:complexType><xs:sequence>
        <xs:any namespace="##any"/>
      </xs:sequence></xs:complexType></xs:element>
    </xs:schema>
    """)

    File.write!(named, """
    <xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:a">
      <xs:element name="A" type="xs:string"/>
    </xs:schema>
    """)

    xml = """
    <Faktura xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" \
    xsi:schemaLocation="urn:a #{named}"><a:A xmlns:a="urn:a">b</a:A></Faktura>
    """

    assert {:error, %EhKsef.Error{kind: :validation}} = Builder.validate(xml, schema: schema)
  end

  test "a document leaves no table behind, accepted or refused" do
    # `:ets.all/0` lists every process's tables, so only this process's are counted.
    owned = fn -> Enum.count(:ets.all(), &(:ets.info(&1, :owner) == self())) end
    before = owned.()

    assert {:ok, _invoice} = Parser.parse(@invoice)
    assert {:error, _error} = Parser.parse(declare(@invoice, @declarations[:element]))
    assert {:error, _error} = Parser.parse("<Faktura")

    assert owned.() == before
  end

  # Puts the declaration where XML allows it: after the XML declaration, before the root.
  defp declare(xml, declaration) do
    case Regex.run(~r/\A\s*<\?xml.*?\?>/s, xml) do
      [prolog] -> prolog <> declaration <> String.replace_prefix(xml, prolog, "")
      nil -> declaration <> xml
    end
  end
end
