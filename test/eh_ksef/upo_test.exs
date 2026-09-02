defmodule EhKsef.UPOTest do
  use ExUnit.Case, async: true

  doctest EhKsef.UPO

  alias EhKsef.UPO

  @fixture File.read!("test/support/fixtures/upo_session.xml")

  describe "parse/1 against a UPO shaped like the real thing" do
    # The element names below were wrong until an integration run against the
    # TEST environment produced a genuine UPO: the parser looked for
    # `NumerReferencyjny`, `NumerDokumentu` and `DataPrzyjeciaDokumentu`, none of
    # which exist in upo-v4-3.xsd. This fixture mirrors a real response.

    setup do: {:ok, upo: UPO.parse!(@fixture)}

    test "reads the session reference number", %{upo: upo} do
      assert upo.reference_number == "20260901-SO-4FA8AF5000-3DF1742AC3-6C"
    end

    test "reads the issuing authority, Polish characters intact", %{upo: upo} do
      assert upo.issuer == "Ministerstwo Finansów - Środowisko testowe (TE)"
    end

    test "reads every documented field of the confirmed invoice", %{upo: upo} do
      assert [entry] = upo.entries

      assert entry.ksef_number == "8664093032-20260902-087462000000-4D"
      assert entry.invoice_number == "E2E/2"
      assert entry.seller_nip == "8664093032"
      assert entry.issue_date == ~D[2026-09-01]
      assert entry.invoice_hash == "618v6xAv/8XswFDC90l28zs+xTrWBCItUBCvLq9keLY="
      assert %DateTime{} = entry.acceptance_date
      assert %DateTime{} = entry.submitted_at
    end

    test "exposes the KSeF numbers it confirms", %{upo: upo} do
      assert UPO.ksef_numbers(upo) == ["8664093032-20260902-087462000000-4D"]
    end

    test "keeps the original XML, which is the legal artifact", %{upo: upo} do
      assert upo.raw_xml == @fixture
    end
  end

  describe "parse/1 with a collective UPO" do
    test "returns one entry per confirmed invoice" do
      documents =
        Enum.map_join(1..3, fn index ->
          "<Dokument><NumerKSeFDokumentu>5265877635-20260901-01ABCDEF12#{index}#{index}-7A</NumerKSeFDokumentu>" <>
            "<NumerFaktury>FV/#{index}</NumerFaktury></Dokument>"
        end)

      xml =
        ~s(<Potwierdzenie><NumerReferencyjnySesji>20260901-SO-ABC</NumerReferencyjnySesji>#{documents}</Potwierdzenie>)

      assert {:ok, upo} = UPO.parse(xml)
      assert length(upo.entries) == 3
      assert Enum.map(upo.entries, & &1.invoice_number) == ["FV/1", "FV/2", "FV/3"]
    end
  end

  describe "parse/1 with malformed input" do
    test "reports a parse failure rather than raising" do
      assert {:error, %EhKsef.Error{}} = UPO.parse("<Potwierdzenie><unclosed>")
    end
  end
end
