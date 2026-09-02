defmodule EhKsef.InvoicesIntegrationTest do
  @moduledoc """
  The full invoice round trip against the real KSeF TEST environment: build FA(3)
  XML, encrypt it, send it, wait for KSeF to accept it, collect the UPO, then find
  the same invoice again through the query and export paths.

  This is the only test that proves the crypto is right *end to end*. AES-256-CBC
  with PKCS#7 padding and an RSA-OAEP-wrapped session key can round-trip perfectly
  in a unit test and still be rejected by KSeF if the padding, the key wrapping or
  the declared hashes disagree with what the server expects. Here, the server is
  the judge.
  """

  use EhKsef.IntegrationCase

  @moduletag timeout: :timer.minutes(15)

  setup_all %{config: config, nip: nip} do
    {session, ^nip} = authenticate!(config, nip)

    {:ok, session: session}
  end

  describe "sending an invoice" do
    test "sends FA(3), collects the UPO, and finds it again",
         %{config: config, session: session, nip: nip} do
      # --- open an interactive session ------------------------------------
      assert {:ok, sending} = Sending.open_interactive(config, session, form_code: :fa3)
      assert is_binary(sending.reference_number)
      assert sending.encryption.key
      on_exit(fn -> Sending.close(config, session, sending) end)

      # --- send one invoice ------------------------------------------------
      number = "E2E/#{System.unique_integer([:positive])}"
      xml = sample_invoice(nip, number: number)

      assert {:ok, submitted} = Sending.send_invoice(config, session, sending, xml)
      assert is_binary(submitted.reference_number)

      # --- wait for KSeF to accept it --------------------------------------
      accepted =
        await!(
          fn -> Sending.invoice_status(config, session, sending, submitted.reference_number) end,
          fn status -> status.status_code >= 200 end,
          timeout: :timer.minutes(5),
          interval: 3_000
        )

      assert accepted.status_code in 200..299, """
      KSeF rejected the invoice: #{accepted.status_code} #{accepted.status_description}

      #{Enum.map_join(accepted.errors, "\n", &("  - " <> &1))}
      """

      assert ksef_number = accepted.ksef_number
      assert {:ok, _parsed} = EhKsef.Invoice.Number.validate(ksef_number, nip: nip)

      # --- the UPO, which is the legal proof of receipt ---------------------
      assert :ok = Sending.close(config, session, sending)

      upo_xml =
        await!(
          fn ->
            case Sending.invoice_upo(config, session, sending, ksef_number, by: :ksef_number) do
              {:ok, xml} -> {:ok, xml}
              {:error, %Error{kind: :not_found}} -> {:ok, nil}
              other -> other
            end
          end,
          &is_binary/1,
          timeout: :timer.minutes(5),
          interval: 5_000
        )

      assert {:ok, upo} = EhKsef.UPO.parse(upo_xml)
      assert ksef_number in EhKsef.UPO.ksef_numbers(upo)

      assert entry = Enum.find(upo.entries, &(&1.ksef_number == ksef_number))
      assert entry.invoice_number == number
      assert entry.seller_nip == nip
      assert %DateTime{} = entry.acceptance_date

      # --- fetch it back by KSeF number -------------------------------------
      assert {:ok, fetched} = Invoices.get(config, session, ksef_number)
      assert {:ok, invoice} = EhKsef.Invoice.Parser.parse(fetched)
      assert invoice.number == number
      assert invoice.seller.nip == nip

      # --- and find it through the metadata query ---------------------------
      filters = [
        subject_type: :subject1,
        date_type: :invoicing,
        date_from: DateTime.add(DateTime.utc_now(), -1, :hour),
        date_to: DateTime.add(DateTime.utc_now(), 1, :hour)
      ]

      metadata =
        await!(
          fn -> Invoices.query_metadata(config, session, filters) end,
          fn page -> Enum.any?(page.invoices, &(&1.ksef_number == ksef_number)) end,
          timeout: :timer.minutes(3),
          interval: 5_000
        )

      assert found = Enum.find(metadata.invoices, &(&1.ksef_number == ksef_number))
      assert found.invoice_number == number
      assert Decimal.equal?(found.gross_amount, Decimal.new("123.00"))
    end
  end

  describe "exporting an encrypted package" do
    @describetag timeout: :timer.minutes(15)

    test "starts an export and decrypts what comes back",
         %{config: config, session: session} do
      filters = [
        subject_type: :subject1,
        date_type: :permanent_storage,
        date_from: DateTime.add(DateTime.utc_now(), -7, :day)
      ]

      assert {:ok, export} = Invoices.export(config, session, filters)

      assert is_binary(export.reference_number)
      assert %EhKsef.Crypto.Encryption{} = export.encryption

      completed =
        await!(
          fn -> Invoices.export_status(config, session, export) end,
          fn export -> export.status_code >= 200 end,
          timeout: :timer.minutes(10),
          interval: 5_000
        )

      assert completed.status_code in 200..299,
             "export failed: #{completed.status_code} #{completed.status_description}"

      if completed.parts == [] do
        # Nothing in permanent storage yet for a NIP minted minutes ago. The
        # export still had to succeed, which is what this test is really about.
        assert completed.invoice_count in [0, nil]
      else
        # The real assertion: our AES-256-CBC/RSA-OAEP envelope agrees with the
        # server's. A wrong key, IV or padding fails here and nowhere else.
        assert {:ok, package} = Invoices.download_export(config, completed)

        assert map_size(package.invoices) > 0
        assert is_list(package.metadata)
        assert is_boolean(package.truncated?)

        for {ksef_number, xml} <- package.invoices do
          assert {:ok, _parts} = EhKsef.Invoice.Number.validate(ksef_number)
          assert xml =~ "<Faktura"
          # Decryption produced well-formed XML, not plausible-looking noise.
          assert {:ok, invoice} = EhKsef.Invoice.Parser.parse(xml)
          assert is_binary(invoice.number)
        end

        # The package's own metadata must agree with the invoices it carries.
        metadata_numbers = MapSet.new(package.metadata, & &1.ksef_number)

        assert package.invoices
               |> Map.keys()
               |> MapSet.new()
               |> MapSet.subset?(metadata_numbers)
      end
    end
  end
end
