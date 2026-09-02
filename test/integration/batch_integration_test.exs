defmodule EhKsef.BatchIntegrationTest do
  @moduledoc """
  Batch invoice sending against the real KSeF TEST environment.

  The batch path has two failure modes that no offline test can catch. The
  package's declared metadata must describe the *plaintext* archive while each
  part's must describe the *encrypted* bytes actually uploaded — get either wrong
  and KSeF rejects the whole session. And the upload URLs are presigned, so their
  method and headers have to be replayed verbatim; a helpfully-added header
  breaks the signature.
  """

  use EhKsef.IntegrationCase

  @moduletag timeout: :timer.minutes(15)

  setup_all %{config: config, nip: nip} do
    {session, ^nip} = authenticate!(config, nip)

    {:ok, session: session}
  end

  describe "sending a batch" do
    test "uploads a multi-invoice archive and collects a KSeF number for each",
         %{config: config, session: session, nip: nip} do
      numbers =
        Enum.map(1..3, fn index -> "BATCH/#{System.unique_integer([:positive])}/#{index}" end)

      invoices =
        Map.new(numbers, fn number ->
          {"#{number_to_name(number)}.xml", sample_invoice(nip, number: number)}
        end)

      archive = Sessions.build_archive(invoices)
      assert byte_size(archive) > 0

      # A fresh key per session, as the Ministry of Finance recommends.
      assert {:ok, encryption} = EhKsef.Crypto.generate_encryption(config)

      # Deliberately small parts, so the multi-part path is exercised rather than
      # the trivial single-part one.
      assert {:ok, parts} =
               Sessions.prepare_package(config, archive, encryption, part_size: 512)

      assert length(parts) > 1

      assert {:ok, sending} =
               Sessions.open_batch(config, session, archive, parts, encryption: encryption)

      assert is_binary(sending.reference_number)
      assert length(sending.upload_requests) == length(parts)

      # KSeF issues one presigned URL per declared part, in ordinal order.
      for {request, part} <- Enum.zip(sending.upload_requests, parts) do
        assert :ok = Sessions.upload_part(config, request, part.content)
      end

      assert :ok = Sessions.close_batch(config, session, sending)

      info =
        await!(
          fn -> Sessions.status(config, session, sending) end,
          fn info -> info.status_code >= 200 end,
          timeout: :timer.minutes(8),
          interval: 5_000
        )

      assert info.status_code in 200..299,
             "batch session failed: #{info.status_code} #{info.status_description}"

      # Every invoice in the archive must come back with a KSeF number.
      assert {:ok, accepted} = Sessions.invoices(config, session, sending)
      assert length(accepted) == length(numbers)

      returned = accepted |> Enum.map(& &1.invoice_number) |> Enum.sort()
      assert returned == Enum.sort(numbers)

      for invoice <- accepted do
        assert invoice.status_code in 200..299
        assert {:ok, _parts} = EhKsef.Invoice.Number.validate(invoice.ksef_number, nip: nip)
      end

      # And the collective UPO must confirm all of them.
      assert info.upo_reference_numbers != [], "the session produced no collective UPO"

      upo_xml =
        await!(
          fn ->
            case Sessions.session_upo(config, session, sending, hd(info.upo_reference_numbers)) do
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
      confirmed = EhKsef.UPO.ksef_numbers(upo)

      for invoice <- accepted do
        assert invoice.ksef_number in confirmed
      end
    end

    test "a single-part archive works too", %{config: config, session: session, nip: nip} do
      archive = Sessions.build_archive([sample_invoice(nip)])

      assert {:ok, encryption} = EhKsef.Crypto.generate_encryption(config)
      assert {:ok, [part] = parts} = Sessions.prepare_package(config, archive, encryption)

      assert {:ok, sending} =
               Sessions.open_batch(config, session, archive, parts, encryption: encryption)

      assert [request] = sending.upload_requests
      assert :ok = Sessions.upload_part(config, request, part.content)
      assert :ok = Sessions.close_batch(config, session, sending)

      info =
        await!(
          fn -> Sessions.status(config, session, sending) end,
          fn info -> info.status_code >= 200 end,
          timeout: :timer.minutes(8),
          interval: 5_000
        )

      assert info.status_code in 200..299,
             "batch session failed: #{info.status_code} #{info.status_description}"
    end
  end

  describe "rejection paths" do
    test "declaring a hash that does not match the upload is refused",
         %{config: config, session: session, nip: nip} do
      # This is the check that makes the plaintext/ciphertext distinction matter.
      archive = Sessions.build_archive([sample_invoice(nip)])

      assert {:ok, encryption} = EhKsef.Crypto.generate_encryption(config)
      assert {:ok, [part]} = Sessions.prepare_package(config, archive, encryption)

      tampered = %{part | hash: EhKsef.Crypto.file_metadata(config, "something else").hash}

      case Sessions.open_batch(config, session, archive, [tampered], encryption: encryption) do
        {:error, %Error{}} ->
          # Rejected at declaration time.
          :ok

        {:ok, sending} ->
          # Or accepted now and rejected once the bytes arrive; either is correct
          # behaviour on KSeF's side, and both mean the hash is really checked.
          [request] = sending.upload_requests
          upload = Sessions.upload_part(config, request, part.content)
          closed = Sessions.close_batch(config, session, sending)

          assert match?({:error, %Error{}}, upload) or match?({:error, %Error{}}, closed) or
                   session_failed?(config, session, sending),
                 "KSeF accepted a part whose declared hash did not match its bytes"
      end
    end
  end

  defp session_failed?(config, session, sending) do
    info =
      await!(
        fn -> Sessions.status(config, session, sending) end,
        fn info -> info.status_code >= 200 end,
        timeout: :timer.minutes(3),
        interval: 5_000
      )

    info.status_code >= 400
  end

  defp number_to_name(number), do: String.replace(number, "/", "-")
end
