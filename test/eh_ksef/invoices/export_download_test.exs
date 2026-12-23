defmodule EhKsef.Invoices.ExportDownloadTest do
  @moduledoc """
  Exercises the export download path end to end: build a real ZIP, encrypt it the
  way KSeF does, split it into parts, and check the library reassembles, verifies
  and decrypts it.
  """

  use EhKsef.Case, async: true

  alias EhKsef.Invoices
  alias EhKsef.Invoices.Export

  @invoice_a ~s(<?xml version="1.0"?><Faktura><P_2>FV/2026/09/001</P_2></Faktura>)
  @invoice_b ~s(<?xml version="1.0"?><Faktura><P_2>FV/2026/09/002</P_2></Faktura>)

  setup %{config: config} do
    {certificate, _key} = EhKsef.KeyStore.Static.self_signed(:symmetric_key_encryption)
    :ok = EhKsef.KeyStore.Static.put_certificates([certificate])
    config = %{config | key_store: EhKsef.KeyStore.Static}

    {:ok, encryption} = EhKsef.Crypto.generate_encryption(config, certificate)

    {:ok,
     config: config,
     encryption: encryption,
     session: %EhKsef.Session{access_token: "access-token"}}
  end

  defp build_archive(entries) do
    files = Enum.map(entries, fn {name, content} -> {String.to_charlist(name), content} end)
    {:ok, {_name, archive}} = :zip.create(~c"package.zip", files, [:memory])

    archive
  end

  # `:erl_tar` has no in-memory writer, so the package is built through a temporary
  # file and read back.
  defp build_tar_gz(entries) do
    files = Enum.map(entries, fn {name, content} -> {String.to_charlist(name), content} end)
    path = Path.join(System.tmp_dir!(), "ksef-#{System.unique_integer([:positive])}.tar.gz")

    :ok = :erl_tar.create(String.to_charlist(path), files, [:compressed])
    archive = File.read!(path)
    File.rm!(path)

    archive
  end

  defp sha256(content), do: :sha256 |> :crypto.hash(content) |> Base.encode64()

  # Splits the *plaintext* archive into parts and encrypts each one independently,
  # which is what KSeF does: "Każda część jest zaszyfrowana algorytmem AES-256-CBC".
  # That is why every part carries a hash for its ciphertext and for its plaintext.
  defp package(config, encryption, archive, count) do
    chunk = div(byte_size(archive), count) + 1

    archive
    |> chunk_binary(chunk)
    |> Enum.with_index(1)
    |> Enum.map(fn {plain_chunk, ordinal} ->
      {:ok, encrypted_chunk} = EhKsef.Crypto.encrypt(config, plain_chunk, encryption)

      %{
        ordinal: ordinal,
        url: "https://storage.example/part/#{ordinal}",
        content: encrypted_chunk,
        encrypted_hash: sha256(encrypted_chunk),
        hash: sha256(plain_chunk)
      }
    end)
  end

  defp chunk_binary(binary, size) when byte_size(binary) <= size, do: [binary]

  defp chunk_binary(binary, size) do
    <<head::binary-size(^size), rest::binary>> = binary
    [head | chunk_binary(rest, size)]
  end

  defp export_struct(parts, opts \\ []) do
    %Export{
      reference_number: "20260901-EX-ABC",
      status_code: 200,
      encryption: Keyword.get(opts, :encryption),
      truncated?: Keyword.get(opts, :truncated?, false),
      last_permanent_storage_date: Keyword.get(opts, :last_permanent_storage_date),
      parts:
        Enum.map(parts, fn part ->
          %{
            ordinal: part.ordinal,
            name: "part_#{part.ordinal}",
            method: "GET",
            url: part.url,
            size: nil,
            hash: Keyword.get(opts, :plaintext_hash, part.hash),
            encrypted_size: byte_size(part.content),
            encrypted_hash: part.encrypted_hash,
            expires_at: nil
          }
        end)
    }
  end

  defp stub_parts(parts) do
    by_url = Map.new(parts, &{&1.url, &1.content})

    stub_with(fn conn ->
      url = "https://storage.example" <> conn.request_path
      content = Map.fetch!(by_url, url)

      Conn.send_resp(conn, 200, content)
    end)
  end

  describe "download_export/3" do
    test "reassembles, decrypts and unpacks the package", ctx do
      archive =
        build_archive([
          {"5265877635-20260901-01ABCDEF1234-7A.xml", @invoice_a},
          {"5265877635-20260901-01ABCDEF5678-9B.xml", @invoice_b}
        ])

      parts = package(ctx.config, ctx.encryption, archive, 3)
      stub_parts(parts)

      assert {:ok, downloaded} =
               Invoices.download_export(
                 ctx.config,
                 export_struct(parts, encryption: ctx.encryption)
               )

      assert map_size(downloaded.invoices) == 2
      assert downloaded.invoices["5265877635-20260901-01ABCDEF1234-7A"] == @invoice_a
      assert downloaded.invoices["5265877635-20260901-01ABCDEF5678-9B"] == @invoice_b
      refute downloaded.truncated?
    end

    test "unpacks a tar.gz package, which export/4 also offers", ctx do
      archive =
        build_tar_gz([
          {"5265877635-20260901-01ABCDEF1234-7A.xml", @invoice_a},
          {"5265877635-20260901-01ABCDEF5678-9B.xml", @invoice_b}
        ])

      parts = package(ctx.config, ctx.encryption, archive, 2)
      stub_parts(parts)

      assert {:ok, downloaded} =
               Invoices.download_export(
                 ctx.config,
                 export_struct(parts, encryption: ctx.encryption)
               )

      assert downloaded.invoices["5265877635-20260901-01ABCDEF1234-7A"] == @invoice_a
      assert downloaded.invoices["5265877635-20260901-01ABCDEF5678-9B"] == @invoice_b
    end

    test "decodes _metadata.json alongside the invoices", ctx do
      metadata =
        Jason.encode!(%{
          "invoices" => [
            %{
              "ksefNumber" => "5265877635-20260901-01ABCDEF1234-7A",
              "invoiceNumber" => "FV/2026/09/001",
              "grossAmount" => 1230.0
            }
          ]
        })

      archive =
        build_archive([
          {"_metadata.json", metadata},
          {"5265877635-20260901-01ABCDEF1234-7A.xml", @invoice_a}
        ])

      parts = package(ctx.config, ctx.encryption, archive, 1)
      stub_parts(parts)

      assert {:ok, downloaded} =
               Invoices.download_export(
                 ctx.config,
                 export_struct(parts, encryption: ctx.encryption)
               )

      # The metadata file must not be mistaken for an invoice.
      assert map_size(downloaded.invoices) == 1
      assert [entry] = downloaded.metadata
      assert entry.invoice_number == "FV/2026/09/001"
    end

    test "reassembles parts in ordinal order, not arrival order", ctx do
      archive = build_archive([{"a.xml", String.duplicate("<x/>", 5_000)}])
      parts = package(ctx.config, ctx.encryption, archive, 4)
      stub_parts(parts)

      shuffled = export_struct(Enum.reverse(parts), encryption: ctx.encryption)

      assert {:ok, downloaded} =
               Invoices.download_export(ctx.config, shuffled)

      assert map_size(downloaded.invoices) == 1
    end

    test "rejects a corrupted download before attempting to decrypt it", ctx do
      archive = build_archive([{"a.xml", @invoice_a}])
      parts = package(ctx.config, ctx.encryption, archive, 1)

      corrupted = Enum.map(parts, &%{&1 | content: :binary.copy(<<0>>, byte_size(&1.content))})
      stub_parts(corrupted)

      assert {:error, %EhKsef.Error{kind: :crypto, message: message}} =
               Invoices.download_export(
                 ctx.config,
                 export_struct(parts, encryption: ctx.encryption)
               )

      # Reported as corruption, not as a decryption failure.
      assert message =~ "encrypted content"
      assert message =~ "corrupt"
    end

    test "verifies the plaintext hash too", ctx do
      archive = build_archive([{"a.xml", @invoice_a}])
      parts = package(ctx.config, ctx.encryption, archive, 1)
      stub_parts(parts)

      export =
        export_struct(parts,
          plaintext_hash: sha256("something else entirely"),
          encryption: ctx.encryption
        )

      assert {:error, %EhKsef.Error{kind: :crypto, message: message}} =
               Invoices.download_export(ctx.config, export)

      assert message =~ "decrypted content"
    end

    test "fails cleanly when the key is wrong", ctx do
      archive = build_archive([{"a.xml", @invoice_a}])
      parts = package(ctx.config, ctx.encryption, archive, 1)
      stub_parts(parts)

      other = %{ctx.encryption | key: :crypto.strong_rand_bytes(32)}

      assert {:error, %EhKsef.Error{kind: :crypto}} =
               Invoices.download_export(ctx.config, export_struct(parts, encryption: other))
    end

    test "reports truncation rather than returning a partial result silently", ctx do
      archive = build_archive([{"a.xml", @invoice_a}])
      parts = package(ctx.config, ctx.encryption, archive, 1)
      stub_parts(parts)

      export =
        export_struct(parts,
          truncated?: true,
          last_permanent_storage_date: ~U[2026-09-15 12:00:00Z],
          encryption: ctx.encryption
        )

      assert {:ok, downloaded} = Invoices.download_export(ctx.config, export)
      assert downloaded.truncated?

      assert Export.resume_from(export, :permanent_storage) == ~U[2026-09-15 12:00:00Z]
    end

    test "surfaces a failed part download", ctx do
      stub_with(fn conn -> Conn.send_resp(conn, 403, "expired") end)

      export = %Export{
        reference_number: "r",
        status_code: 200,
        encryption: ctx.encryption,
        parts: [
          %{
            ordinal: 1,
            name: "part_1",
            method: "GET",
            url: "https://storage.example/part/1",
            size: nil,
            hash: nil,
            encrypted_size: nil,
            encrypted_hash: nil,
            expires_at: nil
          }
        ]
      }

      assert {:error, %EhKsef.Error{kind: :forbidden}} =
               Invoices.download_export(ctx.config, export)
    end

    test "refuses an export that carries no key rather than attempting the download", ctx do
      # KSeF does not store the key, so an export without one can never be
      # decrypted. Saying so beats downloading a gigabyte first and failing in
      # :crypto, which reads like corruption rather than a missing key.
      archive = build_archive([{"a.xml", @invoice_a}])
      parts = package(ctx.config, ctx.encryption, archive, 1)

      stub_with(fn _conn -> flunk("nothing should be downloaded without a key") end)

      assert {:error, %EhKsef.Error{kind: :validation, message: message}} =
               Invoices.download_export(ctx.config, export_struct(parts))

      assert message =~ "carries no encryption key"
    end
  end
end
