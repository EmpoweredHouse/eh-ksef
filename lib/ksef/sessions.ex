defmodule KSeF.Sessions do
  @moduledoc """
  Sending invoices to KSeF, through an interactive or a batch session.

  ## Which session to use

  | | Interactive | Batch |
  | --- | --- | --- |
  | Invoices | one at a time | one archive |
  | Best for | as they are issued | bulk migration, end-of-day runs |
  | Lifetime | 12 hours | until closed |
  | Upload | inline in the request | to presigned URLs |

  ## The interactive flow

      {:ok, sending} = KSeF.Sessions.open_online(config, session)

      {:ok, submitted} = KSeF.Sessions.send_invoice(config, session, sending, invoice_xml)

      :ok = KSeF.Sessions.close(config, session, sending)
      {:ok, info} = KSeF.Sessions.await(config, session, sending)
      {:ok, upo} = KSeF.Sessions.session_upo(config, session, sending, hd(info.upo_reference_numbers))

  ## Acceptance is not success

  `send_invoice/5` returning `{:ok, _}` means KSeF *accepted the document for
  processing*, not that the invoice is valid. Validation happens asynchronously and
  can reject it minutes later. The KSeF number appears only once it passes — so
  check `invoices/4` or `invoice_status/4` before telling anyone the invoice was
  issued.

  ## Encryption

  Invoices are encrypted before they leave your machine, with an AES key sealed for
  the Ministry of Finance. `open_online/3` generates one per session by default;
  keep the returned `KSeF.Crypto.Encryption` if you want to reuse it, and prefer a
  fresh key per session, as the Ministry recommends.

  ## Reference

    * [Sesja interaktywna](https://github.com/CIRFMF/ksef-api/blob/main/sesja-interaktywna.md)
    * [Sesja wsadowa](https://github.com/CIRFMF/ksef-api/blob/main/sesja-wsadowa.md)
    * [Status wysyłki i UPO](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Status-wysylki-i-UPO)
  """

  alias KSeF.Crypto.Encryption
  alias KSeF.HTTP.{Request, Response}
  alias KSeF.Session
  alias KSeF.Sessions.{InvoiceStatus, SessionInfo}

  @default_poll_interval 3_000
  @default_timeout 300_000

  @typedoc """
  An open sending session.

    * `:encryption` — the key its invoices are encrypted with. Needed for every
      subsequent `send_invoice/5`.
    * `:upload_requests` — for a batch session, where to `PUT` each package part.
  """
  @type sending_session :: %{
          reference_number: KSeF.Types.reference_number(),
          valid_until: DateTime.t() | nil,
          encryption: Encryption.t(),
          upload_requests: [map()]
        }

  @doc """
  Opens an interactive session for sending invoices one at a time.

  Calls `POST /sessions/online`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Wysylka-interaktywna/paths/~1sessions~1online/post)).
  Requires `InvoiceWrite`, `PefInvoiceWrite` or `EnforcementOperations`.

  Opening is cheap and synchronous, and many sessions may be open at once under one
  authentication. A session lives 12 hours (`KSeF.Limits.online_session_ttl/0`),
  after which it closes itself.

  ## Options

    * `:form_code` — `:fa3` (default), `:fa2`, `:fa_pef3`, `:fa_kor_pef3` or `:fa_rr`.
      Checked against the environment: FA(2) exists only on TEST, and sending it
      elsewhere fails at session open, which is a confusing place to find out.
    * `:encryption` — a `KSeF.Crypto.Encryption`. Generated if omitted.

  ## Examples

      {:ok, sending} = KSeF.Sessions.open_online(config, session, form_code: :fa3)
      sending.reference_number
  """
  @spec open_online(KSeF.Config.t(), Session.t(), keyword()) ::
          {:ok, sending_session()} | {:error, KSeF.Error.t()}
  def open_online(%KSeF.Config{} = config, %Session{} = session, opts \\ []) do
    form_code = Keyword.get(opts, :form_code, :fa3)

    with :ok <- check_form_code(config, form_code),
         {:ok, encryption} <- resolve_encryption(config, opts) do
      body = %{
        "formCode" => form_code |> KSeF.FormCode.new() |> KSeF.FormCode.to_params(),
        "encryption" => Encryption.to_params(encryption)
      }

      "/sessions/online"
      |> Request.post(access_token: session.access_token, body: {:json, body})
      |> KSeF.HTTP.request(config)
      |> decode_session(encryption)
    end
  end

  @doc """
  Encrypts an invoice and submits it to an open interactive session.

  Calls `POST /sessions/online/{referenceNumber}/invoices`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Wysylka-interaktywna/paths/~1sessions~1online~1%7BreferenceNumber%7D~1invoices/post)).

  KSeF requires the size and SHA-256 of both the plaintext and the ciphertext, and
  verifies them; this computes all four.

  Returns the invoice's reference number. **That is not acceptance** — validation is
  asynchronous, and the KSeF number appears only once it passes. Check
  `invoice_status/4`.

  ## Options

    * `:offline_mode` — mark the invoice as issued in offline mode.
    * `:hash_of_corrected_invoice` — for a technical correction, the Base64 SHA-256
      of the invoice being corrected.

  ## Examples

      {:ok, submitted} = KSeF.Sessions.send_invoice(config, session, sending, invoice_xml)
      {:ok, status} = KSeF.Sessions.invoice_status(config, session, sending, submitted.reference_number)
  """
  @spec send_invoice(KSeF.Config.t(), Session.t(), sending_session(), iodata(), keyword()) ::
          {:ok, InvoiceStatus.t()} | {:error, KSeF.Error.t()}
  def send_invoice(
        %KSeF.Config{} = config,
        %Session{} = session,
        sending,
        invoice_xml,
        opts \\ []
      ) do
    plaintext = IO.iodata_to_binary(invoice_xml)

    with {:ok, ciphertext} <- KSeF.Crypto.encrypt(config, plaintext, sending.encryption) do
      invoice = KSeF.Crypto.file_metadata(config, plaintext)
      encrypted = KSeF.Crypto.file_metadata(config, ciphertext)

      body =
        KSeF.Util.compact(%{
          "invoiceHash" => invoice.hash,
          "invoiceSize" => invoice.size,
          "encryptedInvoiceHash" => encrypted.hash,
          "encryptedInvoiceSize" => encrypted.size,
          "encryptedInvoiceContent" => Base.encode64(ciphertext),
          "offlineMode" => Keyword.get(opts, :offline_mode),
          "hashOfCorrectedInvoice" => Keyword.get(opts, :hash_of_corrected_invoice)
        })

      "/sessions/online/#{sending.reference_number}/invoices"
      |> Request.post(access_token: session.access_token, body: {:json, body})
      |> KSeF.HTTP.request(config)
      |> decode_with(&InvoiceStatus.from_api/1)
    end
  end

  @doc """
  Closes an interactive session, which starts generation of its collective UPO.

  Calls `POST /sessions/online/{referenceNumber}/close`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Wysylka-interaktywna/paths/~1sessions~1online~1%7BreferenceNumber%7D~1close/post)).

  Close explicitly rather than letting the session time out: the UPO — your proof of
  issue — is only produced on close.

  ## Examples

      :ok = KSeF.Sessions.close(config, session, sending)
  """
  @spec close(KSeF.Config.t(), Session.t(), sending_session() | KSeF.Types.reference_number()) ::
          :ok | {:error, KSeF.Error.t()}
  def close(config, session, sending_or_reference)

  def close(%KSeF.Config{} = config, %Session{} = session, %{reference_number: reference}),
    do: close(config, session, reference)

  def close(%KSeF.Config{} = config, %Session{} = session, reference) when is_binary(reference) do
    "/sessions/online/#{reference}/close"
    |> Request.post(access_token: session.access_token)
    |> KSeF.HTTP.request(config)
    |> discard_body()
  end

  @doc """
  Opens a batch session for uploading an archive of invoices.

  Calls `POST /sessions/batch`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Wysylka-wsadowa/paths/~1sessions~1batch/post)).

  You declare the package up front — its size, hash, and the size and hash of every
  part — and KSeF replies with a presigned URL per part. Upload them with
  `upload_part/3`, then `close_batch/3`.

  `parts` must describe the **encrypted** bytes you will upload, while `archive` is
  the **plaintext** package — KSeF checks both. `prepare_package/4` produces the
  right shape; see its docs for why the two differ.

  ## Options

    * `:form_code` — as `open_online/3`.
    * `:encryption` — a `KSeF.Crypto.Encryption`. Generated if omitted.
    * `:compression` — `:zip` (default) or `:tar_gz`.
    * `:offline_mode` — mark the whole batch as issued offline.

  ## Examples

      {:ok, encryption} = KSeF.Crypto.generate_encryption(config)
      {:ok, parts} = KSeF.Sessions.prepare_package(config, archive, encryption)

      {:ok, sending} =
        KSeF.Sessions.open_batch(config, session, archive, parts, encryption: encryption)

      for {request, part} <- Enum.zip(sending.upload_requests, parts) do
        :ok = KSeF.Sessions.upload_part(config, request, part.content)
      end

      :ok = KSeF.Sessions.close_batch(config, session, sending)
  """
  @spec open_batch(KSeF.Config.t(), Session.t(), binary(), [map()], keyword()) ::
          {:ok, sending_session()} | {:error, KSeF.Error.t()}
  def open_batch(%KSeF.Config{} = config, %Session{} = session, archive, parts, opts \\ []) do
    form_code = Keyword.get(opts, :form_code, :fa3)

    with :ok <- check_form_code(config, form_code),
         {:ok, encryption} <- resolve_encryption(config, opts) do
      metadata = KSeF.Crypto.file_metadata(config, archive)

      body =
        KSeF.Util.compact(%{
          "formCode" => form_code |> KSeF.FormCode.new() |> KSeF.FormCode.to_params(),
          "batchFile" =>
            KSeF.Util.compact(%{
              "fileSize" => metadata.size,
              "fileHash" => metadata.hash,
              "compressionType" => opts |> Keyword.get(:compression, :zip) |> compression(),
              "fileParts" => Enum.map(parts, &part_params/1)
            }),
          "encryption" => Encryption.to_params(encryption),
          "offlineMode" => Keyword.get(opts, :offline_mode)
        })

      "/sessions/batch"
      |> Request.post(access_token: session.access_token, body: {:json, body})
      |> KSeF.HTTP.request(config)
      |> decode_session(encryption)
    end
  end

  @doc """
  Uploads one part of a batch package to the presigned URL KSeF supplied.

  The URL, method and headers all come from `open_batch/5`'s `:upload_requests`;
  they are used verbatim, because the signature covers them.

  ## Examples

      :ok = KSeF.Sessions.upload_part(config, request, part_bytes)
  """
  @spec upload_part(KSeF.Config.t(), map(), binary()) :: :ok | {:error, KSeF.Error.t()}
  def upload_part(%KSeF.Config{} = config, upload_request, content) do
    headers =
      upload_request
      |> Map.get("headers", %{})
      |> Enum.map(fn {name, value} -> {String.downcase(to_string(name)), to_string(value)} end)

    %Request{
      method: method(upload_request),
      path: "/batch-part",
      raw_url: Map.fetch!(upload_request, "url"),
      headers: headers,
      body: {:binary, content, "application/octet-stream"},
      idempotent?: false
    }
    |> KSeF.HTTP.request(config)
    |> discard_body()
  end

  @doc """
  Closes a batch session, which starts processing of the uploaded package.

  Calls `POST /sessions/batch/{referenceNumber}/close`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Wysylka-wsadowa/paths/~1sessions~1batch~1%7BreferenceNumber%7D~1close/post)).

  ## Examples

      :ok = KSeF.Sessions.close_batch(config, session, sending)
  """
  @spec close_batch(
          KSeF.Config.t(),
          Session.t(),
          sending_session() | KSeF.Types.reference_number()
        ) ::
          :ok | {:error, KSeF.Error.t()}
  def close_batch(config, session, sending_or_reference)

  def close_batch(%KSeF.Config{} = config, %Session{} = session, %{reference_number: reference}),
    do: close_batch(config, session, reference)

  def close_batch(%KSeF.Config{} = config, %Session{} = session, reference)
      when is_binary(reference) do
    "/sessions/batch/#{reference}/close"
    |> Request.post(access_token: session.access_token)
    |> KSeF.HTTP.request(config)
    |> discard_body()
  end

  @doc """
  Builds a ZIP archive from invoice XML documents.

  Batch sending takes one archive rather than one request per invoice. Entries are
  named `<index>.xml` unless you supply your own names.

  ## Examples

      archive = KSeF.Sessions.build_archive([invoice_xml, another_xml])

      archive = KSeF.Sessions.build_archive(%{"FV-1.xml" => xml, "FV-2.xml" => other})
  """
  @spec build_archive([iodata()] | %{optional(String.t()) => iodata()}) :: binary()
  def build_archive(invoices) when is_list(invoices) do
    invoices
    |> Enum.with_index(1)
    |> Map.new(fn {xml, index} -> {"#{index}.xml", xml} end)
    |> build_archive()
  end

  def build_archive(invoices) when is_map(invoices) do
    invoices
    |> Enum.sort_by(fn {name, _xml} -> name end)
    |> Enum.map(fn {name, xml} ->
      Zstream.entry(name, [IO.iodata_to_binary(xml)], coder: Zstream.Coder.Deflate)
    end)
    |> Zstream.zip()
    |> Enum.to_list()
    |> IO.iodata_to_binary()
  end

  @doc """
  Splits a plaintext archive into parts and encrypts each one, ready for `open_batch/5`.

  The protocol asks for two different things, which is easy to get wrong:

    * `batchFile.fileSize` and `fileHash` describe the **plaintext** archive;
    * each `fileParts[]` entry describes the **encrypted** part that is uploaded.

  So the archive is split first and each part encrypted separately — not encrypted
  whole and then split. This function returns both sets of metadata, and
  `open_batch/5` puts each in its right place.

  Parts are capped at `KSeF.Limits.batch_part_max_bytes/0`, measured before
  encryption; override with `:part_size`.

  ## Examples

      {:ok, encryption} = KSeF.Crypto.generate_encryption(config)
      {:ok, parts} = KSeF.Sessions.prepare_package(config, archive, encryption)

      {:ok, sending} = KSeF.Sessions.open_batch(config, session, archive, parts,
                         encryption: encryption)

      for {request, part} <- Enum.zip(sending.upload_requests, parts) do
        :ok = KSeF.Sessions.upload_part(config, request, part.content)
      end
  """
  @spec prepare_package(KSeF.Config.t(), binary(), Encryption.t(), keyword()) ::
          {:ok, [map()]} | {:error, KSeF.Error.t()}
  def prepare_package(%KSeF.Config{} = config, archive, %Encryption{} = encryption, opts \\ []) do
    size = Keyword.get(opts, :part_size, KSeF.Limits.batch_part_max_bytes())

    archive
    |> chunk(size)
    |> Enum.with_index(1)
    |> Enum.reduce_while({:ok, []}, fn {plaintext, ordinal}, {:ok, acc} ->
      case KSeF.Crypto.encrypt(config, plaintext, encryption) do
        {:ok, ciphertext} ->
          encrypted = KSeF.Crypto.file_metadata(config, ciphertext)
          plain = KSeF.Crypto.file_metadata(config, plaintext)

          part = %{
            ordinal: ordinal,
            content: ciphertext,
            size: encrypted.size,
            hash: encrypted.hash,
            plaintext_size: plain.size,
            plaintext_hash: plain.hash
          }

          {:cont, {:ok, [part | acc]}}

        {:error, _reason} = error ->
          {:halt, error}
      end
    end)
    |> case do
      {:ok, parts} -> {:ok, Enum.reverse(parts)}
      error -> error
    end
  end

  @doc """
  Splits a binary into parts and reports each one's size and SHA-256.

  A lower-level companion to `prepare_package/4`, for callers doing their own
  encryption. It does **not** encrypt, so the metadata it returns describes the
  bytes you passed in — pass already-encrypted parts, or the `fileParts` you
  declare will not match what you upload.

  ## Examples

      iex> config = KSeF.Config.new(environment: :test)
      iex> [part] = KSeF.Sessions.split_package(config, "hello")
      iex> {part.ordinal, part.size}
      {1, 5}
  """
  @spec split_package(KSeF.Config.t(), binary(), keyword()) :: [map()]
  def split_package(%KSeF.Config{} = config, package, opts \\ []) do
    size = Keyword.get(opts, :part_size, KSeF.Limits.batch_part_max_bytes())

    package
    |> chunk(size)
    |> Enum.with_index(1)
    |> Enum.map(fn {content, ordinal} ->
      metadata = KSeF.Crypto.file_metadata(config, content)

      %{ordinal: ordinal, content: content, size: metadata.size, hash: metadata.hash}
    end)
  end

  @doc """
  Returns the state of a sending session.

  Calls `GET /sessions/{referenceNumber}`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Status-wysylki-i-UPO)).

  ## Examples

      {:ok, info} = KSeF.Sessions.status(config, session, sending)
      info.failed_invoice_count
  """
  @spec status(KSeF.Config.t(), Session.t(), sending_session() | KSeF.Types.reference_number()) ::
          {:ok, SessionInfo.t()} | {:error, KSeF.Error.t()}
  def status(config, session, sending_or_reference)

  def status(%KSeF.Config{} = config, %Session{} = session, %{reference_number: reference}),
    do: status(config, session, reference)

  def status(%KSeF.Config{} = config, %Session{} = session, reference)
      when is_binary(reference) do
    "/sessions/#{reference}"
    |> Request.get(access_token: session.access_token)
    |> KSeF.HTTP.request(config)
    |> decode_with(&SessionInfo.from_api(&1, reference))
  end

  @doc """
  Polls until the session has finished processing, or the timeout passes.

  Blocks the calling process. Note that a session finishing successfully does not
  mean every invoice was accepted — check `:failed_invoice_count`.

  ## Options

    * `:timeout` — total wait, in milliseconds. Default `300_000`.
    * `:interval` — delay between polls. Default `3_000`.

  ## Examples

      :ok = KSeF.Sessions.close(config, session, sending)
      {:ok, info} = KSeF.Sessions.await(config, session, sending)
  """
  @spec await(
          KSeF.Config.t(),
          Session.t(),
          sending_session() | KSeF.Types.reference_number(),
          keyword()
        ) ::
          {:ok, SessionInfo.t()} | {:error, KSeF.Error.t()}
  def await(%KSeF.Config{} = config, %Session{} = session, sending, opts \\ []) do
    interval = Keyword.get(opts, :interval, @default_poll_interval)
    deadline = System.monotonic_time(:millisecond) + Keyword.get(opts, :timeout, @default_timeout)

    poll(config, session, sending, interval, deadline)
  end

  @doc """
  Lists the invoices submitted in a session and how each fared.

  Calls `GET /sessions/{referenceNumber}/invoices`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Status-wysylki-i-UPO)).

  ## Options

    * `:page_size`, `:page_offset` — paging.
    * `:failed_only` — use `GET .../invoices/failed`, which returns only rejections.

  ## Examples

      {:ok, statuses} = KSeF.Sessions.invoices(config, session, sending, failed_only: true)
      Enum.map(statuses, & &1.errors)
  """
  @spec invoices(
          KSeF.Config.t(),
          Session.t(),
          sending_session() | KSeF.Types.reference_number(),
          keyword()
        ) ::
          {:ok, [InvoiceStatus.t()]} | {:error, KSeF.Error.t()}
  def invoices(config, session, sending_or_reference, opts \\ [])

  def invoices(
        %KSeF.Config{} = config,
        %Session{} = session,
        %{reference_number: reference},
        opts
      ),
      do: invoices(config, session, reference, opts)

  def invoices(%KSeF.Config{} = config, %Session{} = session, reference, opts)
      when is_binary(reference) do
    suffix = if Keyword.get(opts, :failed_only, false), do: "/failed", else: ""

    query =
      KSeF.Util.compact(%{
        pageSize: Keyword.get(opts, :page_size),
        pageOffset: Keyword.get(opts, :page_offset)
      })

    "/sessions/#{reference}/invoices#{suffix}"
    |> Request.get(access_token: session.access_token, query: Enum.to_list(query))
    |> KSeF.HTTP.request(config)
    |> decode_with(&decode_invoice_list/1)
  end

  @doc """
  Returns the outcome for one invoice in a session.

  Calls `GET /sessions/{referenceNumber}/invoices/{invoiceReferenceNumber}`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Status-wysylki-i-UPO)).

  ## Examples

      {:ok, status} = KSeF.Sessions.invoice_status(config, session, sending, "20260901-EI-ABC")
      if KSeF.Sessions.InvoiceStatus.accepted?(status), do: status.ksef_number
  """
  @spec invoice_status(
          KSeF.Config.t(),
          Session.t(),
          sending_session() | KSeF.Types.reference_number(),
          KSeF.Types.reference_number()
        ) :: {:ok, InvoiceStatus.t()} | {:error, KSeF.Error.t()}
  def invoice_status(config, session, sending_or_reference, invoice_reference)

  def invoice_status(%KSeF.Config{} = config, %Session{} = s, %{reference_number: ref}, invoice),
    do: invoice_status(config, s, ref, invoice)

  def invoice_status(%KSeF.Config{} = config, %Session{} = session, reference, invoice)
      when is_binary(reference) do
    "/sessions/#{reference}/invoices/#{invoice}"
    |> Request.get(access_token: session.access_token)
    |> KSeF.HTTP.request(config)
    |> decode_with(&InvoiceStatus.from_api/1)
  end

  @doc """
  Downloads the UPO for one invoice — the official confirmation of receipt.

  Calls `GET /sessions/{referenceNumber}/invoices/{invoiceReferenceNumber}/upo`, or
  the `/invoices/ksef/{ksefNumber}/upo` variant when given a KSeF number
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Status-wysylki-i-UPO)).

  The UPO is the legal proof an invoice was issued. Returns raw XML; parse it with
  `KSeF.UPO.parse/1`.

  ## Options

    * `:by` — `:invoice_reference` (default) or `:ksef_number`.

  ## Examples

      {:ok, xml} = KSeF.Sessions.invoice_upo(config, session, sending, ksef_number, by: :ksef_number)
      {:ok, upo} = KSeF.UPO.parse(xml)
  """
  @spec invoice_upo(
          KSeF.Config.t(),
          Session.t(),
          sending_session() | KSeF.Types.reference_number(),
          String.t(),
          keyword()
        ) :: {:ok, binary()} | {:error, KSeF.Error.t()}
  def invoice_upo(config, session, sending_or_reference, identifier, opts \\ [])

  def invoice_upo(%KSeF.Config{} = config, %Session{} = s, %{reference_number: ref}, id, opts),
    do: invoice_upo(config, s, ref, id, opts)

  def invoice_upo(%KSeF.Config{} = config, %Session{} = session, reference, identifier, opts)
      when is_binary(reference) do
    path =
      case Keyword.get(opts, :by, :invoice_reference) do
        :ksef_number -> "/sessions/#{reference}/invoices/ksef/#{identifier}/upo"
        :invoice_reference -> "/sessions/#{reference}/invoices/#{identifier}/upo"
      end

    fetch_xml(config, session, path)
  end

  @doc """
  Downloads the collective UPO for a whole session.

  Calls `GET /sessions/{referenceNumber}/upo/{upoReferenceNumber}`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Status-wysylki-i-UPO)).

  The UPO reference numbers come from `status/3` once the session is closed and
  processed.

  ## Examples

      {:ok, info} = KSeF.Sessions.await(config, session, sending)
      {:ok, xml} = KSeF.Sessions.session_upo(config, session, sending, hd(info.upo_reference_numbers))
  """
  @spec session_upo(
          KSeF.Config.t(),
          Session.t(),
          sending_session() | KSeF.Types.reference_number(),
          KSeF.Types.reference_number()
        ) :: {:ok, binary()} | {:error, KSeF.Error.t()}
  def session_upo(config, session, sending_or_reference, upo_reference)

  def session_upo(%KSeF.Config{} = config, %Session{} = s, %{reference_number: ref}, upo),
    do: session_upo(config, s, ref, upo)

  def session_upo(%KSeF.Config{} = config, %Session{} = session, reference, upo)
      when is_binary(reference) do
    fetch_xml(config, session, "/sessions/#{reference}/upo/#{upo}")
  end

  @doc """
  Lists sending sessions for the current context.

  Calls `GET /sessions`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Status-wysylki-i-UPO)).

  ## Examples

      {:ok, body} = KSeF.Sessions.list(config, session, page_size: 10)
  """
  @spec list(KSeF.Config.t(), Session.t(), keyword()) :: {:ok, map()} | {:error, KSeF.Error.t()}
  def list(%KSeF.Config{} = config, %Session{} = session, opts \\ []) do
    query =
      KSeF.Util.compact(%{
        pageSize: Keyword.get(opts, :page_size),
        pageOffset: Keyword.get(opts, :page_offset)
      })

    "/sessions"
    |> Request.get(access_token: session.access_token, query: Enum.to_list(query))
    |> KSeF.HTTP.request(config)
    |> decode_with(&{:ok, &1})
  end

  # --- Private --------------------------------------------------------------

  @spec check_form_code(KSeF.Config.t(), term()) :: :ok | {:error, KSeF.Error.t()}
  defp check_form_code(%KSeF.Config{environment: environment}, form_code) do
    if KSeF.FormCode.supported?(form_code, environment) do
      :ok
    else
      {:error,
       KSeF.Error.new(
         :validation,
         "the #{inspect(form_code)} schema is accepted only on the TEST environment, " <>
           "not on #{inspect(environment)}"
       )}
    end
  end

  @spec resolve_encryption(KSeF.Config.t(), keyword()) ::
          {:ok, Encryption.t()} | {:error, KSeF.Error.t()}
  defp resolve_encryption(config, opts) do
    case Keyword.get(opts, :encryption) do
      %Encryption{} = encryption ->
        {:ok, encryption}

      nil ->
        with {:ok, certificate} <- KSeF.KeyStore.fetch(config, :symmetric_key_encryption) do
          KSeF.Crypto.generate_encryption(config, certificate)
        end
    end
  end

  @spec decode_session({:ok, Response.t()} | {:error, KSeF.Error.t()}, Encryption.t()) ::
          {:ok, sending_session()} | {:error, KSeF.Error.t()}
  defp decode_session({:ok, %Response{status: status, body: body}}, encryption)
       when status in 200..299 and is_map(body) do
    case body["referenceNumber"] do
      reference when is_binary(reference) ->
        {:ok,
         %{
           reference_number: reference,
           valid_until: KSeF.Util.parse_datetime(body["validUntil"]),
           encryption: encryption,
           upload_requests: Map.get(body, "partUploadRequests", [])
         }}

      _missing ->
        {:error, KSeF.Error.new(:api, "the session response has no `referenceNumber`", raw: body)}
    end
  end

  defp decode_session({:ok, %Response{} = response}, _encryption),
    do: {:error, KSeF.Error.from_response(response.status, response.body, response.headers)}

  defp decode_session({:error, _reason} = error, _encryption), do: error

  @spec poll(KSeF.Config.t(), Session.t(), term(), pos_integer(), integer()) ::
          {:ok, SessionInfo.t()} | {:error, KSeF.Error.t()}
  defp poll(config, session, sending, interval, deadline) do
    with {:ok, info} <- status(config, session, sending) do
      if SessionInfo.finished?(info) do
        {:ok, info}
      else
        wait(config, session, sending, interval, deadline, info)
      end
    end
  end

  @spec wait(KSeF.Config.t(), Session.t(), term(), pos_integer(), integer(), SessionInfo.t()) ::
          {:ok, SessionInfo.t()} | {:error, KSeF.Error.t()}
  defp wait(config, session, sending, interval, deadline, info) do
    remaining = deadline - System.monotonic_time(:millisecond)

    if remaining <= 0 do
      {:error,
       KSeF.Error.new(
         :timeout,
         "session #{info.reference_number} was still processing when the timeout elapsed; " <>
           "it may yet finish — poll KSeF.Sessions.status/3",
         reference_number: info.reference_number
       )}
    else
      Process.sleep(min(interval, remaining))
      poll(config, session, sending, interval, deadline)
    end
  end

  @spec fetch_xml(KSeF.Config.t(), Session.t(), String.t()) ::
          {:ok, binary()} | {:error, KSeF.Error.t()}
  defp fetch_xml(config, session, path) do
    request =
      Request.get(path,
        access_token: session.access_token,
        headers: [{"accept", "application/xml"}]
      )

    with {:ok, %Response{} = response} <- KSeF.HTTP.request(request, config) do
      case response do
        %Response{status: status, body: body} when status in 200..299 and is_binary(body) ->
          {:ok, body}

        %Response{status: status} when status in 200..299 ->
          {:error, KSeF.Error.new(:api, "expected XML, got a decoded body")}

        %Response{} ->
          {:error, KSeF.Error.from_response(response.status, response.body, response.headers)}
      end
    end
  end

  @spec decode_invoice_list(map()) :: {:ok, [InvoiceStatus.t()]} | {:error, KSeF.Error.t()}
  defp decode_invoice_list(body) do
    body
    |> Map.get("invoices", [])
    |> Enum.reduce_while({:ok, []}, fn entry, {:ok, acc} ->
      case InvoiceStatus.from_api(entry) do
        {:ok, status} -> {:cont, {:ok, [status | acc]}}
        {:error, _reason} = error -> {:halt, error}
      end
    end)
    |> case do
      {:ok, statuses} -> {:ok, Enum.reverse(statuses)}
      error -> error
    end
  end

  @spec part_params(map()) :: map()
  defp part_params(part),
    do: %{
      "ordinalNumber" => part.ordinal,
      "fileSize" => part.size,
      "fileHash" => part.hash
    }

  @spec method(map()) :: KSeF.HTTP.Request.method()
  defp method(upload_request) do
    case upload_request |> Map.get("method", "PUT") |> String.upcase() do
      "POST" -> :post
      _put -> :put
    end
  end

  @spec chunk(binary(), pos_integer()) :: [binary()]
  # Nothing to upload means no parts to declare; a zero-byte part would be
  # rejected by KSeF.
  defp chunk("", _size), do: []
  defp chunk(binary, size) when byte_size(binary) <= size, do: [binary]

  defp chunk(binary, size) do
    <<head::binary-size(size), rest::binary>> = binary
    [head | chunk(rest, size)]
  end

  @spec compression(KSeF.Types.compression()) :: String.t()
  defp compression(:zip), do: "Zip"
  defp compression(:tar_gz), do: "TarGz"

  @spec decode_with({:ok, Response.t()} | {:error, KSeF.Error.t()}, (map() -> term())) :: term()
  defp decode_with({:ok, %Response{status: status, body: body}}, decoder)
       when status in 200..299 and is_map(body),
       do: decoder.(body)

  defp decode_with({:ok, %Response{status: status, body: body}}, _decoder)
       when status in 200..299,
       do:
         {:error, KSeF.Error.new(:api, "expected a JSON object, got #{inspect(body, limit: 5)}")}

  defp decode_with({:ok, %Response{} = response}, _decoder),
    do: {:error, KSeF.Error.from_response(response.status, response.body, response.headers)}

  defp decode_with({:error, _reason} = error, _decoder), do: error

  @spec discard_body({:ok, Response.t()} | {:error, KSeF.Error.t()}) ::
          :ok | {:error, KSeF.Error.t()}
  defp discard_body({:ok, %Response{status: status}}) when status in 200..299, do: :ok

  defp discard_body({:ok, %Response{} = response}),
    do: {:error, KSeF.Error.from_response(response.status, response.body, response.headers)}

  defp discard_body({:error, _reason} = error), do: error
end
