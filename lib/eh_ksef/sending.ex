defmodule EhKsef.Sending do
  @moduledoc """
  Sending invoices to KSeF, through an interactive or a batch session.

  ## Which session to use

  | | Interactive | Batch |
  | --- | --- | --- |
  | Invoices | one at a time | one archive |
  | Best for | as they are issued | bulk migration, end-of-day runs |
  | Lifetime | 12 hours | until closed |
  | Upload | inline in the request | to presigned URLs |

  ## The short way

  `send_all/4` runs the whole interactive flow — open, send, close, wait, collect the
  UPO — and is what most callers want:

      {:ok, result} = EhKsef.Sending.send_all(config, session, [invoice_xml])

      result.accepted   #=> [%EhKsef.Sending.InvoiceStatus{ksef_number: "..."}]
      result.rejected   #=> []
      result.upo        #=> the collective UPO XML

  ## The long way

  Drive the steps yourself when you need to interleave other work, or send invoices
  as they are issued rather than in one go:

      {:ok, sending} = EhKsef.Sending.open_interactive(config, session)

      {:ok, submitted} = EhKsef.Sending.send_invoice(config, session, sending, invoice_xml)

      :ok = EhKsef.Sending.close(config, session, sending)
      {:ok, info} = EhKsef.Sending.await(config, session, sending)
      {:ok, upo} = EhKsef.Sending.session_upo(config, session, sending, hd(info.upo_reference_numbers))

  ## Acceptance is not success

  `send_invoice/5` returning `{:ok, _}` means KSeF *accepted the document for
  processing*, not that the invoice is valid. Validation happens asynchronously and
  can reject it minutes later. The KSeF number appears only once it passes — so
  check `invoices/4` or `invoice_status/4` before telling anyone the invoice was
  issued.

  ## Encryption

  Invoices are encrypted before they leave your machine, with an AES key sealed for
  the Ministry of Finance. A fresh key per session is generated for you and carried on
  the session — `EhKsef.Sending.Session`'s `:encryption` — or, for a batch, on the
  `EhKsef.Sending.Package`. You never have to pass the same key to two calls and keep
  them agreeing; that was possible once, and it failed silently.

  Nothing here needs the key after the session closes. An invoice *export* is the
  opposite — see `EhKsef.Invoices.export/4`.

  ## Reference

    * [Sesja interaktywna](https://github.com/CIRFMF/ksef-api/blob/main/sesja-interaktywna.md)
    * [Sesja wsadowa](https://github.com/CIRFMF/ksef-api/blob/main/sesja-wsadowa.md)
    * [Status wysyłki i UPO](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Status-wysylki-i-UPO)
  """

  alias EhKsef.Crypto.Encryption
  alias EhKsef.HTTP.{Request, Response}
  alias EhKsef.Sending.{InvoiceStatus, Package, Part, Status, UploadRequest}
  # `EhKsef.Sending.Session` is the sending session; `EhKsef.Session` is the
  # authentication session. Both appear in nearly every signature here, so neither
  # gets the bare name.
  alias EhKsef.Sending.Session, as: SendingSession
  alias EhKsef.Session

  @default_poll_interval 3_000
  @default_timeout 300_000

  @typedoc """
  The outcome of `send_all/4`: what KSeF accepted, what it rejected, and the UPO.
  """
  @type result :: %{
          session: SendingSession.t(),
          status: Status.t(),
          accepted: [InvoiceStatus.t()],
          rejected: [InvoiceStatus.t()],
          upo: binary() | nil
        }

  @doc """
  Opens an interactive session for sending invoices one at a time.

  Calls `POST /sessions/online`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Wysylka-interaktywna/paths/~1sessions~1online/post)).
  Requires `InvoiceWrite`, `PefInvoiceWrite` or `EnforcementOperations`.

  Opening is cheap and synchronous, and many sessions may be open at once under one
  authentication. A session lives 12 hours (`EhKsef.Limits.online_session_ttl/0`),
  after which it closes itself.

  ## Options

    * `:form_code` — `:fa3` (default), `:fa2`, `:fa_pef3`, `:fa_kor_pef3` or `:fa_rr`.
      Checked against the environment: FA(2) exists only on TEST, and sending it
      elsewhere fails at session open, which is a confusing place to find out.
    * `:encryption` — a `EhKsef.Crypto.Encryption`. Generated if omitted.

  ## Examples

      {:ok, sending} = EhKsef.Sending.open_interactive(config, session, form_code: :fa3)
      sending.reference_number
  """
  @spec open_interactive(EhKsef.Config.t(), Session.t(), keyword()) ::
          {:ok, SendingSession.t()} | {:error, EhKsef.Error.t()}
  def open_interactive(%EhKsef.Config{} = config, %Session{} = session, opts \\ []) do
    form_code = Keyword.get(opts, :form_code, :fa3)

    with :ok <- check_form_code(config, form_code),
         {:ok, encryption} <- resolve_encryption(config, opts) do
      body = %{
        "formCode" => form_code |> EhKsef.FormCode.new() |> EhKsef.FormCode.to_params(),
        "encryption" => Encryption.to_params(encryption)
      }

      "/sessions/online"
      |> Request.post(access_token: session.access_token, body: {:json, body})
      |> EhKsef.HTTP.request(config)
      |> decode_session(:interactive, encryption)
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

      {:ok, submitted} = EhKsef.Sending.send_invoice(config, session, sending, invoice_xml)
      {:ok, status} = EhKsef.Sending.invoice_status(config, session, sending, submitted.reference_number)
  """
  @spec send_invoice(
          EhKsef.Config.t(),
          Session.t(),
          SendingSession.t(),
          iodata(),
          keyword()
        ) :: {:ok, InvoiceStatus.t()} | {:error, EhKsef.Error.t()}
  def send_invoice(config, session, sending, invoice_xml, opts \\ [])

  # A session rebuilt with `Session.new/2` has no key, and encrypting with a key the
  # session never declared would be accepted and then fail to decrypt server-side.
  def send_invoice(
        %EhKsef.Config{},
        %Session{},
        %SendingSession{encryption: nil} = sending,
        _invoice_xml,
        _opts
      ) do
    {:error,
     EhKsef.Error.new(
       :validation,
       "session #{sending.reference_number} carries no encryption key, so nothing can be " <>
         "sent to it. A session rebuilt with EhKsef.Sending.Session.new/2 can be closed " <>
         "and queried, but only the process that opened it holds the key."
     )}
  end

  def send_invoice(
        %EhKsef.Config{} = config,
        %Session{} = session,
        %SendingSession{mode: :interactive} = sending,
        invoice_xml,
        opts
      ) do
    plaintext = IO.iodata_to_binary(invoice_xml)

    with {:ok, ciphertext} <- EhKsef.Crypto.encrypt(config, plaintext, sending.encryption) do
      invoice = EhKsef.Crypto.file_metadata(config, plaintext)
      encrypted = EhKsef.Crypto.file_metadata(config, ciphertext)

      body =
        EhKsef.Util.compact(%{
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
      |> EhKsef.HTTP.request(config)
      |> decode_with(&InvoiceStatus.from_api/1)
    end
  end

  def send_invoice(
        %EhKsef.Config{},
        %Session{},
        %SendingSession{mode: :batch} = sending,
        _invoice_xml,
        _opts
      ) do
    {:error,
     EhKsef.Error.new(
       :validation,
       "#{sending.reference_number} is a batch session; its invoices arrive as an " <>
         "uploaded package. Use open_interactive/3 to send them one at a time, or " <>
         "upload_parts/3 to upload this one's package."
     )}
  end

  @doc """
  Closes a sending session, which starts generation of its collective UPO.

  Calls `POST /sessions/online/{referenceNumber}/close` or
  `POST /sessions/batch/{referenceNumber}/close`, chosen by the session's `:mode`
  ([interactive](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Wysylka-interaktywna/paths/~1sessions~1online~1%7BreferenceNumber%7D~1close/post),
  [batch](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Wysylka-wsadowa/paths/~1sessions~1batch~1%7BreferenceNumber%7D~1close/post)).

  Close explicitly rather than letting the session time out: the UPO — your proof of
  issue — is only produced on close, and an abandoned session counts against the
  per-context cap until it expires.

  Unlike `status/3` and the UPO calls, this takes the session struct rather than a
  bare reference number: the two modes close at different endpoints, and a reference
  number alone cannot say which. If you only stored the reference, rebuild the handle
  with `EhKsef.Sending.Session.new/2`.

  ## Examples

      :ok = EhKsef.Sending.close(config, session, sending)

      # Closing a batch session opened in an earlier run.
      :ok = EhKsef.Sending.close(config, session, EhKsef.Sending.Session.new(:batch, reference))
  """
  @spec close(EhKsef.Config.t(), Session.t(), SendingSession.t()) ::
          :ok | {:error, EhKsef.Error.t()}
  def close(%EhKsef.Config{} = config, %Session{} = session, %SendingSession{} = sending) do
    "/sessions/#{segment(sending.mode)}/#{sending.reference_number}/close"
    |> Request.post(access_token: session.access_token)
    |> EhKsef.HTTP.request(config)
    |> discard_body()
  end

  @doc """
  Opens a batch session for uploading an archive of invoices.

  Calls `POST /sessions/batch`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Wysylka-wsadowa/paths/~1sessions~1batch/post)).

  You declare the package up front — its size, hash, and the size and hash of every
  part — and KSeF replies with a presigned URL per part. Upload them with
  `upload_parts/3`, then `close/3`.

  Takes a `EhKsef.Sending.Package` from `prepare_package/3`, which carries the
  archive metadata, the parts and **the key they were encrypted with**. That key and
  the one the session declares are necessarily the same, so the mismatch that used to
  be possible here — accepted upload, undecryptable package, failure minutes later —
  cannot happen.

  ## Options

    * `:form_code` — as `open_interactive/3`.
    * `:offline_mode` — mark the whole batch as issued offline.

  ## Examples

      {:ok, package} = EhKsef.Sending.build_package(config, [invoice_xml, other_xml])
      {:ok, sending} = EhKsef.Sending.open_batch(config, session, package)

      :ok = EhKsef.Sending.upload_parts(config, sending, package)
      :ok = EhKsef.Sending.close(config, session, sending)
  """
  @spec open_batch(EhKsef.Config.t(), Session.t(), Package.t(), keyword()) ::
          {:ok, SendingSession.t()} | {:error, EhKsef.Error.t()}
  def open_batch(
        %EhKsef.Config{} = config,
        %Session{} = session,
        %Package{} = package,
        opts \\ []
      ) do
    form_code = Keyword.get(opts, :form_code, :fa3)

    with :ok <- check_form_code(config, form_code) do
      body =
        EhKsef.Util.compact(%{
          "formCode" => form_code |> EhKsef.FormCode.new() |> EhKsef.FormCode.to_params(),
          "batchFile" => Package.to_params(package),
          "encryption" => Encryption.to_params(package.encryption),
          "offlineMode" => Keyword.get(opts, :offline_mode)
        })

      "/sessions/batch"
      |> Request.post(access_token: session.access_token, body: {:json, body})
      |> EhKsef.HTTP.request(config)
      |> decode_session(:batch, package.encryption)
    end
  end

  @doc """
  Uploads every part of a batch package to the URLs KSeF supplied.

  Pairs each `EhKsef.Sending.UploadRequest` on the session with the
  `EhKsef.Sending.Part` it was issued for, **by ordinal** rather than by list
  position, and stops at the first failure. Pairing by position was left to callers
  before, and a reordered list uploaded each part to the wrong URL — hashes then
  mismatched with nothing to say why.

  ## Examples

      {:ok, sending} = EhKsef.Sending.open_batch(config, session, package)
      :ok = EhKsef.Sending.upload_parts(config, sending, package)
  """
  @spec upload_parts(EhKsef.Config.t(), SendingSession.t(), Package.t()) ::
          :ok | {:error, EhKsef.Error.t()}
  def upload_parts(
        %EhKsef.Config{} = config,
        %SendingSession{} = sending,
        %Package{} = package
      ) do
    with {:ok, pairs} <- pair_parts(sending.upload_requests, package.parts) do
      Enum.reduce_while(pairs, :ok, &upload_pair(config, &1, &2))
    end
  end

  @spec upload_pair(EhKsef.Config.t(), {UploadRequest.t(), Part.t()}, :ok) ::
          {:cont, :ok} | {:halt, {:error, EhKsef.Error.t()}}
  defp upload_pair(config, {request, part}, :ok) do
    case upload_part(config, request, part.content) do
      :ok -> {:cont, :ok}
      {:error, _reason} = error -> {:halt, error}
    end
  end

  @doc """
  Uploads one part of a batch package to the presigned URL KSeF supplied.

  The URL, method and headers all come from `open_batch/4`'s `:upload_requests`;
  they are used verbatim, because the presigned signature covers them. Prefer
  `upload_parts/3`, which pairs requests with parts for you.

  ## Examples

      :ok = EhKsef.Sending.upload_part(config, request, part.content)
  """
  @spec upload_part(EhKsef.Config.t(), UploadRequest.t(), binary()) ::
          :ok | {:error, EhKsef.Error.t()}
  def upload_part(%EhKsef.Config{} = config, %UploadRequest{} = request, content)
      when is_binary(content) do
    %Request{
      method: request.method,
      path: "/batch-part",
      raw_url: request.url,
      headers: request.headers,
      body: {:binary, content, "application/octet-stream"},
      idempotent?: false
    }
    |> EhKsef.HTTP.request(config)
    |> discard_body()
  end

  @doc """
  Builds a ZIP archive from invoice XML documents.

  Batch sending takes one archive rather than one request per invoice. Entries are
  named `<index>.xml` unless you supply your own names.

  ## Examples

      archive = EhKsef.Sending.build_archive([invoice_xml, another_xml])

      archive = EhKsef.Sending.build_archive(%{"FV-1.xml" => xml, "FV-2.xml" => other})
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
  Builds a ZIP archive from invoices and prepares it for `open_batch/4`, in one step.

  The usual front door for batch sending: `build_archive/1` followed by
  `prepare_package/3`. Takes the same shapes `build_archive/1` does, and the same
  options `prepare_package/3` does.

  ## Examples

      {:ok, package} = EhKsef.Sending.build_package(config, [invoice_xml, other_xml])

      {:ok, package} =
        EhKsef.Sending.build_package(config, %{"FV-1.xml" => xml, "FV-2.xml" => other})
  """
  @spec build_package(
          EhKsef.Config.t(),
          [iodata()] | %{optional(String.t()) => iodata()},
          keyword()
        ) :: {:ok, Package.t()} | {:error, EhKsef.Error.t()}
  def build_package(%EhKsef.Config{} = config, invoices, opts \\ []),
    do: prepare_package(config, build_archive(invoices), opts)

  @doc """
  Splits a plaintext archive into parts and encrypts each one, ready for `open_batch/4`.

  The protocol asks for two different things, which is easy to get wrong:

    * `batchFile.fileSize` and `fileHash` describe the **plaintext** archive;
    * each `fileParts[]` entry describes the **encrypted** part that is uploaded.

  So the archive is split first and each part encrypted separately — not encrypted
  whole and then split, which would make the parts undecryptable on their own. The
  returned `EhKsef.Sending.Package` holds both sets of metadata *and* the key, and
  `open_batch/4` reads all three from it.

  Parts are capped at `EhKsef.Limits.batch_part_max_bytes/0`, measured before
  encryption; override with `:part_size`.

  ## Options

    * `:encryption` — a `EhKsef.Crypto.Encryption`. A fresh one is generated if
      omitted, and returned on the package.
    * `:part_size` — bytes per part, measured on the plaintext.
    * `:compression` — how `archive` was compressed: `:zip` (default) or `:tar_gz`.

  ## Examples

      {:ok, package} = EhKsef.Sending.prepare_package(config, archive)
      {:ok, sending} = EhKsef.Sending.open_batch(config, session, package)
      :ok = EhKsef.Sending.upload_parts(config, sending, package)
  """
  @spec prepare_package(EhKsef.Config.t(), binary(), keyword()) ::
          {:ok, Package.t()} | {:error, EhKsef.Error.t()}
  def prepare_package(%EhKsef.Config{} = config, archive, opts \\ []) when is_binary(archive) do
    size = Keyword.get(opts, :part_size, EhKsef.Limits.batch_part_max_bytes())

    with {:ok, encryption} <- resolve_encryption(config, opts),
         {:ok, parts} <- encrypt_parts(config, archive, encryption, size) do
      metadata = EhKsef.Crypto.file_metadata(config, archive)

      {:ok,
       %Package{
         encryption: encryption,
         size: metadata.size,
         hash: metadata.hash,
         compression: Keyword.get(opts, :compression, :zip),
         parts: parts
       }}
    end
  end

  @spec encrypt_parts(EhKsef.Config.t(), binary(), Encryption.t(), pos_integer()) ::
          {:ok, [Part.t()]} | {:error, EhKsef.Error.t()}
  defp encrypt_parts(config, archive, encryption, size) do
    archive
    |> chunk(size)
    |> Enum.with_index(1)
    |> Enum.reduce_while({:ok, []}, fn {plaintext, ordinal}, {:ok, acc} ->
      case EhKsef.Crypto.encrypt(config, plaintext, encryption) do
        {:ok, ciphertext} ->
          encrypted = EhKsef.Crypto.file_metadata(config, ciphertext)
          plain = EhKsef.Crypto.file_metadata(config, plaintext)

          part = %Part{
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

  A lower-level companion to `prepare_package/3`, for callers doing their own
  encryption. It does **not** encrypt, so the metadata it returns describes the
  bytes you passed in — pass already-encrypted parts, or the `fileParts` you
  declare will not match what you upload. The parts carry no plaintext metadata,
  because there is no separate plaintext to describe.

  ## Examples

      iex> config = EhKsef.Config.new(environment: :test)
      iex> [part] = EhKsef.Sending.split_package(config, "hello")
      iex> {part.ordinal, part.size, part.plaintext_hash}
      {1, 5, nil}
  """
  @spec split_package(EhKsef.Config.t(), binary(), keyword()) :: [Part.t()]
  def split_package(%EhKsef.Config{} = config, package, opts \\ []) do
    size = Keyword.get(opts, :part_size, EhKsef.Limits.batch_part_max_bytes())

    package
    |> chunk(size)
    |> Enum.with_index(1)
    |> Enum.map(fn {content, ordinal} ->
      metadata = EhKsef.Crypto.file_metadata(config, content)

      %Part{ordinal: ordinal, content: content, size: metadata.size, hash: metadata.hash}
    end)
  end

  @doc """
  Returns the state of a sending session.

  Calls `GET /sessions/{referenceNumber}`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Status-wysylki-i-UPO)).

  ## Examples

      {:ok, info} = EhKsef.Sending.status(config, session, sending)
      info.failed_invoice_count
  """
  @spec status(
          EhKsef.Config.t(),
          Session.t(),
          SendingSession.t() | EhKsef.Types.reference_number()
        ) ::
          {:ok, Status.t()} | {:error, EhKsef.Error.t()}
  def status(config, session, sending_or_reference)

  def status(%EhKsef.Config{} = config, %Session{} = session, %SendingSession{
        reference_number: reference
      }),
      do: status(config, session, reference)

  def status(%EhKsef.Config{} = config, %Session{} = session, reference)
      when is_binary(reference) do
    "/sessions/#{reference}"
    |> Request.get(access_token: session.access_token)
    |> EhKsef.HTTP.request(config)
    |> decode_with(&Status.from_api(&1, reference))
  end

  @doc """
  Polls until the session has finished processing, or the timeout passes.

  Blocks the calling process. Note that a session finishing successfully does not
  mean every invoice was accepted — check `:failed_invoice_count`.

  ## Options

    * `:timeout` — total wait, in milliseconds. Default `300_000`.
    * `:interval` — delay between polls. Default `3_000`.

  ## Examples

      :ok = EhKsef.Sending.close(config, session, sending)
      {:ok, info} = EhKsef.Sending.await(config, session, sending)
  """
  @spec await(
          EhKsef.Config.t(),
          Session.t(),
          SendingSession.t() | EhKsef.Types.reference_number(),
          keyword()
        ) ::
          {:ok, Status.t()} | {:error, EhKsef.Error.t()}
  def await(%EhKsef.Config{} = config, %Session{} = session, sending, opts \\ []) do
    interval = Keyword.get(opts, :interval, @default_poll_interval)
    deadline = System.monotonic_time(:millisecond) + Keyword.get(opts, :timeout, @default_timeout)

    poll(config, session, sending, interval, deadline)
  end

  @doc """
  Sends invoices through an interactive session and waits for the verdict on each.

  The whole flow in one call: open a session, submit every invoice, close it, wait
  for validation to finish, and fetch the collective UPO. Five steps in a specific
  order — the UPO exists only after the close, and the KSeF numbers only after
  validation — which is worth getting right once here rather than in every caller.

  Returns a map with:

    * `:accepted` / `:rejected` — one `EhKsef.Sending.InvoiceStatus` per invoice, split
      by verdict. A session can close successfully with some invoices rejected, so
      **check `:rejected` even on `{:ok, _}`**.
    * `:upo` — the collective UPO XML, your proof of issue. Store the XML, not just
      the parsed struct: the signature is what makes it evidence. `nil` if KSeF
      produced none, which happens when nothing was accepted.
    * `:status` — the final `EhKsef.Sending.Status`, with the counts KSeF reports.
    * `:session` — the sending session, for fetching per-invoice UPO afterwards.

  The session is closed even when sending or waiting fails, so a failure here does
  not leave a session counting against the per-context cap.

  ## Options

  Takes `open_interactive/3`'s options, plus `await/4`'s `:interval` and `:timeout`.

    * `:upo` — set `false` to skip fetching the collective UPO.

  ## Examples

      {:ok, result} = EhKsef.Sending.send_all(config, session, [invoice_xml])

      case result.rejected do
        [] -> {:ok, Enum.map(result.accepted, & &1.ksef_number)}
        rejected -> {:error, Enum.flat_map(rejected, & &1.errors)}
      end
  """
  @spec send_all(EhKsef.Config.t(), Session.t(), [iodata()], keyword()) ::
          {:ok, result()} | {:error, EhKsef.Error.t()}
  def send_all(%EhKsef.Config{} = config, %Session{} = session, invoices, opts \\ [])
      when is_list(invoices) do
    with {:ok, sending} <- open_interactive(config, session, opts) do
      # The close has to happen whatever the sends did: an abandoned session holds a
      # slot until it expires, and without a close there is never a UPO.
      result = submit_all(config, session, sending, invoices, opts)
      closed = close(config, session, sending)

      case {result, closed} do
        {:ok, :ok} -> collect(config, session, sending, opts)
        {{:error, _reason} = error, _closed} -> error
        {:ok, {:error, _reason} = error} -> error
      end
    end
  end

  @spec submit_all(
          EhKsef.Config.t(),
          Session.t(),
          SendingSession.t(),
          [iodata()],
          keyword()
        ) :: :ok | {:error, EhKsef.Error.t()}
  defp submit_all(config, session, sending, invoices, opts) do
    send_opts = Keyword.take(opts, [:offline_mode, :hash_of_corrected_invoice])

    Enum.reduce_while(invoices, :ok, fn invoice, :ok ->
      case send_invoice(config, session, sending, invoice, send_opts) do
        {:ok, _submitted} -> {:cont, :ok}
        {:error, _reason} = error -> {:halt, error}
      end
    end)
  end

  @spec collect(EhKsef.Config.t(), Session.t(), SendingSession.t(), keyword()) ::
          {:ok, result()} | {:error, EhKsef.Error.t()}
  defp collect(config, session, sending, opts) do
    with {:ok, status} <- await(config, session, sending, opts),
         {:ok, statuses} <- invoices(config, session, sending),
         {:ok, upo} <- collective_upo(config, session, sending, status, opts) do
      {accepted, rejected} = Enum.split_with(statuses, &InvoiceStatus.accepted?/1)

      {:ok,
       %{
         session: sending,
         status: status,
         accepted: accepted,
         rejected: rejected,
         upo: upo
       }}
    end
  end

  @spec collective_upo(
          EhKsef.Config.t(),
          Session.t(),
          SendingSession.t(),
          Status.t(),
          keyword()
        ) :: {:ok, binary() | nil} | {:error, EhKsef.Error.t()}
  defp collective_upo(config, session, sending, status, opts) do
    case {Keyword.get(opts, :upo, true), status.upo_reference_numbers} do
      {false, _references} -> {:ok, nil}
      {true, []} -> {:ok, nil}
      {true, [reference | _rest]} -> session_upo(config, session, sending, reference)
    end
  end

  @doc """
  Lists the invoices submitted in a session and how each fared.

  Calls `GET /sessions/{referenceNumber}/invoices`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Status-wysylki-i-UPO)).

  ## Options

    * `:failed_only` — use `GET .../invoices/failed`, which returns only rejections.
    * `:page_size` — how many to return.
    * `:continuation_token` — the token from a previous page. This endpoint pages
      with an opaque token in the `x-continuation-token` header, **not** an offset;
      a `pageOffset` parameter is silently ignored by KSeF.

  ## Examples

      {:ok, statuses} = EhKsef.Sending.invoices(config, session, sending, failed_only: true)
      Enum.map(statuses, & &1.errors)
  """
  @spec invoices(
          EhKsef.Config.t(),
          Session.t(),
          SendingSession.t() | EhKsef.Types.reference_number(),
          keyword()
        ) ::
          {:ok, [InvoiceStatus.t()]} | {:error, EhKsef.Error.t()}
  def invoices(config, session, sending_or_reference, opts \\ [])

  def invoices(
        %EhKsef.Config{} = config,
        %Session{} = session,
        %SendingSession{reference_number: reference},
        opts
      ),
      do: invoices(config, session, reference, opts)

  def invoices(%EhKsef.Config{} = config, %Session{} = session, reference, opts)
      when is_binary(reference) do
    suffix = if Keyword.get(opts, :failed_only, false), do: "/failed", else: ""
    query = EhKsef.Util.compact(%{pageSize: Keyword.get(opts, :page_size)})

    "/sessions/#{reference}/invoices#{suffix}"
    |> Request.get(
      access_token: session.access_token,
      query: Enum.to_list(query),
      headers: continuation_headers(opts)
    )
    |> EhKsef.HTTP.request(config)
    |> decode_with(&decode_invoice_list/1)
  end

  @doc """
  Returns the outcome for one invoice in a session.

  Calls `GET /sessions/{referenceNumber}/invoices/{invoiceReferenceNumber}`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Status-wysylki-i-UPO)).

  ## Examples

      {:ok, status} = EhKsef.Sending.invoice_status(config, session, sending, "20260901-EI-ABC")
      if EhKsef.Sending.InvoiceStatus.accepted?(status), do: status.ksef_number
  """
  @spec invoice_status(
          EhKsef.Config.t(),
          Session.t(),
          SendingSession.t() | EhKsef.Types.reference_number(),
          EhKsef.Types.reference_number()
        ) :: {:ok, InvoiceStatus.t()} | {:error, EhKsef.Error.t()}
  def invoice_status(config, session, sending_or_reference, invoice_reference)

  def invoice_status(
        %EhKsef.Config{} = config,
        %Session{} = s,
        %SendingSession{reference_number: ref},
        invoice
      ),
      do: invoice_status(config, s, ref, invoice)

  def invoice_status(%EhKsef.Config{} = config, %Session{} = session, reference, invoice)
      when is_binary(reference) do
    "/sessions/#{reference}/invoices/#{invoice}"
    |> Request.get(access_token: session.access_token)
    |> EhKsef.HTTP.request(config)
    |> decode_with(&InvoiceStatus.from_api/1)
  end

  @doc """
  Downloads the UPO for one invoice — the official confirmation of receipt.

  Calls `GET /sessions/{referenceNumber}/invoices/{invoiceReferenceNumber}/upo`, or
  the `/invoices/ksef/{ksefNumber}/upo` variant when given a KSeF number
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Status-wysylki-i-UPO)).

  The UPO is the legal proof an invoice was issued. Returns raw XML; parse it with
  `EhKsef.UPO.parse/1`.

  ## Options

    * `:by` — `:invoice_reference` (default) or `:ksef_number`.

  ## Examples

      {:ok, xml} = EhKsef.Sending.invoice_upo(config, session, sending, ksef_number, by: :ksef_number)
      {:ok, upo} = EhKsef.UPO.parse(xml)
  """
  @spec invoice_upo(
          EhKsef.Config.t(),
          Session.t(),
          SendingSession.t() | EhKsef.Types.reference_number(),
          String.t(),
          keyword()
        ) :: {:ok, binary()} | {:error, EhKsef.Error.t()}
  def invoice_upo(config, session, sending_or_reference, identifier, opts \\ [])

  def invoice_upo(
        %EhKsef.Config{} = config,
        %Session{} = s,
        %SendingSession{reference_number: ref},
        id,
        opts
      ),
      do: invoice_upo(config, s, ref, id, opts)

  def invoice_upo(%EhKsef.Config{} = config, %Session{} = session, reference, identifier, opts)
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

      {:ok, info} = EhKsef.Sending.await(config, session, sending)
      {:ok, xml} = EhKsef.Sending.session_upo(config, session, sending, hd(info.upo_reference_numbers))
  """
  @spec session_upo(
          EhKsef.Config.t(),
          Session.t(),
          SendingSession.t() | EhKsef.Types.reference_number(),
          EhKsef.Types.reference_number()
        ) :: {:ok, binary()} | {:error, EhKsef.Error.t()}
  def session_upo(config, session, sending_or_reference, upo_reference)

  def session_upo(
        %EhKsef.Config{} = config,
        %Session{} = s,
        %SendingSession{reference_number: ref},
        upo
      ),
      do: session_upo(config, s, ref, upo)

  def session_upo(%EhKsef.Config{} = config, %Session{} = session, reference, upo)
      when is_binary(reference) do
    fetch_xml(config, session, "/sessions/#{reference}/upo/#{upo}")
  end

  @doc """
  Lists sending sessions for the current context.

  Calls `GET /sessions`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Status-wysylki-i-UPO)).

  ## Examples

      {:ok, body} = EhKsef.Sending.list(config, session, page_size: 10)
  """
  @spec list(EhKsef.Config.t(), Session.t(), keyword()) ::
          {:ok, map()} | {:error, EhKsef.Error.t()}
  def list(%EhKsef.Config{} = config, %Session{} = session, opts \\ []) do
    query = EhKsef.Util.compact(%{pageSize: Keyword.get(opts, :page_size)})

    "/sessions"
    |> Request.get(
      access_token: session.access_token,
      query: Enum.to_list(query),
      headers: continuation_headers(opts)
    )
    |> EhKsef.HTTP.request(config)
    |> decode_with(&{:ok, &1})
  end

  # --- Private --------------------------------------------------------------

  # `GET /sessions`, `GET /sessions/{ref}/invoices` and `.../invoices/failed` page
  # with an opaque continuation token in a header — KSeF removed `pageOffset` from
  # all three. Sending an offset is silently ignored, so a caller asking for the
  # second page quietly receives the first again.
  @spec continuation_headers(keyword()) :: [{String.t(), String.t()}]
  defp continuation_headers(opts) do
    case Keyword.get(opts, :continuation_token) do
      token when is_binary(token) -> [{"x-continuation-token", token}]
      _absent -> []
    end
  end

  @spec check_form_code(EhKsef.Config.t(), term()) :: :ok | {:error, EhKsef.Error.t()}
  defp check_form_code(%EhKsef.Config{environment: environment}, form_code) do
    if EhKsef.FormCode.supported?(form_code, environment) do
      :ok
    else
      {:error,
       EhKsef.Error.new(
         :validation,
         "the #{inspect(form_code)} schema is accepted only on the TEST environment, " <>
           "not on #{inspect(environment)}"
       )}
    end
  end

  @spec resolve_encryption(EhKsef.Config.t(), keyword()) ::
          {:ok, Encryption.t()} | {:error, EhKsef.Error.t()}
  defp resolve_encryption(config, opts) do
    case Keyword.get(opts, :encryption) do
      %Encryption{} = encryption ->
        {:ok, encryption}

      nil ->
        with {:ok, certificate} <- EhKsef.KeyStore.fetch(config, :symmetric_key_encryption) do
          EhKsef.Crypto.generate_encryption(config, certificate)
        end
    end
  end

  @spec decode_session(
          {:ok, Response.t()} | {:error, EhKsef.Error.t()},
          SendingSession.mode(),
          Encryption.t()
        ) :: {:ok, SendingSession.t()} | {:error, EhKsef.Error.t()}
  defp decode_session({:ok, %Response{status: status, body: body}}, mode, encryption)
       when status in 200..299 and is_map(body),
       do: SendingSession.from_api(body, mode, encryption)

  defp decode_session({:ok, %Response{} = response}, _mode, _encryption),
    do: {:error, EhKsef.Error.from_response(response.status, response.body, response.headers)}

  defp decode_session({:error, _reason} = error, _mode, _encryption), do: error

  # KSeF closes the two session kinds at different paths, which is the only reason
  # the mode has to be carried around at all.
  @spec segment(SendingSession.mode()) :: String.t()
  defp segment(:interactive), do: "online"
  defp segment(:batch), do: "batch"

  # Pairing by ordinal rather than by position: a caller-visible Enum.zip/2 of two
  # lists that only happen to be in the same order is a silent wrong-URL upload.
  @spec pair_parts([UploadRequest.t()], [Part.t()]) ::
          {:ok, [{UploadRequest.t(), Part.t()}]} | {:error, EhKsef.Error.t()}
  defp pair_parts(requests, parts) when length(requests) == length(parts) do
    by_ordinal = Map.new(parts, &{&1.ordinal, &1})

    requests
    |> Enum.with_index(1)
    |> Enum.reduce_while({:ok, []}, fn {request, position}, {:ok, acc} ->
      # KSeF does not always echo the ordinal; fall back to declaration order, which
      # is the order the parts were declared in.
      case Map.fetch(by_ordinal, request.ordinal || position) do
        {:ok, part} ->
          {:cont, {:ok, [{request, part} | acc]}}

        :error ->
          {:halt,
           {:error,
            EhKsef.Error.new(
              :validation,
              "KSeF returned an upload request for part #{inspect(request.ordinal || position)}, " <>
                "which the package does not contain"
            )}}
      end
    end)
    |> case do
      {:ok, pairs} -> {:ok, Enum.reverse(pairs)}
      error -> error
    end
  end

  defp pair_parts(requests, parts) do
    {:error,
     EhKsef.Error.new(
       :validation,
       "KSeF issued #{length(requests)} upload requests for a package of " <>
         "#{length(parts)} parts. Open the batch session with the same package you upload."
     )}
  end

  @spec poll(EhKsef.Config.t(), Session.t(), term(), pos_integer(), integer()) ::
          {:ok, Status.t()} | {:error, EhKsef.Error.t()}
  defp poll(config, session, sending, interval, deadline) do
    with {:ok, info} <- status(config, session, sending) do
      if Status.finished?(info) do
        {:ok, info}
      else
        wait(config, session, sending, interval, deadline, info)
      end
    end
  end

  @spec wait(EhKsef.Config.t(), Session.t(), term(), pos_integer(), integer(), Status.t()) ::
          {:ok, Status.t()} | {:error, EhKsef.Error.t()}
  defp wait(config, session, sending, interval, deadline, info) do
    remaining = deadline - System.monotonic_time(:millisecond)

    if remaining <= 0 do
      {:error,
       EhKsef.Error.new(
         :timeout,
         "session #{info.reference_number} was still processing when the timeout elapsed; " <>
           "it may yet finish — poll EhKsef.Sending.status/3",
         reference_number: info.reference_number
       )}
    else
      Process.sleep(min(interval, remaining))
      poll(config, session, sending, interval, deadline)
    end
  end

  @spec fetch_xml(EhKsef.Config.t(), Session.t(), String.t()) ::
          {:ok, binary()} | {:error, EhKsef.Error.t()}
  defp fetch_xml(config, session, path) do
    request =
      Request.get(path,
        access_token: session.access_token,
        headers: [{"accept", "application/xml"}]
      )

    with {:ok, %Response{} = response} <- EhKsef.HTTP.request(request, config) do
      case response do
        %Response{status: status, body: body} when status in 200..299 and is_binary(body) ->
          {:ok, body}

        %Response{status: status} when status in 200..299 ->
          {:error, EhKsef.Error.new(:api, "expected XML, got a decoded body")}

        %Response{} ->
          {:error, EhKsef.Error.from_response(response.status, response.body, response.headers)}
      end
    end
  end

  @spec decode_invoice_list(map()) :: {:ok, [InvoiceStatus.t()]} | {:error, EhKsef.Error.t()}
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

  @spec chunk(binary(), pos_integer()) :: [binary()]
  # Nothing to upload means no parts to declare; a zero-byte part would be
  # rejected by KSeF.
  defp chunk("", _size), do: []
  defp chunk(binary, size) when byte_size(binary) <= size, do: [binary]

  defp chunk(binary, size) do
    <<head::binary-size(^size), rest::binary>> = binary
    [head | chunk(rest, size)]
  end

  @spec decode_with({:ok, Response.t()} | {:error, EhKsef.Error.t()}, (map() -> term())) :: term()
  defp decode_with({:ok, %Response{status: status, body: body}}, decoder)
       when status in 200..299 and is_map(body),
       do: decoder.(body)

  defp decode_with({:ok, %Response{status: status, body: body}}, _decoder)
       when status in 200..299,
       do:
         {:error,
          EhKsef.Error.new(:api, "expected a JSON object, got #{inspect(body, limit: 5)}")}

  defp decode_with({:ok, %Response{} = response}, _decoder),
    do: {:error, EhKsef.Error.from_response(response.status, response.body, response.headers)}

  defp decode_with({:error, _reason} = error, _decoder), do: error

  @spec discard_body({:ok, Response.t()} | {:error, EhKsef.Error.t()}) ::
          :ok | {:error, EhKsef.Error.t()}
  defp discard_body({:ok, %Response{status: status}}) when status in 200..299, do: :ok

  defp discard_body({:ok, %Response{} = response}),
    do: {:error, EhKsef.Error.from_response(response.status, response.body, response.headers)}

  defp discard_body({:error, _reason} = error), do: error
end
