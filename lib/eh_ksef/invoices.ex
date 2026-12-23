defmodule EhKsef.Invoices do
  @moduledoc """
  Fetching invoices from KSeF: searching metadata, downloading single invoices, and
  exporting many at once.

  ## Three ways to fetch, and when to use each

  | Function | Use when |
  | --- | --- |
  | `query_metadata/4` | You want one page of summaries and will drive paging yourself |
  | `stream_metadata/3` | You want *all* matching invoices — this handles paging and truncation |
  | `export/4` + `download_export/3` | You want the XML of many invoices at once |

  Fetching XML one invoice at a time with `get/3` is fine for a handful and wasteful
  for thousands; that is what export is for.

  ## Incremental sync

  Filter and sort on `:permanent_storage`. It is the only date that moves
  monotonically forward — an invoice issued last week can arrive in KSeF today, so a
  cursor over `:issue` or `:invoicing` silently steps past late arrivals. Stop at the
  high-water mark KSeF reports (`permanent_storage_hwm_date`) and resume from it.

      filters = EhKsef.Invoices.Query.new(subject_type: :subject2, date_from: cursor)

      config
      |> EhKsef.Invoices.stream_metadata(session, filters)
      |> Stream.each(&store/1)
      |> Stream.run()

  ## Reference

    * [Pobieranie faktur](https://github.com/CIRFMF/ksef-api/blob/main/pobieranie-faktur/pobieranie-faktur.md)
    * [Pobieranie faktur (API)](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Pobieranie-faktur)
  """

  alias EhKsef.Crypto.Encryption
  alias EhKsef.HTTP.{Request, Response}
  alias EhKsef.Invoices.{Export, Metadata, Page, Query}
  alias EhKsef.Session
  alias EhKsef.Session.Refresh

  @default_page_size 100
  @default_poll_interval 3_000
  @default_timeout 300_000

  # A guard against a paging bug turning into an unbounded loop against a live API.
  @max_pages 10_000

  @doc """
  Returns one page of invoice metadata.

  Calls `POST /invoices/query/metadata`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Pobieranie-faktur/paths/~1invoices~1query~1metadata/post)).
  Requires the `InvoiceRead` permission.

  Read `page.has_more?` **and** `page.truncated?` before deciding what to do next —
  see `EhKsef.Invoices.Page`. Prefer `stream_metadata/3` unless you need the control.

  ## Options

    * `:page_offset` — zero-based. Default `0`.
    * `:page_size` — between 10 and 250; see `EhKsef.Limits.page_size_max/1`.
      KSeF refuses anything outside that range with an opaque code 21405, so it is
      checked here first.
    * `:sort_order` — `:asc` (default) or `:desc`. Use `:asc` for incremental sync.

  The filters' date range is checked the same way and for the same reason: a span
  wider than `EhKsef.Limits.max_date_range_days/0` earns the identical code 21405,
  naming no field, so it fails locally instead. Pass a wide range to
  `stream_metadata/4`, which chunks it.

  ## Examples

      filters = EhKsef.Invoices.Query.new(subject_type: :subject2, date_from: ~U[2026-08-01 00:00:00Z])
      {:ok, page} = EhKsef.Invoices.query_metadata(config, session, filters, page_size: 25)
  """
  @spec query_metadata(EhKsef.Config.t(), Session.t(), Query.t() | keyword(), keyword()) ::
          {:ok, Page.t()} | {:error, EhKsef.Error.t()}
  def query_metadata(%EhKsef.Config{} = config, %Session{} = session, filters, opts \\ []) do
    filters = Query.new(filters)
    page_size = Keyword.get(opts, :page_size, @default_page_size)
    {date_from, date_to} = Query.range(filters)

    # The range width is checked here rather than in `Query.new/1` because a wide
    # range is legitimate input to `stream_metadata/4`, which chunks it. Only a
    # request about to be sent as one query has to fit inside the window.
    with :ok <- EhKsef.Limits.check_page_size(page_size, :invoice_metadata),
         :ok <- EhKsef.Limits.check_date_range(date_from, date_to) do
      do_query_metadata(config, session, filters, opts, page_size)
    end
  end

  @spec do_query_metadata(EhKsef.Config.t(), Session.t(), Query.t(), keyword(), pos_integer()) ::
          {:ok, Page.t()} | {:error, EhKsef.Error.t()}
  defp do_query_metadata(config, session, filters, opts, page_size) do
    query = [
      pageOffset: Keyword.get(opts, :page_offset, 0),
      pageSize: page_size,
      sortOrder: opts |> Keyword.get(:sort_order, :asc) |> sort_order()
    ]

    "/invoices/query/metadata"
    |> Request.post(
      access_token: session.access_token,
      body: {:json, Query.to_params(filters)},
      query: query,
      # A read, despite the POST — the filter set is too large for a query string.
      idempotent?: true
    )
    |> EhKsef.HTTP.request(config)
    |> decode_with(&Page.from_api/1)
  end

  @doc """
  Streams every invoice matching the filters, handling paging and truncation.

  Returns a lazy `Stream` of `EhKsef.Invoices.Metadata`. Requests are made as the
  stream is consumed, so `Stream.take/2` stops early without fetching the rest.

  This implements the protocol that is easy to get wrong:

    * `has_more?` and not truncated — advance the page offset;
    * `has_more?` and truncated — the 10 000-record cap has been hit, so re-anchor
      `dateRange.from` to the newest record seen and reset the offset;
    * neither — stop.

  It also chunks a range wider than `EhKsef.Limits.max_date_range_days/0`, which KSeF
  would otherwise reject outright.

  ## A read longer than the access token

  KSeF's access token lasts minutes, and under its request limits (20 metadata pages an
  hour) a first sync takes hours. So the stream refreshes the token itself with the
  session's refresh token (`EhKsef.Auth.refresh/2`): ahead of a page when the token is
  about to expire, and once after a 401. The refreshed token stays with the stream; the
  session you passed in is not changed. A 401 that survives the refresh, or a refused
  refresh, is raised — that session is finished, and `EhKsef.Error.reauth_required?/1`
  says so. A session without a refresh token is used as given.

  ## Options

    * `:page_size` — default `100`.
    * `:stop_at_hwm` — stop at the high-water mark KSeF reports rather than at the
      requested end date. Default `false`. Turn it on for incremental sync so the
      cursor never advances past the point results are settled.

  ## Guarantees, and their limits

  The cursor only ever moves forward, and a page that yields no new cursor ends the
  stream rather than looping. Duplicates are still possible across a re-anchor,
  because the range boundary is inclusive — deduplicate on `:ksef_number` if that
  matters to you.

  ## Examples

      config
      |> EhKsef.Invoices.stream_metadata(session, filters)
      |> Stream.filter(&EhKsef.Invoices.Metadata.correction?/1)
      |> Enum.take(10)
  """
  @spec stream_metadata(EhKsef.Config.t(), Session.t(), Query.t() | keyword(), keyword()) ::
          Enumerable.t()
  def stream_metadata(%EhKsef.Config{} = config, %Session{} = session, filters, opts \\ []) do
    filters = Query.new(filters)
    date_type = Query.date_type(filters)

    Stream.resource(
      fn -> initial_state(filters, session, opts) end,
      &next_page(&1, config, date_type),
      fn _state -> :ok end
    )
  end

  @doc """
  Downloads one invoice's XML by its KSeF number.

  Calls `GET /invoices/ksef/{ksefNumber}`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Pobieranie-faktur/paths/~1invoices~1ksef~1%7BksefNumber%7D/get)).
  Requires the `InvoiceRead` permission.

  The body is the invoice XML, unencrypted. Parse it with `EhKsef.Invoice.Parser`.

  When the session's access token is about to expire, or KSeF answers 401, the token is
  refreshed with the session's refresh token and the download sent once more, as
  `stream_metadata/4` does, so a loop of downloads may run longer than the token lives.
  The refreshed session is not returned: a loop that keeps passing the old one refreshes
  before each call once it has expired. That is correct, only one request more per
  invoice; hold the session in `EhKsef.Session.Server`, or refresh it yourself, to avoid
  it.

  ## Examples

      {:ok, xml} = EhKsef.Invoices.get(config, session, "5265877635-20260901-01ABCDEF1234-7A")
      {:ok, invoice} = EhKsef.Invoice.Parser.parse(xml)
  """
  @spec get(EhKsef.Config.t(), Session.t(), EhKsef.Types.ksef_number()) ::
          {:ok, binary()} | {:error, EhKsef.Error.t()}
  def get(%EhKsef.Config{} = config, %Session{} = session, ksef_number) do
    with {:ok, xml, _session} <-
           Refresh.run(config, session, &download_invoice(config, &1, ksef_number)) do
      {:ok, xml}
    end
  end

  @spec download_invoice(EhKsef.Config.t(), Session.t(), EhKsef.Types.ksef_number()) ::
          {:ok, binary()} | {:error, EhKsef.Error.t()}
  defp download_invoice(config, session, ksef_number) do
    request =
      Request.get("/invoices/ksef/#{ksef_number}",
        access_token: session.access_token,
        headers: [{"accept", "application/xml"}]
      )

    with {:ok, %Response{} = response} <- EhKsef.HTTP.request(request, config) do
      case response do
        %Response{status: status, body: body} when status in 200..299 and is_binary(body) ->
          {:ok, body}

        %Response{status: status} when status in 200..299 ->
          {:error, EhKsef.Error.new(:api, "expected invoice XML, got a decoded body")}

        %Response{} ->
          {:error, EhKsef.Error.from_response(response.status, response.body, response.headers)}
      end
    end
  end

  @doc """
  Downloads one invoice and parses it, returning both the XML and the struct.

  `get/3` followed by `EhKsef.Invoice.Parser.parse/2`, which is what almost every
  caller does. The XML is returned alongside the struct rather than replaced by it:
  it is the document KSeF actually issued, and the parser covers the common path of a
  schema with hundreds of optional elements. Keep the XML, index the struct.

  ## Options

  Passed to `EhKsef.Invoice.Parser.parse/2`.

  ## Examples

      {:ok, xml, invoice} = EhKsef.Invoices.get_and_parse(config, session, ksef_number)

      archive(xml)
      index(invoice.number, invoice.gross_amount)
  """
  @spec get_and_parse(EhKsef.Config.t(), Session.t(), EhKsef.Types.ksef_number(), keyword()) ::
          {:ok, binary(), EhKsef.Invoice.t()} | {:error, EhKsef.Error.t()}
  def get_and_parse(%EhKsef.Config{} = config, %Session{} = session, ksef_number, opts \\ []) do
    with {:ok, xml} <- get(config, session, ksef_number),
         {:ok, invoice} <- EhKsef.Invoice.Parser.parse(xml, opts) do
      {:ok, xml, invoice}
    end
  end

  @doc """
  Starts an asynchronous export of every invoice matching the filters.

  Calls `POST /invoices/exports`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Pobieranie-faktur/paths/~1invoices~1exports/post)).
  Requires the `InvoiceRead` permission. At most
  `EhKsef.Limits.max_concurrent_exports/0` may run at once per context.

  KSeF builds the package, encrypts each part with an AES key, and hands back URLs.
  **It does not store the key.** Without it the package is unreadable, with no
  recovery and no error until you try to decrypt — so the key is returned on the
  `EhKsef.Invoices.Export`, whether you supplied it or it was generated for you, and
  `download_export/3` reads it from there.

  Persist `export.encryption` if the download happens in another process or a later
  run. It is the only copy in existence.

  The filters' date range may be no wider than `EhKsef.Limits.max_date_range_days/0`,
  checked locally as it is for `query_metadata/4`. Cover a longer span with one export
  per window. This endpoint nests the same `InvoiceQueryFilters` schema as
  `POST /invoices/query/metadata`, where a wider range is answered with an opaque
  code 21405; the width rule has been confirmed in production for that endpoint and
  is applied here on the strength of the shared schema.

  ## Options

    * `:encryption` — a `EhKsef.Crypto.Encryption`. Generated if omitted, and either
      way returned on the export.
    * `:only_metadata` — package only `_metadata.json`, without the invoice XML.
    * `:compression` — `:zip` (default) or `:tar_gz`.

  ## Examples

      {:ok, export} = EhKsef.Invoices.export(config, session, filters)
      {:ok, ready} = EhKsef.Invoices.await_export(config, session, export)
      {:ok, package} = EhKsef.Invoices.download_export(config, ready)
  """
  @spec export(EhKsef.Config.t(), Session.t(), Query.t() | keyword(), keyword()) ::
          {:ok, Export.t()} | {:error, EhKsef.Error.t()}
  def export(%EhKsef.Config{} = config, %Session{} = session, filters, opts \\ []) do
    filters = Query.new(filters)
    {date_from, date_to} = Query.range(filters)

    # Checked before `resolve_encryption/2`, so a range this function is going to
    # refuse never mints a key that is then dropped.
    with :ok <- EhKsef.Limits.check_date_range(date_from, date_to),
         {:ok, encryption} <- resolve_encryption(config, opts) do
      body =
        EhKsef.Util.compact(%{
          "encryption" => Encryption.to_params(encryption),
          "filters" => Query.to_params(filters),
          "onlyMetadata" => Keyword.get(opts, :only_metadata),
          "compressionType" => opts |> Keyword.get(:compression) |> compression()
        })

      "/invoices/exports"
      |> Request.post(access_token: session.access_token, body: {:json, body})
      |> EhKsef.HTTP.request(config)
      |> decode_with(&Export.from_submission/1)
      |> case do
        {:ok, %Export{} = export} -> {:ok, %{export | encryption: encryption}}
        {:error, _reason} = error -> error
      end
    end
  end

  @doc """
  Reports the progress of an export.

  Calls `GET /invoices/exports/{referenceNumber}`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Pobieranie-faktur/paths/~1invoices~1exports~1%7BreferenceNumber%7D/get)).
  Available for seven days.

  ## Examples

      {:ok, export} = EhKsef.Invoices.export_status(config, session, "20260901-EX-ABC")
      EhKsef.Invoices.Export.ready?(export)
  """
  @spec export_status(
          EhKsef.Config.t(),
          Session.t(),
          Export.t() | EhKsef.Types.reference_number()
        ) ::
          {:ok, Export.t()} | {:error, EhKsef.Error.t()}
  def export_status(config, session, export_or_reference)

  # Passing the struct back keeps the key: a status poll that dropped it would hand
  # back an export whose package can no longer be decrypted.
  def export_status(%EhKsef.Config{} = config, %Session{} = session, %Export{} = export) do
    with {:ok, %Export{} = refreshed} <-
           export_status(config, session, export.reference_number) do
      {:ok, %{refreshed | encryption: export.encryption}}
    end
  end

  def export_status(%EhKsef.Config{} = config, %Session{} = session, reference_number)
      when is_binary(reference_number) do
    "/invoices/exports/#{reference_number}"
    |> Request.get(access_token: session.access_token)
    |> EhKsef.HTTP.request(config)
    |> decode_with(&Export.from_status(&1, reference_number))
  end

  @doc """
  Polls until the export is ready, fails, or the timeout passes.

  Blocks the calling process. A timeout does not mean the export failed — the
  package may still be built; poll `export_status/3` to find out.

  ## Options

    * `:timeout` — total wait, in milliseconds. Default `300_000` (five minutes).
    * `:interval` — delay between polls. Default `3_000`.

  ## Examples

      {:ok, ready} = EhKsef.Invoices.await_export(config, session, export, timeout: 600_000)
  """
  @spec await_export(EhKsef.Config.t(), Session.t(), Export.t(), keyword()) ::
          {:ok, Export.t()} | {:error, EhKsef.Error.t()}
  def await_export(
        %EhKsef.Config{} = config,
        %Session{} = session,
        %Export{} = export,
        opts \\ []
      ) do
    interval = Keyword.get(opts, :interval, @default_poll_interval)
    deadline = System.monotonic_time(:millisecond) + Keyword.get(opts, :timeout, @default_timeout)

    poll_export(config, session, export, interval, deadline)
  end

  @doc """
  Downloads, verifies and decrypts every part of a ready export package.

  For each part this:

    1. downloads it from the URL KSeF supplied;
    2. verifies the SHA-256 of the *ciphertext* against `encryptedPartHash`, so a
       corrupted download is reported as corruption rather than as a decryption
       failure;
    3. decrypts it with the export's AES key;
    4. verifies the SHA-256 of the *plaintext* against `partHash`.

  The concatenated parts form one archive — ZIP or tar.gz, whichever `export/4`
  asked for — which is then unpacked. Returns
  `{:ok, %{invoices: %{ksef_number => xml}, metadata: [...], truncated?: boolean}}`.

  A truncated export is reported, not hidden: check `:truncated?` and start another
  export anchored at `EhKsef.Invoices.Export.resume_from/2`.

  The key comes from the export itself, so there is no second copy to keep in step.
  An export reconstructed by hand, without one, is refused rather than attempted.

  ## Examples

      {:ok, package} = EhKsef.Invoices.download_export(config, ready)

      for {ksef_number, xml} <- package.invoices do
        File.write!("\#{ksef_number}.xml", xml)
      end

      if package.truncated?, do: continue_from(EhKsef.Invoices.Export.resume_from(ready, :permanent_storage))
  """
  @spec download_export(EhKsef.Config.t(), Export.t(), keyword()) ::
          {:ok, map()} | {:error, EhKsef.Error.t()}
  def download_export(config, export, opts \\ [])

  def download_export(%EhKsef.Config{}, %Export{encryption: nil} = export, _opts) do
    {:error,
     EhKsef.Error.new(
       :validation,
       "export #{export.reference_number} carries no encryption key, so its package " <>
         "cannot be decrypted. KSeF does not store the key — only the caller that " <>
         "started the export has it, on `export.encryption`."
     )}
  end

  def download_export(
        %EhKsef.Config{} = config,
        %Export{encryption: %Encryption{} = encryption} = export,
        opts
      ) do
    with {:ok, archive} <- download_parts(config, export, encryption),
         {:ok, entries} <- unpack(archive) do
      {metadata_entries, invoice_entries} =
        Enum.split_with(entries, fn {name, _content} -> metadata_file?(name) end)

      {:ok,
       %{
         invoices: Map.new(invoice_entries, fn {name, xml} -> {ksef_number(name), xml} end),
         metadata: decode_metadata(metadata_entries, opts),
         truncated?: export.truncated?
       }}
    end
  end

  # --- Streaming ------------------------------------------------------------

  @spec initial_state(Query.t(), Session.t(), keyword()) :: map()
  defp initial_state(filters, session, opts) do
    {from, to} = Query.range(filters)

    %{
      filters: filters,
      # Carried in the state, not the closure, so a refreshed token serves every page
      # after it.
      session: session,
      window_from: from,
      # An open-ended range still needs an end, or the walk advances through
      # empty windows forever. No invoice can be dated after now.
      final_to: to || Keyword.get(opts, :now, DateTime.utc_now()),
      offset: 0,
      page_size: Keyword.get(opts, :page_size, @default_page_size),
      cursor: nil,
      pages: 0,
      stop_at_hwm?: Keyword.get(opts, :stop_at_hwm, false),
      done?: false
    }
  end

  @spec next_page(map(), EhKsef.Config.t(), EhKsef.Types.date_type()) ::
          {[Metadata.t()], map()} | {:halt, map()}
  defp next_page(%{done?: true} = state, _config, _date_type),
    do: {:halt, state}

  defp next_page(%{pages: pages} = state, _config, _date_type)
       when pages >= @max_pages,
       do: {:halt, state}

  defp next_page(state, config, date_type) do
    filters = Query.put_range(state.filters, state.window_from, window_to(state))
    opts = [page_offset: state.offset, page_size: state.page_size, sort_order: :asc]

    case Refresh.run(config, state.session, &query_metadata(config, &1, filters, opts)) do
      {:ok, page, session} ->
        advance(%{state | session: session}, page, date_type)

      {:error, error} ->
        # Surfacing the error inside a lazy stream has to be a raise: there is no
        # error channel in Enumerable, and swallowing it would look like "no more
        # invoices", which is exactly the failure mode this library must not have.
        raise error
    end
  end

  # KSeF rejects a range wider than roughly three months, so a long span is walked
  # in windows rather than requested all at once.
  @spec window_to(map()) :: DateTime.t()
  defp window_to(state) do
    limit = DateTime.add(state.window_from, EhKsef.Limits.max_date_range_days(), :day)

    if DateTime.compare(state.final_to, limit) == :lt, do: state.final_to, else: limit
  end

  @spec advance(map(), Page.t(), EhKsef.Types.date_type()) :: {[Metadata.t()], map()}
  defp advance(state, page, date_type) do
    cursor = Page.cursor(page, date_type) || state.cursor
    state = %{state | pages: state.pages + 1, cursor: cursor}

    cond do
      # An empty page means this window is exhausted, whatever `hasMore` claims.
      # Trusting `hasMore` here would leave the offset unchanged and repeat the
      # identical request until the page guard tripped.
      page.invoices == [] ->
        {[], next_window(state, page)}

      page.has_more? and page.truncated? ->
        # The 10 000-record cap: advancing the offset cannot reach the rest, so
        # re-anchor the window and start again from offset zero.
        {page.invoices, reanchor(state, page, cursor)}

      page.has_more? ->
        # By how many rows came back, not by the page size: a short page would
        # otherwise skip the rows between. The empty-page clause above is what
        # guarantees this always makes progress.
        {page.invoices, %{state | offset: state.offset + length(page.invoices)}}

      true ->
        {page.invoices, next_window(state, page)}
    end
  end

  @spec reanchor(map(), Page.t(), DateTime.t() | nil) :: map()
  defp reanchor(state, page, nil) do
    # No cursor to move to means we would re-request the identical window forever.
    _ = page
    %{state | done?: true}
  end

  defp reanchor(state, _page, cursor) do
    if DateTime.compare(cursor, state.window_from) == :gt do
      %{state | window_from: cursor, offset: 0}
    else
      %{state | done?: true}
    end
  end

  # The current window is exhausted; move to the next one, or finish.
  @spec next_window(map(), Page.t()) :: map()
  defp next_window(state, page) do
    boundary = effective_end(state, page)
    window_end = window_to(state)

    if DateTime.compare(window_end, boundary) != :lt do
      %{state | done?: true}
    else
      %{state | window_from: window_end, offset: 0}
    end
  end

  # With `stop_at_hwm: true` the walk stops at whichever comes first: the requested
  # end, or the point up to which KSeF says permanent-storage dates are settled.
  @spec effective_end(map(), Page.t()) :: DateTime.t()
  defp effective_end(%{stop_at_hwm?: true} = state, %Page{permanent_storage_hwm_date: hwm})
       when not is_nil(hwm) do
    if DateTime.compare(state.final_to, hwm) == :lt, do: state.final_to, else: hwm
  end

  defp effective_end(state, _page), do: state.final_to

  # --- Export helpers -------------------------------------------------------

  @spec poll_export(EhKsef.Config.t(), Session.t(), Export.t(), pos_integer(), integer()) ::
          {:ok, Export.t()} | {:error, EhKsef.Error.t()}
  defp poll_export(config, session, export, interval, deadline) do
    with {:ok, current} <- export_status(config, session, export) do
      cond do
        Export.ready?(current) ->
          {:ok, current}

        Export.failed?(current) ->
          {:error,
           EhKsef.Error.new(
             :api,
             current.status_description || "the export failed",
             code: current.status_code,
             reference_number: current.reference_number
           )}

        true ->
          wait_for_export(config, session, export, interval, deadline)
      end
    end
  end

  @spec wait_for_export(EhKsef.Config.t(), Session.t(), Export.t(), pos_integer(), integer()) ::
          {:ok, Export.t()} | {:error, EhKsef.Error.t()}
  defp wait_for_export(config, session, export, interval, deadline) do
    remaining = deadline - System.monotonic_time(:millisecond)

    if remaining <= 0 do
      {:error,
       EhKsef.Error.new(
         :timeout,
         "export #{export.reference_number} was still being prepared when the timeout " <>
           "elapsed; it may yet complete — poll EhKsef.Invoices.export_status/3",
         reference_number: export.reference_number
       )}
    else
      Process.sleep(min(interval, remaining))
      poll_export(config, session, export, interval, deadline)
    end
  end

  @spec download_parts(EhKsef.Config.t(), Export.t(), Encryption.t()) ::
          {:ok, binary()} | {:error, EhKsef.Error.t()}
  defp download_parts(config, export, encryption) do
    export.parts
    |> Enum.sort_by(& &1.ordinal)
    |> Enum.reduce_while({:ok, []}, fn part, {:ok, acc} ->
      case download_part(config, part, encryption) do
        {:ok, content} -> {:cont, {:ok, [content | acc]}}
        {:error, _reason} = error -> {:halt, error}
      end
    end)
    |> case do
      {:ok, parts} -> {:ok, parts |> Enum.reverse() |> IO.iodata_to_binary()}
      error -> error
    end
  end

  @spec download_part(EhKsef.Config.t(), Export.part(), Encryption.t()) ::
          {:ok, binary()} | {:error, EhKsef.Error.t()}
  defp download_part(config, part, encryption) do
    request = Request.get("/invoices/exports/part", raw_url: part.url)

    with {:ok, %Response{status: status, body: ciphertext}} when status in 200..299 <-
           EhKsef.HTTP.request(request, config),
         :ok <- verify_hash(ciphertext, part.encrypted_hash, part, "encrypted"),
         {:ok, plaintext} <- EhKsef.Crypto.decrypt(config, ciphertext, encryption),
         :ok <- verify_hash(plaintext, part.hash, part, "decrypted") do
      {:ok, plaintext}
    else
      {:ok, %Response{} = response} ->
        {:error, EhKsef.Error.from_response(response.status, response.body, response.headers)}

      {:error, _reason} = error ->
        error
    end
  end

  @spec verify_hash(binary(), String.t() | nil, Export.part(), String.t()) ::
          :ok | {:error, EhKsef.Error.t()}
  defp verify_hash(_content, nil, _part, _label), do: :ok

  defp verify_hash(content, expected, part, label) do
    actual = :sha256 |> :crypto.hash(content) |> Base.encode64()

    if actual == expected do
      :ok
    else
      {:error,
       EhKsef.Error.new(
         :crypto,
         "the #{label} content of export part #{part.ordinal} does not match the hash KSeF " <>
           "declared — the download is corrupt"
       )}
    end
  end

  # `export/4` offers `compression: :tar_gz` as well as `:zip`, so the package is
  # dispatched on its magic bytes rather than assumed to be a ZIP.
  @spec unpack(binary()) :: {:ok, [{String.t(), binary()}]} | {:error, EhKsef.Error.t()}
  defp unpack(<<0x1F, 0x8B, _rest::binary>> = archive) do
    case :erl_tar.extract({:binary, archive}, [:memory, :compressed]) do
      {:ok, entries} ->
        {:ok, Enum.map(entries, fn {name, content} -> {to_string(name), content} end)}

      {:error, reason} ->
        {:error,
         EhKsef.Error.new(
           :validation,
           "the export package is not a readable archive: #{inspect(reason)}"
         )}
    end
  end

  defp unpack(archive) do
    case :zip.unzip(archive, [:memory]) do
      {:ok, entries} ->
        {:ok, Enum.map(entries, fn {name, content} -> {to_string(name), content} end)}

      {:error, reason} ->
        {:error,
         EhKsef.Error.new(
           :validation,
           "the export package is not a readable archive: #{inspect(reason)}"
         )}
    end
  end

  @spec metadata_file?(String.t()) :: boolean()
  defp metadata_file?(name), do: Path.basename(name) == "_metadata.json"

  @spec ksef_number(String.t()) :: String.t()
  defp ksef_number(name), do: name |> Path.basename() |> Path.rootname()

  @spec decode_metadata([{String.t(), binary()}], keyword()) :: [Metadata.t()]
  defp decode_metadata(entries, _opts) do
    Enum.flat_map(entries, fn {_name, content} -> decode_metadata_file(content) end)
  end

  @spec decode_metadata_file(binary()) :: [Metadata.t()]
  defp decode_metadata_file(content) do
    with {:ok, decoder} <- json_decoder(),
         {:ok, %{"invoices" => invoices}} <- decoder.(content) do
      Enum.flat_map(invoices, &decode_metadata_entry/1)
    else
      _undecodable -> []
    end
  end

  @spec decode_metadata_entry(map()) :: [Metadata.t()]
  defp decode_metadata_entry(entry) do
    case Metadata.from_api(entry) do
      {:ok, metadata} -> [metadata]
      {:error, _reason} -> []
    end
  end

  # Jason is an optional dependency, so `_metadata.json` decoding degrades to an
  # empty list rather than failing the whole download when it is absent.
  @spec json_decoder() :: {:ok, (binary() -> {:ok, map()} | {:error, term()})} | :error
  defp json_decoder do
    if Code.ensure_loaded?(Jason), do: {:ok, &Jason.decode/1}, else: :error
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

  # --- Shared ---------------------------------------------------------------

  @spec sort_order(EhKsef.Types.sort_order()) :: String.t()
  defp sort_order(:asc), do: "Asc"
  defp sort_order(:desc), do: "Desc"

  @spec compression(EhKsef.Types.compression() | nil) :: String.t() | nil
  defp compression(nil), do: nil
  defp compression(:zip), do: "Zip"
  defp compression(:tar_gz), do: "TarGz"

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
end
