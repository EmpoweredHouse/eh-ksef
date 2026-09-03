defmodule EhKsef.Limits do
  @moduledoc """
  Protocol limits and time windows imposed by KSeF, in one documented place.

  These are constraints of the *remote system*, not of this library. They are
  gathered here so that no magic number is scattered through the codebase and so
  that each one carries a citation you can check when the Ministry of Finance
  changes it.

  Sources:

    * [Limity i ograniczenia](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Limity-i-ograniczenia)
    * [`limity/limity-api.md`](https://github.com/CIRFMF/ksef-api/blob/main/limity/limity-api.md)
    * [`pobieranie-faktur/`](https://github.com/CIRFMF/ksef-api/tree/main/pobieranie-faktur)

  ## Two kinds of limit live here

  The constants below take no arguments: they are what the Ministry publishes, and
  they are true for everyone until the documentation changes.

  `context/2`, `subject/2` and `api_rates/2` take a config and a session, and ask
  KSeF what is *actually* in force for the authenticated context. Those can differ
  from the published figures and can change without notice, so prefer them wherever
  a decision depends on the real number rather than on the documented one.
  """

  alias EhKsef.HTTP.{Request, Response}
  alias EhKsef.Limits.{ApiRates, Context, Subject}
  alias EhKsef.Session

  # --- Authentication -------------------------------------------------------

  @challenge_ttl_seconds 600
  @auth_status_retention_days 7

  # --- Sending sessions -----------------------------------------------------

  @online_session_ttl_seconds 43_200
  # Decimal megabytes, and measured on the *plaintext* part: the guide says
  # "nie większe niż 100 MB (przed zaszyfrowaniem)". Note this differs from the
  # 50 MiB parts of an invoice *export*, which are measured after encryption.
  @batch_part_max_bytes 100 * 1000 * 1000

  # --- Fetching invoices ----------------------------------------------------

  # `pageSize` has a *minimum* as well as a maximum, and the maximum differs per
  # endpoint — read out of the bundled specification rather than assumed. KSeF
  # refuses anything outside the range with code 21405, "Żądanie jest
  # nieprawidłowe", which says nothing about which parameter was wrong.
  @page_size_min 10
  @page_size_maxima %{
    invoice_metadata: 250,
    sessions: 1000,
    auth_sessions: 100,
    tokens: 100,
    certificates: 50,
    permissions: 100
  }
  @query_result_cap 10_000
  @export_invoice_cap 10_000
  @export_size_cap_bytes 1024 * 1024 * 1024
  @export_part_max_bytes 50 * 1024 * 1024
  @export_status_retention_days 7
  @permission_operation_retention_days 30
  @max_date_range_days 89
  @max_concurrent_exports 10

  @doc """
  How long a `POST /auth/challenge` nonce stays valid, in seconds.

  A challenge older than this is rejected by `POST /auth/xades-signature` and
  `POST /auth/ksef-token`, so sign and submit promptly rather than caching one.

  See [Uwierzytelnianie](https://github.com/CIRFMF/ksef-api/blob/main/uwierzytelnianie.md#1-uzyskanie-auth-challenge).

  ## Examples

      iex> EhKsef.Limits.challenge_ttl()
      600
  """
  @spec challenge_ttl() :: pos_integer()
  def challenge_ttl, do: @challenge_ttl_seconds

  @doc """
  How many days `GET /auth/{referenceNumber}` keeps reporting on an
  authentication operation before it returns HTTP 410.

  ## Examples

      iex> EhKsef.Limits.auth_status_retention_days()
      7
  """
  @spec auth_status_retention_days() :: pos_integer()
  def auth_status_retention_days, do: @auth_status_retention_days

  @doc """
  Lifetime of an interactive (online) sending session, in seconds — 12 hours.

  After this the session closes automatically and its collective UPO is generated.
  Many sessions may be open concurrently under one authentication.

  See [Sesja interaktywna](https://github.com/CIRFMF/ksef-api/blob/main/sesja-interaktywna.md).

  ## Examples

      iex> EhKsef.Limits.online_session_ttl()
      43_200
  """
  @spec online_session_ttl() :: pos_integer()
  def online_session_ttl, do: @online_session_ttl_seconds

  @doc """
  Maximum size of one part of a batch upload package, in bytes (100 MB).

  Measured on the **plaintext** part, before encryption — encrypting adds PKCS#7
  padding and pushes the uploaded bytes slightly over. `EhKsef.Sending.prepare_package/3`
  splits on this boundary.

  Not to be confused with `export_part_max_bytes/0`: an export's 50 MiB parts are
  measured *after* encryption.

  ## Examples

      iex> EhKsef.Limits.batch_part_max_bytes()
      100_000_000
  """
  @spec batch_part_max_bytes() :: pos_integer()
  def batch_part_max_bytes, do: @batch_part_max_bytes

  @doc """
  Smallest `pageSize` any paged endpoint accepts.

  Not 1: KSeF rejects a smaller page with code 21405 on every paged endpoint.

  ## Examples

      iex> EhKsef.Limits.page_size_min()
      10
  """
  @spec page_size_min() :: pos_integer()
  def page_size_min, do: @page_size_min

  @doc """
  Largest `pageSize` an endpoint accepts, which differs per endpoint.

  | Endpoint group | Maximum |
  | --- | --- |
  | `:invoice_metadata` — `POST /invoices/query/metadata` | 250 |
  | `:sessions` — `GET /sessions` | 1000 |
  | `:auth_sessions` — `GET /auth/sessions` | 100 |
  | `:tokens` — `GET /tokens` | 100 |
  | `:certificates` — `POST /certificates/query` | 50 |
  | `:permissions` — `POST /permissions/query/*` | 100 |

  ## Examples

      iex> EhKsef.Limits.page_size_max(:invoice_metadata)
      250

      iex> EhKsef.Limits.page_size_max(:certificates)
      50

      iex> EhKsef.Limits.page_size_max(:permissions)
      100
  """
  @spec page_size_max(atom()) :: pos_integer()
  def page_size_max(group) when is_map_key(@page_size_maxima, group),
    do: Map.fetch!(@page_size_maxima, group)

  @doc """
  Validates a `pageSize` for an endpoint group, so a bad value fails here rather
  than as an opaque 21405 from KSeF.

  `nil` is allowed and means "let KSeF apply its default of 10".

  ## Examples

      iex> EhKsef.Limits.check_page_size(50, :invoice_metadata)
      :ok

      iex> EhKsef.Limits.check_page_size(nil, :tokens)
      :ok

      iex> {:error, error} = EhKsef.Limits.check_page_size(5, :tokens)
      iex> error.message
      "page_size must be between 10 and 100, got 5"

      iex> {:error, error} = EhKsef.Limits.check_page_size(200, :certificates)
      iex> error.message
      "page_size must be between 10 and 50, got 200"
  """
  @spec check_page_size(integer() | nil, atom()) :: :ok | {:error, EhKsef.Error.t()}
  def check_page_size(nil, _group), do: :ok

  def check_page_size(page_size, group) when is_integer(page_size) do
    max = page_size_max(group)

    if page_size >= @page_size_min and page_size <= max do
      :ok
    else
      {:error,
       EhKsef.Error.new(
         :validation,
         "page_size must be between #{@page_size_min} and #{max}, got #{page_size}"
       )}
    end
  end

  def check_page_size(page_size, _group),
    do:
      {:error,
       EhKsef.Error.new(:validation, "page_size must be an integer, got #{inspect(page_size)}")}

  @doc """
  Hard cap on records returned for one set of query filters.

  On reaching it the response carries `isTruncated: true`; to continue you must
  re-anchor `dateRange.from` to the last record's date and reset `pageOffset`.
  `EhKsef.Invoices.stream_metadata/3` does this for you.

  ## Examples

      iex> EhKsef.Limits.query_result_cap()
      10_000
  """
  @spec query_result_cap() :: pos_integer()
  def query_result_cap, do: @query_result_cap

  @doc """
  Invoice-count cap for a single export package produced by `POST /invoices/exports`.

  ## Examples

      iex> EhKsef.Limits.export_invoice_cap()
      10_000
  """
  @spec export_invoice_cap() :: pos_integer()
  def export_invoice_cap, do: @export_invoice_cap

  @doc """
  Compressed-size cap for a single export package, in bytes (1 GB).

  Reaching either this or `export_invoice_cap/0` truncates the export.

  ## Examples

      iex> EhKsef.Limits.export_size_cap_bytes()
      1_073_741_824
  """
  @spec export_size_cap_bytes() :: pos_integer()
  def export_size_cap_bytes, do: @export_size_cap_bytes

  @doc """
  Maximum size of one downloadable part of an export package, in bytes (50 MB).

  Each part is separately AES-256-CBC encrypted and separately hashed.

  ## Examples

      iex> EhKsef.Limits.export_part_max_bytes()
      52_428_800
  """
  @spec export_part_max_bytes() :: pos_integer()
  def export_part_max_bytes, do: @export_part_max_bytes

  @doc """
  How many days `GET /invoices/exports/{referenceNumber}` keeps an export's status.

  ## Examples

      iex> EhKsef.Limits.export_status_retention_days()
      7
  """
  @spec export_status_retention_days() :: pos_integer()
  def export_status_retention_days, do: @export_status_retention_days

  @doc """
  How long `GET /permissions/operations/{referenceNumber}` keeps reporting on a
  grant or revocation.

  Past this, the status is gone and KSeF answers HTTP 410 — which says nothing about
  whether the operation succeeded. Poll to a settled state rather than storing a
  reference number to check later.

  See [Odbieranie uprawnień](https://github.com/CIRFMF/ksef-api/blob/main/uprawnienia.md).

  ## Examples

      iex> EhKsef.Limits.permission_operation_retention_days()
      30
  """
  @spec permission_operation_retention_days() :: pos_integer()
  def permission_operation_retention_days, do: @permission_operation_retention_days

  @doc """
  Widest `dateRange` accepted by invoice queries, in days.

  KSeF rejects ranges wider than roughly three months; 89 days is the value proven
  in production. `EhKsef.Invoices.stream_metadata/3` chunks longer spans automatically.

  ## Examples

      iex> EhKsef.Limits.max_date_range_days()
      89
  """
  @spec max_date_range_days() :: pos_integer()
  def max_date_range_days, do: @max_date_range_days

  @doc """
  Validates the width of a `dateRange`, so a range wider than KSeF accepts fails
  here rather than as an opaque 21405 from the server.

  A `nil` `date_to` returns `:ok`. An open-ended range has no width we can compute:
  its effective end is KSeF's, and whether the server applies the width rule at all
  when `to` is absent has not been established. Rejecting one on that guess would
  break callers whose open-ended queries work today.

  The comparison truncates to whole days, so a range that overshoots by less than a
  day passes. That is deliberate: it never rejects a window
  `EhKsef.Invoices.stream_metadata/4` would itself send, and the guard exists to
  catch a range that is obviously too wide, not to adjudicate the boundary — 89 is
  an observed value, not a documented one.

  ## Examples

      iex> EhKsef.Limits.check_date_range(~U[2026-01-01 00:00:00Z], ~U[2026-03-01 00:00:00Z])
      :ok

      iex> EhKsef.Limits.check_date_range(~U[2026-01-01 00:00:00Z], nil)
      :ok

      iex> {:error, error} = EhKsef.Limits.check_date_range(~U[2026-01-01 00:00:00Z], ~U[2027-01-01 00:00:00Z])
      iex> error.message
      "date_from and date_to must be at most 89 days apart, got 365 (2026-01-01T00:00:00Z to 2027-01-01T00:00:00Z)"
  """
  @spec check_date_range(DateTime.t(), DateTime.t() | nil) :: :ok | {:error, EhKsef.Error.t()}
  def check_date_range(%DateTime{}, nil), do: :ok

  def check_date_range(%DateTime{} = from, %DateTime{} = to) do
    days = DateTime.diff(to, from, :day)

    if days <= @max_date_range_days do
      :ok
    else
      {:error,
       EhKsef.Error.new(
         :validation,
         "date_from and date_to must be at most #{@max_date_range_days} days apart, " <>
           "got #{days} (#{DateTime.to_iso8601(from)} to #{DateTime.to_iso8601(to)})"
       )}
    end
  end

  @doc """
  How many exports may run at once in one authenticated context.

  ## Examples

      iex> EhKsef.Limits.max_concurrent_exports()
      10
  """
  @spec max_concurrent_exports() :: pos_integer()
  def max_concurrent_exports, do: @max_concurrent_exports

  # --- Limits KSeF reports for the authenticated context --------------------

  @doc """
  Returns the sending caps in force for the authenticated context.

  Calls `GET /limits/context`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Limity-i-ograniczenia/paths/~1limits~1context/get)).
  Needs a session and no particular permission.

  These are the caps a sending session is judged against — invoice count and invoice
  size. Reading them before building a batch turns a rejected upload into a local
  decision. See `EhKsef.Limits.Context`.

  The numbers are per context, so a bureau working in a client's NIP reads that
  client's caps, not its own.

  ## Examples

      {:ok, limits} = EhKsef.Limits.context(config, session)

      if length(invoices) > limits.batch_session.max_invoices do
        raise "split the batch"
      end
  """
  @spec context(EhKsef.Config.t(), Session.t()) ::
          {:ok, Context.t()} | {:error, EhKsef.Error.t()}
  def context(%EhKsef.Config{} = config, %Session{} = session) do
    "/limits/context"
    |> Request.get(access_token: session.access_token)
    |> EhKsef.HTTP.request(config)
    |> decode_with(&Context.from_api/1)
  end

  @doc """
  Returns the certificate ceilings configured for the authenticated subject.

  Calls `GET /limits/subject`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Limity-i-ograniczenia/paths/~1limits~1subject/get)).
  Needs a session and no particular permission.

  **Before enrolling, `EhKsef.Certificates.limits/2` is usually the better call.** It
  reports what is left of these ceilings and KSeF's own verdict on whether another
  request would be accepted; this one reports the ceilings themselves. Both fields
  may be `nil` — see `EhKsef.Limits.Subject`.

  ## Examples

      {:ok, limits} = EhKsef.Limits.subject(config, session)
      limits.max_certificates
  """
  @spec subject(EhKsef.Config.t(), Session.t()) ::
          {:ok, Subject.t()} | {:error, EhKsef.Error.t()}
  def subject(%EhKsef.Config{} = config, %Session{} = session) do
    "/limits/subject"
    |> Request.get(access_token: session.access_token)
    |> EhKsef.HTTP.request(config)
    |> decode_with(&Subject.from_api/1)
  end

  @doc """
  Returns the API request rates currently in force, by category.

  Calls `GET /rate-limits`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Limity-i-ograniczenia/paths/~1rate-limits/get)).
  Needs a session and no particular permission.

  KSeF meters twelve categories separately, and `EhKsef.OpenAPI` records which one
  each endpoint belongs to. Reacting to a 429 is automatic and needs none of this;
  these numbers are for *staying under* the limit, which is the only thing that helps
  on the endpoints this library will not retry. See `EhKsef.Limits.ApiRates`.

  ## Examples

      {:ok, rates} = EhKsef.Limits.api_rates(config, session)
      {:ok, download} = EhKsef.Limits.ApiRates.fetch(rates, :invoice_download)
      download.per_second
  """
  @spec api_rates(EhKsef.Config.t(), Session.t()) ::
          {:ok, ApiRates.t()} | {:error, EhKsef.Error.t()}
  def api_rates(%EhKsef.Config{} = config, %Session{} = session) do
    "/rate-limits"
    |> Request.get(access_token: session.access_token)
    |> EhKsef.HTTP.request(config)
    |> decode_with(&ApiRates.from_api/1)
  end

  @spec decode_with({:ok, Response.t()} | {:error, EhKsef.Error.t()}, (map() -> term())) :: term()
  defp decode_with({:ok, %Response{} = response}, decoder) do
    with {:ok, body} <- ensure_success(response), do: decoder.(body)
  end

  defp decode_with({:error, _reason} = error, _decoder), do: error

  @spec ensure_success(Response.t()) :: {:ok, map()} | {:error, EhKsef.Error.t()}
  defp ensure_success(%Response{status: status, body: body})
       when status in 200..299 and is_map(body),
       do: {:ok, body}

  defp ensure_success(%Response{status: status, body: body}) when status in 200..299,
    do: {:error, EhKsef.Error.new(:api, "expected a JSON object, got #{inspect(body, limit: 5)}")}

  defp ensure_success(%Response{} = response),
    do: {:error, EhKsef.Error.from_response(response.status, response.body, response.headers)}
end
