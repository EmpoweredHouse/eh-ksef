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

  These are the documented, static limits. KSeF also reports the live, per-context
  values through `GET /limits/context` and `GET /rate-limits`, which this library
  does not yet wrap — see the roadmap in the README.
  """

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

  @metadata_page_max_size 100
  @query_result_cap 10_000
  @export_invoice_cap 10_000
  @export_size_cap_bytes 1024 * 1024 * 1024
  @export_part_max_bytes 50 * 1024 * 1024
  @export_status_retention_days 7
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
  padding and pushes the uploaded bytes slightly over. `EhKsef.Sessions.prepare_package/4`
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
  Largest `pageSize` accepted by `POST /invoices/query/metadata`.

  ## Examples

      iex> EhKsef.Limits.metadata_page_max_size()
      100
  """
  @spec metadata_page_max_size() :: pos_integer()
  def metadata_page_max_size, do: @metadata_page_max_size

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
  How many exports may run at once in one authenticated context.

  ## Examples

      iex> EhKsef.Limits.max_concurrent_exports()
      10
  """
  @spec max_concurrent_exports() :: pos_integer()
  def max_concurrent_exports, do: @max_concurrent_exports
end
