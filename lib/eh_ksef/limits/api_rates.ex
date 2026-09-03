defmodule EhKsef.Limits.ApiRates do
  @moduledoc """
  The request rates currently in force, from `GET /rate-limits`.

  KSeF does not meter the API as a whole. It meters twelve categories separately,
  and every endpoint belongs to exactly one of them — `EhKsef.OpenAPI` records which,
  in each entry's `rate_limit.group`, under the same names this struct uses as
  fields. Exporting invoices flat out therefore does not slow down sending them.

  ## Why read them rather than trust the published table

  The endpoint is named *"aktualnie obowiązujące"* — currently in force. The numbers
  in the Ministry's [published table](https://github.com/CIRFMF/ksef-api/blob/main/limity/limity-api.md)
  are the defaults; these are the ones your context will actually be judged against,
  and they can change without the document changing. A client that hard-codes the
  published figures either drifts under them, wasting throughput, or over them, and
  discovers it as HTTP 429.

  ## What this endpoint does *not* cover

  Eight endpoints are metered outside the twelve categories, at 60 requests a second,
  and none of them appear here — every `/auth/*` endpoint, plus `GET /peppol/query`
  and `GET /security/public-key-certificates`.

  That is an awkward gap, because authentication is exactly where a 429 hurts most:
  `POST /auth/challenge`, `/auth/token/redeem` and `/auth/token/refresh` consume
  single-use state, so this library never retries them and a rate-limited
  authentication is a hard failure. For those, `EhKsef.OpenAPI` is the only source of
  a limit — see each operation's `rate_limit`. See also `EhKsef.RateLimiter`.
  """

  alias EhKsef.Limits.Rate

  # The wire name of each category, and the field it decodes into. The wire names
  # are also what `EhKsef.OpenAPI` records per endpoint, so the two line up.
  @categories [
    {"onlineSession", :online_session},
    {"batchSession", :batch_session},
    {"invoiceSend", :invoice_send},
    {"invoiceStatus", :invoice_status},
    {"sessionList", :session_list},
    {"sessionInvoiceList", :session_invoice_list},
    {"sessionMisc", :session_misc},
    {"invoiceMetadata", :invoice_metadata},
    {"invoiceExport", :invoice_export},
    {"invoiceExportStatus", :invoice_export_status},
    {"invoiceDownload", :invoice_download},
    {"other", :other}
  ]

  @fields Enum.map(@categories, &elem(&1, 1))

  @typedoc "One of the twelve metered categories."
  @type category ::
          :online_session
          | :batch_session
          | :invoice_send
          | :invoice_status
          | :session_list
          | :session_invoice_list
          | :session_misc
          | :invoice_metadata
          | :invoice_export
          | :invoice_export_status
          | :invoice_download
          | :other

  @typedoc """
  Every category's allowance, plus anything KSeF has added since.

  `:unrecognized` holds the *names* of categories this version of the library does
  not know — nothing more. It exists so that a category added by the Ministry is
  visible rather than dropped on the floor, and it carries names rather than values
  so that an unknown wire shape does not become part of this library's contract.
  A non-empty list means the library is behind; please report it.
  """
  @type t :: %__MODULE__{
          online_session: Rate.t(),
          batch_session: Rate.t(),
          invoice_send: Rate.t(),
          invoice_status: Rate.t(),
          session_list: Rate.t(),
          session_invoice_list: Rate.t(),
          session_misc: Rate.t(),
          invoice_metadata: Rate.t(),
          invoice_export: Rate.t(),
          invoice_export_status: Rate.t(),
          invoice_download: Rate.t(),
          other: Rate.t(),
          unrecognized: [String.t()]
        }

  @enforce_keys @fields
  defstruct @fields ++ [unrecognized: []]

  @doc """
  The twelve categories KSeF meters, as atoms.

  ## Examples

      iex> :invoice_export in EhKsef.Limits.ApiRates.categories()
      true

      iex> length(EhKsef.Limits.ApiRates.categories())
      12
  """
  @spec categories() :: [category()]
  def categories, do: @fields

  @doc """
  Looks up one category's allowance.

  Returns `:error` for anything that is not one of `categories/0`, so a typo fails
  where it is written rather than reading as a missing limit. The argument is typed
  `atom()` rather than `t:category/0` for that reason: rejecting an unknown category
  is the documented behaviour, so a caller passing one through must not be a Dialyzer
  error.

  ## Examples

      iex> rate = %{"perSecond" => 10, "perMinute" => 30, "perHour" => 120}
      iex> body = Map.new(~w(
      ...>   onlineSession batchSession invoiceSend invoiceStatus sessionList
      ...>   sessionInvoiceList sessionMisc invoiceMetadata invoiceExport
      ...>   invoiceExportStatus invoiceDownload other
      ...> ), &{&1, rate})
      iex> {:ok, rates} = EhKsef.Limits.ApiRates.from_api(body)
      iex> {:ok, download} = EhKsef.Limits.ApiRates.fetch(rates, :invoice_download)
      iex> download.per_hour
      120
      iex> EhKsef.Limits.ApiRates.fetch(rates, :invoice_dowload)
      :error
  """
  @spec fetch(t(), atom()) :: {:ok, Rate.t()} | :error
  def fetch(%__MODULE__{} = rates, category) when category in @fields,
    do: {:ok, Map.fetch!(rates, category)}

  def fetch(%__MODULE__{}, _category), do: :error

  @doc """
  Decodes the body of `GET /rate-limits`.

  All twelve categories are required by the specification, and a missing one is an
  error: a caller pacing itself against a category that silently defaulted would be
  pacing against a number this library invented.

  ## Examples

      iex> rate = %{"perSecond" => 10, "perMinute" => 30, "perHour" => 120}
      iex> body = Map.new(~w(
      ...>   onlineSession batchSession invoiceSend invoiceStatus sessionList
      ...>   sessionInvoiceList sessionMisc invoiceMetadata invoiceExport
      ...>   invoiceExportStatus invoiceDownload other
      ...> ), &{&1, rate})
      iex> {:ok, rates} = EhKsef.Limits.ApiRates.from_api(body)
      iex> {rates.invoice_send.per_second, rates.unrecognized}
      {10, []}
  """
  @spec from_api(map()) :: {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_api(body) when is_map(body) do
    with {:ok, decoded} <- decode_categories(body) do
      {:ok, struct!(__MODULE__, [{:unrecognized, unrecognized(body)} | decoded])}
    end
  end

  def from_api(body),
    do: {:error, EhKsef.Error.new(:api, "expected a rate limits object", raw: body)}

  @spec decode_categories(map()) :: {:ok, [{category(), Rate.t()}]} | {:error, EhKsef.Error.t()}
  defp decode_categories(body) do
    Enum.reduce_while(@categories, {:ok, []}, fn {wire, field}, {:ok, acc} ->
      case decode_category(body, wire) do
        {:ok, rate} -> {:cont, {:ok, [{field, rate} | acc]}}
        {:error, _reason} = error -> {:halt, error}
      end
    end)
  end

  @spec decode_category(map(), String.t()) :: {:ok, Rate.t()} | {:error, EhKsef.Error.t()}
  defp decode_category(body, wire) do
    case Map.fetch(body, wire) do
      {:ok, value} when is_map(value) ->
        Rate.from_api(value)

      # Present but unusable is a different fault from absent, and saying "missing"
      # for a `null` sends whoever reads the error looking for the wrong thing.
      {:ok, value} ->
        {:error,
         EhKsef.Error.new(
           :api,
           "the rate limits response has `#{wire}`, but it is " <>
             "#{inspect(value, limit: 5)} rather than a rate object",
           raw: body
         )}

      :error ->
        {:error,
         EhKsef.Error.new(:api, "the rate limits response is missing `#{wire}`", raw: body)}
    end
  end

  @spec unrecognized(map()) :: [String.t()]
  defp unrecognized(body) do
    known = MapSet.new(@categories, &elem(&1, 0))

    body
    |> Map.keys()
    |> Enum.filter(&is_binary/1)
    |> Enum.reject(&MapSet.member?(known, &1))
    |> Enum.sort()
  end
end
