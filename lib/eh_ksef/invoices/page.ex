defmodule EhKsef.Invoices.Page do
  @moduledoc """
  One page of invoice metadata, and the two flags that say how to continue.

  Paging here is unusual, and getting it wrong silently loses invoices. There are
  **two** independent "there is more" signals:

    * `:has_more?` — more results for the current filters. Advance `pageOffset`.
    * `:truncated?` — the filter set has hit KSeF's hard cap of 10 000 records
      (`EhKsef.Limits.query_result_cap/0`). Advancing the offset will **not** reach the
      rest; you must narrow the date range instead, re-anchoring `from` to the last
      record you saw, and reset the offset to zero.

  So:

  | `has_more?` | `truncated?` | What to do |
  | :---: | :---: | --- |
  | `false` | — | Done. |
  | `true` | `false` | Next page: increase `pageOffset`. |
  | `true` | `true` | Re-anchor `dateRange.from` to the last record's date, reset `pageOffset`. |

  `EhKsef.Invoices.stream_metadata/3` implements this; reach for it rather than
  driving `query_metadata/3` by hand.

  See [Przyrostowe pobieranie faktur](https://github.com/CIRFMF/ksef-api/blob/main/pobieranie-faktur/przyrostowe-pobieranie-faktur.md).
  """

  alias EhKsef.Invoices.Metadata

  @typedoc """
  A page of results.

    * `:permanent_storage_hwm_date` — KSeF's high-water mark: the point up to which
      permanent-storage dates are settled. Reading past it risks missing invoices
      that are still being assigned a date, so an incremental sync should stop here
      and resume from it next time.
  """
  @type t :: %__MODULE__{
          invoices: [Metadata.t()],
          has_more?: boolean(),
          truncated?: boolean(),
          permanent_storage_hwm_date: DateTime.t() | nil
        }

  defstruct invoices: [], has_more?: false, truncated?: false, permanent_storage_hwm_date: nil

  @doc """
  Decodes the body of `POST /invoices/query/metadata`.

  ## Examples

      iex> body = %{
      ...>   "invoices" => [%{"ksefNumber" => "5265877635-20260901-01ABCDEF1234-7A"}],
      ...>   "hasMore" => true,
      ...>   "isTruncated" => false
      ...> }
      iex> {:ok, page} = EhKsef.Invoices.Page.from_api(body)
      iex> {length(page.invoices), page.has_more?, page.truncated?}
      {1, true, false}
  """
  @spec from_api(map()) :: {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_api(%{} = body) do
    with {:ok, invoices} <- decode_invoices(Map.get(body, "invoices", [])) do
      {:ok,
       %__MODULE__{
         invoices: invoices,
         has_more?: Map.get(body, "hasMore", false),
         truncated?: Map.get(body, "isTruncated", false),
         permanent_storage_hwm_date:
           EhKsef.Util.parse_datetime(Map.get(body, "permanentStorageHwmDate"))
       }}
    end
  end

  @doc """
  Returns the latest value of `date_type` across this page's invoices, or `nil`.

  This is the cursor for the next request. Taking the maximum rather than the last
  element is deliberate: it stays correct even if the ordering ever changes, and a
  cursor that moves backwards would re-read invoices forever.

  ## Examples

      iex> page = %EhKsef.Invoices.Page{invoices: [
      ...>   %EhKsef.Invoices.Metadata{ksef_number: "a", permanent_storage_date: ~U[2026-09-01 10:00:00Z]},
      ...>   %EhKsef.Invoices.Metadata{ksef_number: "b", permanent_storage_date: ~U[2026-09-02 10:00:00Z]}
      ...> ]}
      iex> EhKsef.Invoices.Page.cursor(page, :permanent_storage)
      ~U[2026-09-02 10:00:00Z]

      iex> EhKsef.Invoices.Page.cursor(%EhKsef.Invoices.Page{}, :permanent_storage)
      nil
  """
  @spec cursor(t(), EhKsef.Types.date_type()) :: DateTime.t() | nil
  def cursor(%__MODULE__{invoices: invoices}, date_type) do
    invoices
    |> Enum.map(&cursor_field(&1, date_type))
    |> Enum.reject(&is_nil/1)
    |> case do
      [] -> nil
      dates -> Enum.max(dates, DateTime)
    end
  end

  @spec cursor_field(Metadata.t(), EhKsef.Types.date_type()) :: DateTime.t() | nil
  defp cursor_field(%Metadata{permanent_storage_date: date}, :permanent_storage), do: date
  defp cursor_field(%Metadata{invoicing_date: date}, :invoicing), do: date

  # `issueDate` is a plain date, so it is widened to a UTC datetime to serve as a
  # cursor. That loses intra-day ordering, which is one more reason to prefer
  # :permanent_storage for incremental sync.
  defp cursor_field(%Metadata{issue_date: nil}, :issue), do: nil

  defp cursor_field(%Metadata{issue_date: date}, :issue),
    do: DateTime.new!(date, ~T[00:00:00], "Etc/UTC")

  @spec decode_invoices([map()]) :: {:ok, [Metadata.t()]} | {:error, EhKsef.Error.t()}
  defp decode_invoices(entries) do
    entries
    |> Enum.reduce_while({:ok, []}, fn entry, {:ok, acc} ->
      case Metadata.from_api(entry) do
        {:ok, metadata} -> {:cont, {:ok, [metadata | acc]}}
        {:error, _reason} = error -> {:halt, error}
      end
    end)
    |> case do
      {:ok, invoices} -> {:ok, Enum.reverse(invoices)}
      error -> error
    end
  end
end
