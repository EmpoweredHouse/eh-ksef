defmodule EhKsef.Util do
  @moduledoc false

  # Small conversions shared across the API modules. Internal: callers have no
  # reason to reach for these, and nothing here is part of the library's contract.
  # Kept documented and specced for maintainers, but hidden from the docs so it is
  # not mistaken for public API.

  @doc """
  Parses an ISO 8601 timestamp, returning `nil` rather than raising on anything
  unparseable.

  KSeF timestamps are ISO 8601 with an offset. A missing or malformed one is worth
  tolerating: it is never the primary result of a call, and failing the whole
  request over an unreadable `validUntil` would be worse than reporting `nil`.

  ## Examples

      iex> EhKsef.Util.parse_datetime("2026-09-01T10:10:00+00:00")
      ~U[2026-09-01 10:10:00Z]

      iex> EhKsef.Util.parse_datetime(nil)
      nil

      iex> EhKsef.Util.parse_datetime("not a timestamp")
      nil
  """
  @spec parse_datetime(term()) :: DateTime.t() | nil
  def parse_datetime(value) when is_binary(value) do
    case DateTime.from_iso8601(value) do
      {:ok, datetime, _offset} -> datetime
      {:error, _reason} -> nil
    end
  end

  def parse_datetime(_value), do: nil

  @doc """
  Parses an ISO 8601 date, returning `nil` for anything unparseable.

  KSeF spells plain dates without a time — `DataWystawieniaFaktury` in a UPO, for
  instance — so they need a parser separate from `parse_datetime/1`.

  ## Examples

      iex> EhKsef.Util.parse_date("2026-09-01")
      ~D[2026-09-01]

      iex> EhKsef.Util.parse_date("nonsense")
      nil

      iex> EhKsef.Util.parse_date(nil)
      nil
  """
  @spec parse_date(String.t() | nil) :: Date.t() | nil
  def parse_date(value) when is_binary(value) do
    case Date.from_iso8601(value) do
      {:ok, date} -> date
      _invalid -> nil
    end
  end

  def parse_date(_value), do: nil

  @doc """
  Formats a `DateTime` the way KSeF expects in request bodies.

  ## Examples

      iex> EhKsef.Util.format_datetime(~U[2026-09-01 10:00:00Z])
      "2026-09-01T10:00:00Z"
  """
  @spec format_datetime(DateTime.t()) :: String.t()
  def format_datetime(%DateTime{} = datetime),
    do: datetime |> DateTime.truncate(:second) |> DateTime.to_iso8601()

  @doc """
  Drops keys whose value is `nil`, so optional fields are omitted from a request
  body rather than sent as explicit nulls.

  KSeF rejects some explicit nulls that it accepts as absent fields.

  ## Examples

      iex> EhKsef.Util.compact(%{"a" => 1, "b" => nil})
      %{"a" => 1}
  """
  @spec compact(map()) :: map()
  def compact(map) when is_map(map),
    do: Map.reject(map, fn {_key, value} -> is_nil(value) end)
end
