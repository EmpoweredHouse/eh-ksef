defmodule EhKsef.Server.View do
  @moduledoc """
  Renders library values as the JSON the headless service serves.

  The library models KSeF in Elixir's idiom — snake_case fields, `?` on booleans — and
  `Map.from_struct/1` would leak that straight into the response body, giving a mixture
  of `hasMore` and `can_request?` in one API. A generated client would then carry a
  `self_invoicing?` property, which most generators mangle.

  So every response goes through here, and one rule applies to all of them: drop the
  trailing `?`, and fold snake_case to camelCase. `can_request?` becomes `canRequest`,
  `ksef_number` becomes `ksefNumber`. That matches the casing the service already
  *accepts* in `EhKsef.Server.Params`, so a client speaks one convention in both
  directions.

  Timestamps, dates and decimals are left alone for `Jason` to encode — decimals become
  JSON strings rather than numbers, because a float would silently round money.
  """

  # Rendered by Jason's own encoders. Recursing into them would turn a DateTime into
  # its internal fields, which is never what a caller wants.
  @opaque_structs [Date, DateTime, NaiveDateTime, Time, Decimal]

  @doc """
  Renders a struct, map, or list as JSON-ready data with camelCase keys.

  Walks nested maps and lists. Anything that is not a map or list — including
  `DateTime` and `Decimal` — is returned untouched.

  ## Examples

      iex> EhKsef.Server.View.render(%{can_request?: true, seller_nip: "5265877635"})
      %{"canRequest" => true, "sellerNip" => "5265877635"}

      iex> EhKsef.Server.View.render(%{parts: [%{encrypted_hash: "abc", ordinal: 1}]})
      %{"parts" => [%{"encryptedHash" => "abc", "ordinal" => 1}]}

      iex> EhKsef.Server.View.render(%{issued_at: ~U[2026-09-01 10:00:00Z]})
      %{"issuedAt" => ~U[2026-09-01 10:00:00Z]}

  Keys that are already camelCase are left as they are, so a hand-built map and a
  struct render the same way:

      iex> EhKsef.Server.View.render(%{"hasMore" => false})
      %{"hasMore" => false}
  """
  @spec render(term()) :: term()
  def render(%struct{} = value) when struct in @opaque_structs, do: value

  def render(%_struct{} = value), do: value |> Map.from_struct() |> render()

  def render(%{} = value) do
    Map.new(value, fn {key, nested} -> {key(key), render(nested)} end)
  end

  def render(value) when is_list(value), do: Enum.map(value, &render/1)

  def render(value), do: value

  @doc """
  Folds one key to its JSON spelling: no trailing `?`, camelCase.

  ## Examples

      iex> EhKsef.Server.View.key(:permanent_storage_hwm_date)
      "permanentStorageHwmDate"

      iex> EhKsef.Server.View.key(:self_invoicing?)
      "selfInvoicing"

      iex> EhKsef.Server.View.key(:nip)
      "nip"
  """
  @spec key(atom() | String.t()) :: String.t()
  def key(key) do
    [first | rest] =
      key
      |> to_string()
      |> String.trim_trailing("?")
      |> String.split("_", trim: true)

    Enum.reduce(rest, first, fn segment, acc -> acc <> upcase_first(segment) end)
  end

  # Deliberately not `String.capitalize/1`, which downcases the rest of the segment —
  # that would turn an already-camelCase segment into something else and make `key/1`
  # non-idempotent.
  @spec upcase_first(String.t()) :: String.t()
  defp upcase_first(<<first::utf8, rest::binary>>), do: String.upcase(<<first::utf8>>) <> rest
  defp upcase_first(""), do: ""
end
