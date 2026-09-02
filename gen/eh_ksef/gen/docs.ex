defmodule EhKsef.Gen.Docs do
  @moduledoc false

  # Derives documentation links, and extracts the structured data hiding in KSeF's
  # Polish prose descriptions.
  #
  # Development-only. See `Mix.Tasks.EhKsef.Gen`.

  @base "https://api.ksef.mf.gov.pl/docs/v2/index.html"

  # ExDoc-style anchors: the tag with Polish diacritics folded away and spaces hyphenated,
  # then the path with `/`, `{` and `}` percent/tilde-encoded the way Redocly does it.
  # Verified against every hand-written link in `lib/` — see `test/open_api_test.exs`.
  @doc false
  @spec url(String.t(), String.t(), String.t()) :: String.t()
  def url(tag, path, method) do
    encoded =
      path
      |> String.replace("/", "~1")
      |> String.replace("{", "%7B")
      |> String.replace("}", "%7D")

    "#{@base}#tag/#{slug(tag)}/paths/#{encoded}/#{method}"
  end

  @doc false
  @spec tag_url(String.t()) :: String.t()
  def tag_url(tag), do: "#{@base}#tag/#{slug(tag)}"

  @doc false
  @spec slug(String.t()) :: String.t()
  def slug(tag) do
    tag
    # `ł` has no combining form, so NFD leaves it alone; it has to go first.
    |> String.replace("ł", "l")
    |> String.replace("Ł", "L")
    |> String.normalize(:nfd)
    |> String.replace(~r/[\x{0300}-\x{036f}]/u, "")
    |> String.replace(" ", "-")
  end

  # Every operation's 429 description carries a markdown table naming the request limits
  # and the bucket they are counted against:
  #
  #     | **Limity liczby żądań** | 10 | 30 | 120 | other
  #
  # The group names are the property names of `EffectiveApiRateLimits`, i.e. the same
  # taxonomy `GET /rate-limits` reports live.
  @doc false
  @spec rate_limit(map()) :: map() | nil
  def rate_limit(operation) do
    description = get_in(operation, ["responses", "429", "description"]) || ""

    case Regex.run(~r/\|\s*\*\*Limity liczby żądań\*\*\s*\|([^\n]+)/u, description) do
      [_all, row] -> parse_row(row)
      nil -> nil
    end
  end

  @spec parse_row(String.t()) :: map() | nil
  defp parse_row(row) do
    case row |> String.split("|") |> Enum.map(&String.trim/1) |> Enum.reject(&(&1 == "")) do
      # The columns are req/s, req/min, req/h and the group. KSeF writes "-" for a
      # limit it does not publish — the authentication endpoints, for instance, give a
      # per-second cap and belong to no named bucket.
      [per_second, per_minute, per_hour, group] ->
        %{
          group: optional(group),
          per_second: to_integer(per_second),
          per_minute: to_integer(per_minute),
          per_hour: to_integer(per_hour)
        }

      _unrecognised ->
        nil
    end
  end

  @spec optional(String.t()) :: String.t() | nil
  defp optional("-"), do: nil
  defp optional(value), do: value

  @spec to_integer(String.t()) :: integer() | nil
  defp to_integer(value) do
    case Integer.parse(value) do
      {integer, _rest} -> integer
      :error -> nil
    end
  end
end
