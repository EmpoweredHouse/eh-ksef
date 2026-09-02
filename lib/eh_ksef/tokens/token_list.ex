defmodule EhKsef.Tokens.TokenList do
  @moduledoc """
  A page of token metadata from `GET /tokens`.

  Pages with an opaque **continuation token**, not a numeric offset: pass the
  token from one response back as `:continuation_token` on the next call. A `nil`
  token means the last page. Sending `pageOffset` here does nothing — KSeF ignores
  it, and you silently receive the first page again.

  It is `Enumerable`, so a page can be iterated directly:

      {:ok, page} = EhKsef.Tokens.list(config, session)
      Enum.filter(page, &EhKsef.Tokens.Token.usable?/1)
  """

  alias EhKsef.Tokens.Token

  @typedoc "One page of tokens, plus the token that fetches the next."
  @type t :: %__MODULE__{items: [Token.t()], continuation_token: String.t() | nil}

  defstruct items: [], continuation_token: nil

  @doc """
  Decodes the body of `GET /tokens`.

  ## Examples

      iex> {:ok, page} =
      ...>   EhKsef.Tokens.TokenList.from_api(%{
      ...>     "tokens" => [%{"referenceNumber" => "20260901-TK-ABC", "status" => "Active"}],
      ...>     "continuationToken" => "next-page"
      ...>   })
      iex> {length(page.items), page.continuation_token}
      {1, "next-page"}
  """
  @spec from_api(map()) :: {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_api(%{} = payload) do
    payload
    |> Map.get("tokens", [])
    |> List.wrap()
    |> Enum.reduce_while({:ok, []}, fn entry, {:ok, acc} ->
      case Token.from_api(entry) do
        {:ok, token} -> {:cont, {:ok, [token | acc]}}
        {:error, _reason} = error -> {:halt, error}
      end
    end)
    |> case do
      {:ok, tokens} ->
        {:ok,
         %__MODULE__{
           items: Enum.reverse(tokens),
           continuation_token: payload["continuationToken"]
         }}

      {:error, _reason} = error ->
        error
    end
  end

  @doc """
  Whether another page is available.

  ## Examples

      iex> EhKsef.Tokens.TokenList.has_more?(%EhKsef.Tokens.TokenList{continuation_token: "t"})
      true

      iex> EhKsef.Tokens.TokenList.has_more?(%EhKsef.Tokens.TokenList{})
      false
  """
  @spec has_more?(t()) :: boolean()
  def has_more?(%__MODULE__{continuation_token: token}), do: is_binary(token)

  defimpl Enumerable do
    def count(%{items: items}), do: {:ok, length(items)}
    def member?(%{items: items}, value), do: {:ok, Enum.member?(items, value)}
    # `{:error, __MODULE__}` sends `Enum.slice/3` back to `reduce/3` below, which
    # is correct for one bounded page. Delegating to `Enumerable.List.slice/1`
    # instead returns `{:error, Enumerable.List}` for any non-empty list, sending
    # the slice to `Enumerable.List.reduce/3` with this struct, which raises.
    def slice(_list), do: {:error, __MODULE__}
    def reduce(%{items: items}, acc, fun), do: Enumerable.List.reduce(items, acc, fun)
  end
end
