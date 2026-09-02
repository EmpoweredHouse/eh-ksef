defmodule EhKsef.Auth.SessionList do
  @moduledoc """
  A page of authentication sessions from `GET /auth/sessions`.

  This endpoint pages with an opaque **continuation token**, not with a numeric
  offset: pass the token from one response back as `:continuation_token` on the
  next call. A `nil` token means the last page.

  It is `Enumerable`, so a page can be iterated directly:

      {:ok, page} = EhKsef.Auth.list_sessions(config, session)
      Enum.filter(page, & &1.current?)
  """

  alias EhKsef.Auth.SessionInfo

  @typedoc "One page of sessions, plus the token that fetches the next."
  @type t :: %__MODULE__{
          items: [SessionInfo.t()],
          continuation_token: String.t() | nil
        }

  defstruct items: [], continuation_token: nil

  @doc """
  Builds a page from the API response body.

  ## Examples

      iex> page = EhKsef.Auth.SessionList.from_api(%{
      ...>   "items" => [%{"referenceNumber" => "20260901-AU-ABC"}],
      ...>   "continuationToken" => "next-page"
      ...> })
      iex> {length(page.items), page.continuation_token}
      {1, "next-page"}
  """
  @spec from_api(map()) :: t()
  def from_api(%{} = payload) do
    %__MODULE__{
      items: payload |> Map.get("items", []) |> List.wrap() |> Enum.map(&SessionInfo.from_api/1),
      continuation_token: payload["continuationToken"]
    }
  end

  @doc """
  Whether another page is available.

  ## Examples

      iex> EhKsef.Auth.SessionList.has_more?(%EhKsef.Auth.SessionList{continuation_token: "t"})
      true

      iex> EhKsef.Auth.SessionList.has_more?(%EhKsef.Auth.SessionList{})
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
