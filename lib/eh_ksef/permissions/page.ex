defmodule EhKsef.Permissions.Page do
  @moduledoc """
  One page of permission records, and whether there is another.

  Paging here is the simple kind: read `:has_more?`, and if it is true ask again with
  the offset advanced by the page size. There is no truncation signal — unlike
  `EhKsef.Invoices.Page`, these endpoints have no record cap to re-anchor around, so a
  loop that stops when `:has_more?` is false has seen everything.

      defp all_grants(config, session, offset \\\\ 0, acc \\\\ []) do
        {:ok, page} =
          EhKsef.Permissions.query_personal_grants(config, session, [],
            page_offset: offset,
            page_size: 100
          )

        acc = acc ++ page.items

        if page.has_more?, do: all_grants(config, session, offset + 1, acc), else: acc
      end

  Note `page_offset` counts **pages**, not records.

  ## Why the field is `:items`

  KSeF names the array three different ways across the permission queries —
  `permissions`, `authorizationGrants`, `roles` — for what is structurally the same
  page. Naming the field after any one of them would mean renaming it later, so it
  takes the neutral name, as `EhKsef.Tokens.TokenList` already does.

  The page is `Enumerable`, so `Enum.filter(page, & &1.can_delegate?)` works directly.
  """

  @typedoc """
  A page of `item`.

  The type is parameterised so each endpoint's spec can be exact —
  `EhKsef.Permissions.Page.t(EhKsef.Permissions.PersonalGrant.t())` — while this
  module stays ignorant of every endpoint.
  """
  @type t(item) :: %__MODULE__{items: [item], has_more?: boolean()}

  @typedoc "A page of some permission record."
  @type t :: t(struct())

  defstruct items: [], has_more?: false

  @doc """
  Decodes a paged permissions response.

  `key` is the array's name in the body and `decoder` decodes one element. One
  undecodable element fails the whole page: a caller cannot act on a list that
  silently lost a row, and a permission list with a hole in it is exactly the silent
  failure this library exists to avoid.

  ## Examples

      iex> body = %{
      ...>   "permissions" => [%{"id" => "0f8b2c1e-4a5d-4c9e-8b7a-1d2e3f4a5b6c"}],
      ...>   "hasMore" => true
      ...> }
      iex> {:ok, page} =
      ...>   EhKsef.Permissions.Page.from_api(
      ...>     body,
      ...>     "permissions",
      ...>     &EhKsef.Permissions.PersonalGrant.from_api/1
      ...>   )
      iex> {length(page.items), page.has_more?}
      {1, true}

      iex> {:ok, page} = EhKsef.Permissions.Page.from_api(%{}, "permissions", &{:ok, &1})
      iex> {page.items, page.has_more?}
      {[], false}
  """
  @spec from_api(map(), String.t(), (map() -> {:ok, struct()} | {:error, EhKsef.Error.t()})) ::
          {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_api(%{} = body, key, decoder) when is_binary(key) and is_function(decoder, 1) do
    with {:ok, items} <- decode_all(body |> Map.get(key, []) |> List.wrap(), decoder) do
      {:ok, %__MODULE__{items: items, has_more?: has_more?(body)}}
    end
  end

  # Anything but an explicit `false` (or an absent flag) counts as "there may be
  # more". The two ways to be wrong are not symmetric: reading `true` as `false`
  # silently drops permissions the caller will never ask for again, while the
  # reverse costs one request that comes back empty.
  @spec has_more?(map()) :: boolean()
  defp has_more?(body), do: Map.get(body, "hasMore", false) not in [false, nil]

  @spec decode_all([map()], (map() -> {:ok, struct()} | {:error, EhKsef.Error.t()})) ::
          {:ok, [struct()]} | {:error, EhKsef.Error.t()}
  defp decode_all(entries, decoder) do
    entries
    |> Enum.reduce_while({:ok, []}, fn entry, {:ok, acc} ->
      case decoder.(entry) do
        {:ok, decoded} -> {:cont, {:ok, [decoded | acc]}}
        {:error, _reason} = error -> {:halt, error}
      end
    end)
    |> case do
      {:ok, decoded} -> {:ok, Enum.reverse(decoded)}
      {:error, _reason} = error -> error
    end
  end

  defimpl Enumerable do
    def count(page), do: {:ok, length(page.items)}
    def member?(page, element), do: {:ok, Enum.member?(page.items, element)}
    # `{:error, __MODULE__}` sends `Enum.slice/3` back to `reduce/3` below, which
    # is correct for a page of at most 100 records. Delegating to
    # `Enumerable.List.slice/1` instead would return `{:error, Enumerable.List}`
    # and send it to `Enumerable.List.reduce/3` with this struct, which raises.
    def slice(_page), do: {:error, __MODULE__}
    def reduce(page, acc, fun), do: Enumerable.List.reduce(page.items, acc, fun)
  end
end
