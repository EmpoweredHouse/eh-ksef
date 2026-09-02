defmodule EhKsef.HTTP.Response do
  @moduledoc """
  A completed HTTP exchange, as handed back by a `EhKsef.HTTP` implementation.

  A `%EhKsef.HTTP.Response{}` says nothing about success — KSeF answers with 4xx for
  rejected requests and, on a few endpoints, with 200 for failures reported inside
  the body. Use `success?/1` for the transport-level check and
  `EhKsef.Error.from_response/3` to turn a failure into a structured error.
  """

  @typedoc """
  A completed response.

    * `:body` is a decoded map or **list** for JSON — `GET /security/public-key-certificates`
      answers with a bare array — or a raw binary for XML, ZIP parts and anything else.
    * `:headers` names are lowercase.
  """
  @type t :: %__MODULE__{
          status: non_neg_integer(),
          body: map() | list() | binary() | nil,
          headers: [{String.t(), String.t()}]
        }

  @enforce_keys [:status]
  defstruct [:status, :body, headers: []]

  @doc """
  Whether the status code is in the 2xx range.

  ## Examples

      iex> EhKsef.HTTP.Response.success?(%EhKsef.HTTP.Response{status: 202})
      true

      iex> EhKsef.HTTP.Response.success?(%EhKsef.HTTP.Response{status: 429})
      false
  """
  @spec success?(t()) :: boolean()
  def success?(%__MODULE__{status: status}), do: status >= 200 and status < 300

  @doc """
  Fetches one header value, or `nil`.

  ## Examples

      iex> response = %EhKsef.HTTP.Response{status: 429, headers: [{"retry-after", "30"}]}
      iex> EhKsef.HTTP.Response.header(response, "retry-after")
      "30"

      iex> EhKsef.HTTP.Response.header(%EhKsef.HTTP.Response{status: 200}, "retry-after")
      nil
  """
  @spec header(t(), String.t()) :: String.t() | nil
  def header(%__MODULE__{headers: headers}, name) do
    case List.keyfind(headers, String.downcase(name), 0) do
      {_name, value} -> value
      nil -> nil
    end
  end
end
