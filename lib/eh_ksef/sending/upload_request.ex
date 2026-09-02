defmodule EhKsef.Sending.UploadRequest do
  @moduledoc """
  Where and how to upload one part of a batch package.

  KSeF returns one of these per declared part when a batch session opens, as a
  presigned URL with the method and headers it was signed for. They are used
  **verbatim** by `EhKsef.Sending.upload_part/3`: the signature covers the method and
  the headers, so an added, dropped or re-cased header invalidates the upload.

  You should not need to build one — `EhKsef.Sending.open_batch/4` returns them on the
  session, in `:upload_requests`.

  See [Sesja wsadowa](https://github.com/CIRFMF/ksef-api/blob/main/sesja-wsadowa.md).
  """

  @typedoc """
  A presigned upload target for one package part.

    * `:ordinal` — which part this is for, one-based, as declared in the session. `nil`
      when KSeF does not echo it, in which case order is positional.
    * `:headers` — sent exactly as given, lowercased for HTTP/2. Do not add to them.
  """
  @type t :: %__MODULE__{
          ordinal: pos_integer() | nil,
          method: EhKsef.HTTP.Request.method(),
          url: String.t(),
          headers: [{String.t(), String.t()}]
        }

  @enforce_keys [:method, :url]
  defstruct [:ordinal, :method, :url, headers: []]

  @doc """
  Decodes one entry of a batch session's `partUploadRequests`.

  Defaults the method to `PUT`, which is what KSeF uses, and lowercases header
  names — HTTP/2 requires it, and the presigned signature is computed over the
  lowercased form.

  ## Examples

      iex> body = %{
      ...>   "ordinalNumber" => 1,
      ...>   "method" => "PUT",
      ...>   "url" => "https://upload.example/part-1",
      ...>   "headers" => %{"Content-Type" => "application/octet-stream"}
      ...> }
      iex> {:ok, request} = EhKsef.Sending.UploadRequest.from_api(body)
      iex> {request.ordinal, request.method, request.headers}
      {1, :put, [{"content-type", "application/octet-stream"}]}
  """
  @spec from_api(map()) :: {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_api(%{"url" => url} = body) when is_binary(url) do
    {:ok,
     %__MODULE__{
       ordinal: body["ordinalNumber"],
       method: method(body),
       url: url,
       headers: headers(body)
     }}
  end

  def from_api(body) do
    {:error, EhKsef.Error.new(:api, "a part upload request carried no `url`", raw: body)}
  end

  @spec method(map()) :: EhKsef.HTTP.Request.method()
  defp method(body) do
    case body |> Map.get("method", "PUT") |> to_string() |> String.upcase() do
      "POST" -> :post
      _put -> :put
    end
  end

  @spec headers(map()) :: [{String.t(), String.t()}]
  defp headers(body) do
    body
    |> Map.get("headers", %{})
    |> Enum.map(fn {name, value} -> {String.downcase(to_string(name)), to_string(value)} end)
  end
end
