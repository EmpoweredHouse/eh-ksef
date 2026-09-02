defmodule EhKsef.HTTP.Request do
  @moduledoc """
  A transport-agnostic description of one KSeF API call.

  Built by the API modules, consumed by whichever `EhKsef.HTTP` implementation is
  configured. Paths are written exactly as they appear in the KSeF documentation,
  *without* the `/v2` prefix — `EhKsef.Config.request_url/2` adds it, so the same
  request struct works against any environment.
  """

  @typedoc "HTTP method."
  @type method :: :get | :post | :put | :delete

  @typedoc """
  What to send as the request body.

    * `{:json, term}` — encoded as JSON with `content-type: application/json`.
    * `{:xml, iodata}` — sent verbatim with `content-type: application/xml`.
    * `{:binary, iodata, content_type}` — sent verbatim with the given content type.
    * `nil` — no body.
  """
  @type body :: {:json, term()} | {:xml, iodata()} | {:binary, iodata(), String.t()} | nil

  @typedoc """
  Which credential to put in the `Authorization` header.

    * `nil` — unauthenticated (only `POST /auth/challenge` and the public key endpoint).
    * `{:bearer, token}` — any KSeF token; which one depends on the endpoint.
  """
  @type auth :: {:bearer, String.t()} | nil

  @typedoc "A pending KSeF API call."
  @type t :: %__MODULE__{
          method: method(),
          path: String.t(),
          query: keyword(),
          headers: [{String.t(), String.t()}],
          body: body(),
          auth: auth(),
          idempotent?: boolean(),
          raw_url: String.t() | nil
        }

  @enforce_keys [:method, :path]
  defstruct [
    :method,
    :path,
    :body,
    :auth,
    :raw_url,
    query: [],
    headers: [],
    idempotent?: true
  ]

  @doc """
  Builds a `GET` request.

  ## Options

    * `:query` — query parameters as a keyword list, camelCase keys as KSeF spells them.
    * `:access_token` — shorthand for `auth: {:bearer, token}`.
    * `:headers` — extra headers, lowercase names.

  ## Examples

      iex> request = EhKsef.HTTP.Request.get("/certificates/limits", access_token: "jwt")
      iex> {request.method, request.path, request.auth, request.idempotent?}
      {:get, "/certificates/limits", {:bearer, "jwt"}, true}
  """
  @spec get(String.t(), keyword()) :: t()
  def get(path, opts \\ []), do: build(:get, path, opts)

  @doc """
  Builds a `POST` request.

  Defaults to `idempotent?: false`, because most KSeF `POST`s create or consume
  something. Pass `idempotent?: true` for the read-only query endpoints that happen
  to use `POST` for their filter body, such as `POST /invoices/query/metadata`.

  ## Examples

      iex> request = EhKsef.HTTP.Request.post("/auth/challenge", body: {:json, %{}})
      iex> {request.method, request.idempotent?}
      {:post, false}

      iex> request = EhKsef.HTTP.Request.post("/invoices/query/metadata", idempotent?: true)
      iex> request.idempotent?
      true
  """
  @spec post(String.t(), keyword()) :: t()
  def post(path, opts \\ []), do: build(:post, path, Keyword.put_new(opts, :idempotent?, false))

  @doc """
  Builds a `PUT` request. Used for uploading batch package parts to presigned URLs.

  ## Examples

      iex> request = EhKsef.HTTP.Request.put("/ignored", raw_url: "https://example.test/part/1")
      iex> request.raw_url
      "https://example.test/part/1"
  """
  @spec put(String.t(), keyword()) :: t()
  def put(path, opts \\ []), do: build(:put, path, Keyword.put_new(opts, :idempotent?, false))

  @doc """
  Builds a `DELETE` request.

  ## Examples

      iex> request = EhKsef.HTTP.Request.delete("/auth/sessions/current", access_token: "jwt")
      iex> request.method
      :delete
  """
  @spec delete(String.t(), keyword()) :: t()
  def delete(path, opts \\ []),
    do: build(:delete, path, Keyword.put_new(opts, :idempotent?, false))

  @doc """
  Resolves the absolute URL for a request against a configuration.

  When `:raw_url` is set — as it is for the presigned upload and download URLs KSeF
  hands back — it wins, and the configured host is ignored. KSeF guarantees such URLs
  point at the same environment the request was made against.

  ## Examples

      iex> config = EhKsef.Config.new(environment: :test)
      iex> EhKsef.HTTP.Request.url(EhKsef.HTTP.Request.get("/auth/challenge"), config)
      "https://api-test.ksef.mf.gov.pl/v2/auth/challenge"

      iex> config = EhKsef.Config.new(environment: :test)
      iex> request = EhKsef.HTTP.Request.get("/x", raw_url: "https://storage.test/part/1")
      iex> EhKsef.HTTP.Request.url(request, config)
      "https://storage.test/part/1"
  """
  @spec url(t(), EhKsef.Config.t()) :: String.t()
  def url(%__MODULE__{raw_url: raw_url}, _config) when is_binary(raw_url), do: raw_url
  def url(%__MODULE__{path: path}, config), do: EhKsef.Config.request_url(config, path)

  @spec build(method(), String.t(), keyword()) :: t()
  defp build(method, path, opts) do
    {access_token, opts} = Keyword.pop(opts, :access_token)

    opts =
      case access_token do
        nil -> opts
        token -> Keyword.put_new(opts, :auth, {:bearer, token})
      end

    struct!(__MODULE__, [method: method, path: path] ++ opts)
  end
end
