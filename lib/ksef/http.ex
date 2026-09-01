defmodule KSeF.HTTP do
  @moduledoc """
  Behaviour for the HTTP transport, and the single entry point every API call goes through.

  Separating this out serves two purposes. It keeps `Req` an implementation detail
  rather than part of the public contract, and it gives tests a seam that does not
  require a network. In practice you rarely need a custom implementation — the
  default `KSeF.HTTP.Req` accepts arbitrary `Req` options through
  `KSeF.Config`'s `:http_options`, which is enough for `Req.Test`.

  ## Idempotency

  `KSeF.HTTP.Request` carries an `:idempotent?` flag, and implementations **must**
  honour it. Several KSeF operations consume single-use state: `POST /auth/token/redeem`
  can only ever succeed once ("Tokeny można pobrać tylko raz"), and re-submitting an
  authentication or a refresh can invalidate a token you already hold. Retrying those
  turns a transient network blip into a lost session, so they are marked non-idempotent
  and must never be retried automatically.

  ## Implementing your own

      defmodule MyApp.KSeFTransport do
        @behaviour KSeF.HTTP

        @impl true
        def request(%KSeF.HTTP.Request{} = request, %KSeF.Config{} = config) do
          # ...
          {:ok, %KSeF.HTTP.Response{status: 200, body: %{}, headers: []}}
        end
      end

      KSeF.Config.new(environment: :test, http: MyApp.KSeFTransport)
  """

  alias KSeF.HTTP.{Request, Response}

  @doc """
  Performs one HTTP request.

  Returns `{:ok, %KSeF.HTTP.Response{}}` for *any* completed exchange, including
  4xx and 5xx — interpreting status codes is the caller's job, not the transport's.
  Only failures where no response was produced (connection refused, DNS failure,
  TLS error, timeout) return `{:error, %KSeF.Error{}}`.

  Implementations must:

    * honour `request.idempotent?` by never retrying when it is `false`;
    * decode a JSON response body to a map, and leave any other content type
      (XML, ZIP parts, PDFs) as a raw binary;
    * return header names lowercased.
  """
  @callback request(Request.t(), KSeF.Config.t()) ::
              {:ok, Response.t()} | {:error, KSeF.Error.t()}

  @doc """
  Dispatches a request to the transport named by the configuration.

  Emits `[:ksef, :request, :start | :stop | :exception]` telemetry around the call —
  see `KSeF.Telemetry` — and applies the configured `KSeF.RateLimiter` first.

  ## Examples

      request = KSeF.HTTP.Request.get("/certificates/limits", access_token: token)
      {:ok, %KSeF.HTTP.Response{status: 200}} = KSeF.HTTP.request(request, config)
  """
  @spec request(Request.t(), KSeF.Config.t()) :: {:ok, Response.t()} | {:error, KSeF.Error.t()}
  def request(%Request{} = request, %KSeF.Config{} = config) do
    metadata = %{
      method: request.method,
      path: request.path,
      environment: config.environment,
      idempotent?: request.idempotent?
    }

    :telemetry.span([:ksef, :request], metadata, fn ->
      with :ok <- config.rate_limiter.acquire(request, config) do
        config.http.request(request, config)
      end
      |> then(&{&1, telemetry_metadata(metadata, &1)})
    end)
  end

  @spec telemetry_metadata(map(), {:ok, Response.t()} | {:error, KSeF.Error.t()}) :: map()
  defp telemetry_metadata(metadata, {:ok, %Response{status: status}}),
    do: Map.merge(metadata, %{status: status, result: :ok})

  defp telemetry_metadata(metadata, {:error, %KSeF.Error{} = error}),
    do: Map.merge(metadata, %{status: error.status, result: :error, error_kind: error.kind})
end
