defmodule EhKsef.HTTP.Req do
  @moduledoc """
  The default `EhKsef.HTTP` transport, built on [Req](https://hexdocs.pm/req).

  Behaviour worth knowing about:

    * **`X-Error-Format: problem-details` is sent on every request.** KSeF then
      answers errors as RFC 7807 `application/problem+json` instead of its legacy
      envelope, which gives `EhKsef.Error` one predictable shape to parse.
    * **Retries respect idempotency.** Retryable failures are retried up to
      `config.max_retries` — but only when `request.idempotent?` is true. Authentication,
      `POST /auth/token/redeem` and `POST /auth/token/refresh` are never retried, because
      each consumes single-use state and a retry can destroy a session you already hold.
    * **429 uses `retry-after`.** When KSeF sends the header, its value is used as the
      backoff instead of the configured `:retry_delay`.
    * **`config.req_steps` run on every request.** Each is applied, in order, to the
      built `Req.Request` before it is sent — the place for a `Req` plugin such as an
      egress proxy. See `EhKsef.Config`.
    * **Non-JSON bodies stay binary.** Invoice XML, UPO XML and encrypted ZIP parts are
      returned untouched; only `application/json` and `application/problem+json` are decoded.

  ## Testing

  Everything in `config.http_options` is merged into the `Req` request, so a test can
  intercept every call without a network:

      config = EhKsef.Config.new(environment: :test, http_options: [plug: {Req.Test, EhKsef}])

      Req.Test.stub(EhKsef, fn conn ->
        Req.Test.json(conn, %{"challenge" => "20260901-CR-...", "timestampMs" => 1_756_704_000_000})
      end)

  See `guides/testing.md`.
  """

  @behaviour EhKsef.HTTP

  alias EhKsef.HTTP.{Request, Response}

  @doc """
  Performs the request with `Req`, returning a `EhKsef.HTTP.Response` for any
  completed exchange and a `EhKsef.Error` only when no response was produced.

  ## Examples

      iex> Req.Test.stub(EhKsef, fn conn -> Req.Test.json(conn, %{"ok" => true}) end)
      iex> config = EhKsef.Config.new(environment: :test, http_options: [plug: {Req.Test, EhKsef}])
      iex> {:ok, response} = EhKsef.HTTP.Req.request(EhKsef.HTTP.Request.get("/certificates/limits"), config)
      iex> {response.status, response.body}
      {200, %{"ok" => true}}
  """
  @impl true
  @spec request(Request.t(), EhKsef.Config.t()) ::
          {:ok, Response.t()} | {:error, EhKsef.Error.t()}
  def request(%Request{} = request, %EhKsef.Config{} = config) do
    request
    |> req_options(config)
    |> Req.new()
    |> apply_steps(config.req_steps)
    |> Req.request()
    |> case do
      {:ok, %Req.Response{} = response} ->
        {:ok,
         %Response{
           status: response.status,
           body: response.body,
           headers: normalize_headers(response.headers)
         }}

      {:error, reason} ->
        {:error, EhKsef.Error.from_transport(reason)}
    end
  end

  # Each step is a Req plugin, such as an egress proxy: it needs the built request,
  # which a keyword option cannot reach. Applied last, so it sees and adds to
  # everything the library set rather than being overwritten by it.
  @spec apply_steps(Req.Request.t(), [(Req.Request.t() -> Req.Request.t())]) ::
          Req.Request.t()
  defp apply_steps(%Req.Request{} = req, steps),
    do: Enum.reduce(steps, req, fn step, acc -> step.(acc) end)

  @spec req_options(Request.t(), EhKsef.Config.t()) :: keyword()
  defp req_options(%Request{} = request, %EhKsef.Config{} = config) do
    body_options = body_options(request.body)
    {body_headers, body_options} = Keyword.pop(body_options, :headers, [])

    base = [
      method: request.method,
      url: Request.url(request, config),
      # Body content-type headers are *appended*, never merged over the computed
      # ones: Keyword.merge/2 replaces a duplicate key outright, which would drop
      # the Authorization and X-Error-Format headers on every XML and binary body.
      headers: headers(request, config) ++ body_headers,
      receive_timeout: config.receive_timeout,
      decode_body: true
    ]

    base
    |> maybe_put(:params, params(request.query))
    |> Keyword.merge(body_options)
    |> Keyword.merge(retry_options(request, config))
    |> Keyword.merge(config.http_options)
  end

  @spec headers(Request.t(), EhKsef.Config.t()) :: [{String.t(), String.t()}]
  defp headers(%Request{} = request, %EhKsef.Config{} = config) do
    auth =
      case request.auth do
        {:bearer, token} -> [{"authorization", "Bearer " <> token}]
        nil -> []
      end

    [
      {"accept", "application/json"},
      {"user-agent", config.user_agent},
      # Opt into RFC 7807 error bodies; see EhKsef.Error.
      {"x-error-format", "problem-details"}
    ] ++ auth ++ request.headers
  end

  @spec body_options(Request.body()) :: keyword()
  defp body_options(nil), do: []
  defp body_options({:json, payload}), do: [json: payload]

  defp body_options({:xml, payload}),
    do: [body: payload, headers: [{"content-type", "application/xml"}]]

  defp body_options({:binary, payload, content_type}),
    do: [body: payload, headers: [{"content-type", content_type}]]

  # Retries are only ever applied to idempotent requests. The decision and the
  # backoff are both made in one function because Req forbids combining a
  # `{:delay, ms}` return with a separate `:retry_delay`.
  @spec retry_options(Request.t(), EhKsef.Config.t()) :: keyword()
  defp retry_options(%Request{idempotent?: false}, _config), do: [retry: false]

  defp retry_options(%Request{}, %EhKsef.Config{} = config) do
    [
      retry: &retry(&1, &2, config),
      max_retries: config.max_retries,
      # The library reports through telemetry, not the host's logs. See EhKsef.Telemetry.
      retry_log_level: false
    ]
  end

  @spec retry(Req.Request.t(), Req.Response.t() | Exception.t(), EhKsef.Config.t()) ::
          false | {:delay, non_neg_integer()}
  defp retry(request, %Req.Response{status: 429} = response, config) do
    # Prefer the server's own advice over our backoff curve.
    {:delay, retry_after_ms(response) || backoff(request, config)}
  end

  defp retry(request, %Req.Response{status: status}, config) when status >= 500,
    do: {:delay, backoff(request, config)}

  defp retry(_request, %Req.Response{}, _config), do: false

  defp retry(request, %Req.TransportError{}, config), do: {:delay, backoff(request, config)}
  defp retry(_request, %{__exception__: true}, _config), do: false

  # Exponential backoff with full jitter, so concurrent clients do not resynchronize.
  @spec backoff(Req.Request.t(), EhKsef.Config.t()) :: non_neg_integer()
  defp backoff(request, %EhKsef.Config{retry_delay: base}) do
    attempt = Req.Request.get_private(request, :req_retry_count, 0)

    (base * 2 ** attempt)
    |> trunc()
    |> :rand.uniform()
  end

  @spec retry_after_ms(Req.Response.t()) :: non_neg_integer() | nil
  defp retry_after_ms(response) do
    with [value | _rest] <- Req.Response.get_header(response, "retry-after"),
         {seconds, _rest} <- Integer.parse(value),
         true <- seconds >= 0 do
      seconds * 1_000
    else
      _ -> nil
    end
  end

  @spec params(keyword()) :: keyword() | nil
  defp params([]), do: nil
  defp params(query), do: query

  @spec maybe_put(keyword(), atom(), term()) :: keyword()
  defp maybe_put(opts, _key, nil), do: opts
  defp maybe_put(opts, key, value), do: Keyword.put(opts, key, value)

  # Req represents response headers as a map of name => [value].
  @spec normalize_headers(map()) :: [{String.t(), String.t()}]
  defp normalize_headers(headers) do
    Enum.flat_map(headers, fn {name, values} ->
      Enum.map(List.wrap(values), &{String.downcase(name), to_string(&1)})
    end)
  end
end
