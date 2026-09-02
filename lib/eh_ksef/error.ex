defmodule EhKsef.Error do
  @moduledoc """
  A single, structured error type for everything this library can fail at.

  KSeF reports failures in several different shapes, and a caller should not have
  to know which one it got. Every `{:error, _}` returned by `EhKsef.*` carries a
  `%EhKsef.Error{}` normalized from one of:

    * **RFC 7807 `application/problem+json`** — requested by sending
      `X-Error-Format: problem-details`, which `EhKsef.HTTP.Req` does on every call.
      Fields: `title`, `status`, `detail`, `errors[]`, `traceId`.
    * **The legacy `exception` envelope** — `%{"exception" => %{"exceptionDetailList" => [...]}}`,
      still returned by some endpoints.
    * **In-body status codes** — `GET /auth/{referenceNumber}` answers HTTP 200 even
      when authentication failed; the real outcome is `status.code` in the body.
      See `EhKsef.Auth.status/2`.
    * **HTML interstitials** — the gov.pl edge (Incapsula) sometimes answers with an
      HTML page instead of JSON. This is a real production failure mode, so it gets
      its own `kind` rather than being mis-parsed.
    * **Transport failures and timeouts** from the HTTP layer.
    * **Local failures** — signing, crypto and validation errors raised before any
      request is made.

  It is also an exception, so `raise error` works for callers who prefer exceptions
  to tagged tuples — which is how `EhKsef.Invoices.stream_metadata/4` reports a failure
  mid-stream, since `Enumerable` has no error channel.
  """

  @typedoc """
  Coarse classification of a failure. Match on this rather than on `status`.

    * `:api` — KSeF rejected the request (a 4xx/5xx with a parseable body).
    * `:unauthorized` — 401; the access token is missing, expired or invalid.
    * `:forbidden` — 403; authenticated, but lacking the required permission.
    * `:not_found` — 404.
    * `:gone` — 410; the resource existed but its retention window has passed.
    * `:rate_limited` — 429; see `retry_after`.
    * `:server_error` — 5xx.
    * `:transport` — the request never completed (connection refused, DNS, TLS).
    * `:timeout` — the request or a polling loop exceeded its deadline.
    * `:html_response` — an HTML page arrived where JSON was expected.
    * `:validation` — rejected locally, before sending.
    * `:crypto` — encryption, decryption, hashing or key handling failed.
    * `:signing` — producing the XAdES signature failed.
    * `:unsupported` — the requested combination is not implemented.
  """
  @type kind ::
          :api
          | :unauthorized
          | :forbidden
          | :not_found
          | :gone
          | :rate_limited
          | :server_error
          | :transport
          | :timeout
          | :html_response
          | :validation
          | :crypto
          | :signing
          | :unsupported

  @typedoc """
  One entry from a multi-error KSeF response, as found in `errors[]` of a
  Problem Details body or `exceptionDetailList` of the legacy envelope.
  """
  @type detail :: %{code: integer() | nil, description: String.t(), details: [String.t()]}

  @typedoc "A normalized KSeF failure."
  @type t :: %__MODULE__{
          kind: kind(),
          message: String.t(),
          status: non_neg_integer() | nil,
          code: integer() | nil,
          details: [detail()],
          trace_id: String.t() | nil,
          reference_number: EhKsef.Types.reference_number() | nil,
          retry_after: pos_integer() | nil,
          reason: term(),
          raw: term()
        }

  @enforce_keys [:kind, :message]
  defexception [
    :kind,
    :message,
    :status,
    :code,
    :trace_id,
    :reference_number,
    :retry_after,
    :reason,
    :raw,
    details: []
  ]

  @impl true
  @spec message(t()) :: String.t()
  def message(%__MODULE__{} = error) do
    [
      "[#{error.kind}]",
      error.status && "HTTP #{error.status}",
      error.code && "code #{error.code}",
      error.message,
      error.trace_id && "(traceId: #{error.trace_id})"
    ]
    |> Enum.reject(&(&1 in [nil, false]))
    |> Enum.join(" ")
  end

  @doc """
  Builds an error directly, for failures that never reach the network.

  ## Examples

      iex> err = EhKsef.Error.new(:validation, "pageSize must be <= 100")
      iex> err.kind
      :validation
      iex> Exception.message(err)
      "[validation] pageSize must be <= 100"
  """
  @spec new(kind(), String.t(), keyword()) :: t()
  def new(kind, message, opts \\ []) when is_atom(kind) and is_binary(message) do
    struct!(__MODULE__, [kind: kind, message: message] ++ opts)
  end

  @doc """
  Normalizes an HTTP response into a `t:t/0`.

  Chooses the shape by inspecting the body: Problem Details, the legacy `exception`
  envelope, an HTML interstitial, or an opaque body. `status` selects the `kind`, so
  a 401 becomes `:unauthorized` and a 429 becomes `:rate_limited` with `retry_after`
  taken from the `retry-after` header.

  `headers` is a list of `{name, value}` pairs with lowercase names.

  ## Examples

      iex> body = %{"title" => "Bad Request", "status" => 400, "detail" => "Nieprawidłowy challenge",
      ...>          "errors" => [%{"code" => 21001, "description" => "Challenge wygasł"}],
      ...>          "traceId" => "abc123"}
      iex> err = EhKsef.Error.from_response(400, body, [])
      iex> {err.kind, err.code, err.trace_id}
      {:api, 21001, "abc123"}
  """
  @spec from_response(non_neg_integer(), term(), [{String.t(), String.t()}]) :: t()
  def from_response(status, body, headers \\ []) do
    status
    |> kind_for_status()
    |> build(status, body, headers)
  end

  @doc """
  Normalizes an *in-body* status object into a `t:t/0`.

  Some endpoints answer HTTP 200 while reporting failure in a nested
  `%{"status" => %{"code" => code, "description" => ..., "details" => [...]}}`.
  Codes below 200 mean "still processing", 200–299 mean success, and 400 and above
  are errors. Only call this for the error case; see `EhKsef.Auth.status/2`.

  ## Examples

      iex> err = EhKsef.Error.from_status(%{"code" => 415, "description" => "Podpis nieprawidłowy"})
      iex> {err.kind, err.code, err.message}
      {:api, 415, "Podpis nieprawidłowy"}
  """
  @spec from_status(map(), keyword()) :: t()
  def from_status(%{} = status_object, opts \\ []) do
    code = status_object["code"]
    description = status_object["description"] || "KSeF operation failed"

    details =
      status_object
      |> Map.get("details", [])
      |> List.wrap()
      |> Enum.map(&%{code: nil, description: to_string(&1), details: []})

    struct!(
      __MODULE__,
      [kind: :api, message: description, code: code, details: details, raw: status_object] ++ opts
    )
  end

  @doc """
  Wraps a transport-level failure — one where no HTTP response was produced.

  ## Examples

      iex> err = EhKsef.Error.from_transport(%Mint.TransportError{reason: :econnrefused})
      iex> err.kind
      :transport
  """
  @spec from_transport(term()) :: t()
  def from_transport(reason) do
    kind = if timeout_reason?(reason), do: :timeout, else: :transport

    new(kind, "HTTP request failed: #{describe(reason)}", reason: reason, raw: reason)
  end

  @doc """
  Whether retrying the identical request could plausibly succeed.

  True for rate limiting, timeouts, transport failures, 5xx responses, and the HTML
  interstitials the gov.pl edge occasionally serves. False for anything the server
  rejected on its merits — retrying a 400 just spends your rate-limit budget.

  Note this describes the *error*, not the *operation*: `EhKsef.HTTP.Req` additionally
  refuses to retry non-idempotent calls (authentication, redeem, refresh) regardless
  of what this returns.

  ## Examples

      iex> EhKsef.Error.retryable?(EhKsef.Error.new(:rate_limited, "slow down"))
      true
      iex> EhKsef.Error.retryable?(EhKsef.Error.new(:validation, "bad NIP"))
      false
  """
  @spec retryable?(t()) :: boolean()
  def retryable?(%__MODULE__{kind: kind}),
    do: kind in [:rate_limited, :timeout, :transport, :server_error, :html_response]

  @doc """
  Whether the failure means the caller should authenticate again from scratch.

  A 401, or a refresh that KSeF refused, cannot be recovered by retrying — the
  session is gone and a new challenge must be obtained.

  ## Examples

      iex> EhKsef.Error.reauth_required?(EhKsef.Error.new(:unauthorized, "token expired"))
      true
  """
  @spec reauth_required?(t()) :: boolean()
  def reauth_required?(%__MODULE__{kind: kind}), do: kind in [:unauthorized, :forbidden]

  # --- Normalization --------------------------------------------------------

  @spec kind_for_status(non_neg_integer()) :: kind()
  defp kind_for_status(401), do: :unauthorized
  defp kind_for_status(403), do: :forbidden
  defp kind_for_status(404), do: :not_found
  defp kind_for_status(410), do: :gone
  defp kind_for_status(429), do: :rate_limited
  defp kind_for_status(status) when status >= 500, do: :server_error
  defp kind_for_status(_status), do: :api

  @spec build(kind(), non_neg_integer(), term(), [{String.t(), String.t()}]) :: t()
  defp build(kind, status, body, headers) when is_binary(body) do
    if html?(body) do
      new(:html_response, "expected JSON but received an HTML page (HTTP #{status})",
        status: status,
        raw: String.slice(body, 0, 500)
      )
    else
      new(kind, String.slice(body, 0, 500), status: status, raw: body)
      |> put_retry_after(headers)
    end
  end

  defp build(kind, status, %{"errors" => errors} = body, headers) when is_list(errors) do
    details = Enum.map(errors, &normalize_detail/1)

    new(kind, body["detail"] || body["title"] || "KSeF request failed",
      status: status,
      code: details |> List.first() |> then(& &1[:code]),
      details: details,
      trace_id: body["traceId"],
      raw: body
    )
    |> put_retry_after(headers)
  end

  defp build(kind, status, %{"exception" => exception} = body, headers) when is_map(exception) do
    details =
      exception
      |> Map.get("exceptionDetailList", [])
      |> List.wrap()
      |> Enum.map(&normalize_detail/1)

    message =
      case details do
        [%{description: description} | _] -> description
        [] -> "KSeF request failed"
      end

    new(kind, message,
      status: status,
      code: details |> List.first() |> then(& &1[:code]),
      details: details,
      reference_number: exception["referenceNumber"],
      raw: body
    )
    |> put_retry_after(headers)
  end

  defp build(kind, status, %{"status" => %{} = status_object} = body, headers) do
    from_status(status_object, kind: kind, status: status, raw: body)
    |> put_retry_after(headers)
  end

  defp build(kind, status, %{} = body, headers) do
    new(kind, body["detail"] || body["title"] || "KSeF request failed",
      status: status,
      trace_id: body["traceId"],
      raw: body
    )
    |> put_retry_after(headers)
  end

  defp build(kind, status, body, headers) do
    new(kind, "KSeF request failed", status: status, raw: body)
    |> put_retry_after(headers)
  end

  @spec normalize_detail(map()) :: detail()
  defp normalize_detail(%{} = entry) do
    %{
      code: entry["code"] || entry["exceptionCode"],
      description:
        to_string(entry["description"] || entry["exceptionDescription"] || "unknown error"),
      details: entry |> Map.get("details", []) |> List.wrap() |> Enum.map(&to_string/1)
    }
  end

  @spec put_retry_after(t(), [{String.t(), String.t()}]) :: t()
  defp put_retry_after(%__MODULE__{kind: :rate_limited} = error, headers) do
    %{error | retry_after: retry_after(headers)}
  end

  defp put_retry_after(error, _headers), do: error

  @default_retry_after 5

  @spec retry_after([{String.t(), String.t()}]) :: pos_integer()
  defp retry_after(headers) do
    with {_name, value} <- List.keyfind(headers, "retry-after", 0),
         {seconds, _rest} <- Integer.parse(to_string(value)),
         true <- seconds > 0 do
      seconds
    else
      _ -> @default_retry_after
    end
  end

  @spec html?(binary()) :: boolean()
  defp html?(body) do
    body
    |> String.trim_leading()
    |> String.slice(0, 200)
    |> String.downcase()
    |> String.contains?(["<!doctype html", "<html", "<head", "<body"])
  end

  @spec timeout_reason?(term()) :: boolean()
  defp timeout_reason?(:timeout), do: true
  defp timeout_reason?({:timeout, _}), do: true
  defp timeout_reason?(%{reason: :timeout}), do: true
  defp timeout_reason?(_), do: false

  @spec describe(term()) :: String.t()
  defp describe(%{__exception__: true} = exception), do: Exception.message(exception)
  defp describe(reason), do: inspect(reason)
end
