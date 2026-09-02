defmodule EhKsef.Auth do
  @moduledoc """
  Authenticating to KSeF, and managing the sessions that result.

  ## The flow

  Authentication is a four-step, asynchronous handshake. `authenticate/3` runs the
  whole thing; the individual steps are public for callers who need to drive it
  themselves — a web app that hands the document to a browser-based signing applet,
  say, or a job that must not block while polling.

      1. challenge/1        POST /auth/challenge        get a nonce (10 min TTL)
      2. Credential         POST /auth/xades-signature  submit signature, or
                            POST /auth/ksef-token       submit a sealed token
      3. await/3            GET  /auth/{ref}            poll until complete
      4. redeem/2           POST /auth/token/redeem     exchange for the token pair

  In one call:

      credential = EhKsef.Credential.Certificate.new(nip: nip, key: key, certificate: cert)
      {:ok, session} = EhKsef.Auth.authenticate(config, credential)

  ## Two things worth knowing

  **Step 4 works exactly once.** KSeF will not issue the token pair a second time
  for the same operation. Nothing in this module retries it, and neither should you:
  a retry after a response that was actually delivered loses the session for good.

  **Failure is reported in the body, not the status.** `GET /auth/{referenceNumber}`
  answers HTTP 200 whether authentication succeeded or failed; the outcome is
  `status.code` inside the body — below 200 means still processing, 200–299 success,
  400 and above failure. `status/2` interprets this for you and returns a
  `EhKsef.Error` on failure.

  ## Ending a session

  KSeF limits concurrent sessions per context, so revoke rather than abandon:

      :ok = EhKsef.Auth.revoke_current_session(config, session)

  ## Reference

    * [Uwierzytelnianie](https://github.com/CIRFMF/ksef-api/blob/main/uwierzytelnianie.md)
    * [Uzyskiwanie dostępu](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Uzyskiwanie-dostepu)
  """

  alias EhKsef.Auth.{Challenge, Operation, SessionList}
  alias EhKsef.HTTP.{Request, Response}
  alias EhKsef.Session

  @default_poll_interval 2_000
  @default_timeout 60_000

  @doc """
  Runs the full handshake and returns a `EhKsef.Session`.

  Fetches a challenge, submits the credential, polls until KSeF finishes, and
  redeems the token pair.

  ## Options

    * `:timeout` — how long to keep polling, in milliseconds. Default `60_000`.
    * `:interval` — delay between polls, in milliseconds. Default `2_000`.

  Polling **blocks the calling process**. For a request-response web handler, prefer
  driving the steps yourself and storing the `EhKsef.Auth.Operation` between calls.

  ## Examples

      credential = EhKsef.Credential.KsefToken.new(nip: "5265877635", token: token)

      case EhKsef.Auth.authenticate(config, credential) do
        {:ok, session} -> session
        {:error, %EhKsef.Error{kind: :timeout}} -> :still_processing
        {:error, error} -> raise error
      end
  """
  @spec authenticate(EhKsef.Config.t(), EhKsef.Credential.t(), keyword()) ::
          {:ok, Session.t()} | {:error, EhKsef.Error.t()}
  def authenticate(%EhKsef.Config{} = config, credential, opts \\ []) do
    with {:ok, challenge} <- challenge(config),
         {:ok, operation} <- EhKsef.Credential.authenticate(credential, challenge, config),
         :ok <- await(config, operation, opts) do
      redeem(config, operation, context: EhKsef.Credential.context(credential))
    end
  end

  @doc """
  Fetches an authentication challenge.

  Calls `POST /auth/challenge`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Uzyskiwanie-dostepu/paths/~1auth~1challenge/post)).
  Needs no authentication. The challenge is valid for ten minutes
  (`EhKsef.Limits.challenge_ttl/0`), so use it promptly rather than caching it.

  ## Examples

      iex> Req.Test.stub(EhKsef, fn conn ->
      ...>   Req.Test.json(conn, %{
      ...>     "challenge" => "20260901-CR-461EA5B000-537A6BA15D-D7",
      ...>     "timestamp" => "2026-09-01T10:00:00+00:00",
      ...>     "timestampMs" => 1_756_720_800_000
      ...>   })
      ...> end)
      iex> config = EhKsef.Config.new(environment: :test, http_options: [plug: {Req.Test, EhKsef}])
      iex> {:ok, challenge} = EhKsef.Auth.challenge(config)
      iex> challenge.challenge
      "20260901-CR-461EA5B000-537A6BA15D-D7"
  """
  @spec challenge(EhKsef.Config.t()) :: {:ok, Challenge.t()} | {:error, EhKsef.Error.t()}
  def challenge(%EhKsef.Config{} = config) do
    request = Request.post("/auth/challenge", body: {:json, %{}})

    with {:ok, %Response{} = response} <- EhKsef.HTTP.request(request, config),
         {:ok, body} <- ensure_success(response) do
      Challenge.from_api(body)
    end
  end

  @doc """
  Reports the progress of an authentication operation.

  Calls `GET /auth/{referenceNumber}` with the operation's temporary token
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Uzyskiwanie-dostepu/paths/~1auth~1%7BreferenceNumber%7D/get)).
  Available for seven days (`EhKsef.Limits.auth_status_retention_days/0`), after which
  it answers HTTP 410.

  Returns `{:ok, :pending}` while processing, `{:ok, :completed}` on success, and
  `{:error, %EhKsef.Error{}}` when KSeF rejected the attempt — which it reports with
  HTTP 200 and a `status.code` of 400 or above, not with an error status.

  ## Examples

      case EhKsef.Auth.status(config, operation) do
        {:ok, :completed} -> EhKsef.Auth.redeem(config, operation)
        {:ok, :pending} -> :keep_waiting
        {:error, error} -> {:error, error}
      end
  """
  @spec status(EhKsef.Config.t(), Operation.t() | EhKsef.Types.reference_number(), keyword()) ::
          {:ok, :pending | :completed} | {:error, EhKsef.Error.t()}
  def status(config, operation, opts \\ [])

  def status(%EhKsef.Config{} = config, %Operation{} = operation, opts) do
    status(config, operation.reference_number, Keyword.put(opts, :token, operation.token))
  end

  def status(%EhKsef.Config{} = config, reference_number, opts)
      when is_binary(reference_number) do
    case Keyword.get(opts, :token) do
      token when is_binary(token) -> fetch_status(config, reference_number, token)
      _missing -> {:error, EhKsef.Error.new(:validation, "status/3 needs the operation's :token")}
    end
  end

  @spec fetch_status(EhKsef.Config.t(), EhKsef.Types.reference_number(), String.t()) ::
          {:ok, :pending | :completed} | {:error, EhKsef.Error.t()}
  defp fetch_status(config, reference_number, token) do
    request = Request.get("/auth/#{reference_number}", access_token: token)

    with {:ok, %Response{} = response} <- EhKsef.HTTP.request(request, config),
         {:ok, body} <- ensure_success(response) do
      interpret_status(body)
    end
  end

  @doc """
  Polls `status/3` until the operation completes, fails, or the timeout elapses.

  Blocks the calling process. Returns `{:error, %EhKsef.Error{kind: :timeout}}` if the
  operation is still pending when the deadline passes — which is not the same as
  failure: the operation may still complete, and `status/3` will say so.

  ## Options

    * `:timeout` — total time to wait, in milliseconds. Default `60_000`.
    * `:interval` — delay between polls, in milliseconds. Default `2_000`.

  ## Examples

      :ok = EhKsef.Auth.await(config, operation, timeout: 30_000, interval: 1_000)
  """
  @spec await(EhKsef.Config.t(), Operation.t(), keyword()) :: :ok | {:error, EhKsef.Error.t()}
  def await(%EhKsef.Config{} = config, %Operation{} = operation, opts \\ []) do
    interval = Keyword.get(opts, :interval, @default_poll_interval)
    deadline = System.monotonic_time(:millisecond) + Keyword.get(opts, :timeout, @default_timeout)

    poll(config, operation, interval, deadline)
  end

  @doc """
  Exchanges a completed authentication for the access and refresh tokens.

  Calls `POST /auth/token/redeem` with the operation's temporary token
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Uzyskiwanie-dostepu/paths/~1auth~1token~1redeem/post)).

  **The tokens can only be collected once.** This request is never retried
  automatically; if it fails after KSeF already dispatched a response, the session
  is unrecoverable and you must authenticate again.

  ## Options

    * `:context` — recorded on the session for later reference.

  ## Examples

      {:ok, session} = EhKsef.Auth.redeem(config, operation)
  """
  @spec redeem(EhKsef.Config.t(), Operation.t(), keyword()) ::
          {:ok, Session.t()} | {:error, EhKsef.Error.t()}
  def redeem(%EhKsef.Config{} = config, %Operation{} = operation, opts \\ []) do
    request = Request.post("/auth/token/redeem", access_token: operation.token)

    with {:ok, %Response{} = response} <- EhKsef.HTTP.request(request, config),
         {:ok, body} <- ensure_success(response) do
      Session.from_api(
        body,
        Keyword.put(opts, :reference_number, operation.reference_number)
      )
    end
  end

  @doc """
  Mints a new access token from the session's refresh token.

  Calls `POST /auth/token/refresh`, authenticated with the **refresh** token rather
  than the access token
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Uzyskiwanie-dostepu/paths/~1auth~1token~1refresh/post)).

  Returns an updated session. A `:unauthorized` or `:forbidden` error means the
  session is finished — the permission behind it was withdrawn, or the refresh token
  expired — and you must authenticate again rather than retry. Check with
  `EhKsef.Error.reauth_required?/1`.

  ## Examples

      {:ok, session} =
        if EhKsef.Session.valid?(session), do: {:ok, session}, else: EhKsef.Auth.refresh(config, session)
  """
  @spec refresh(EhKsef.Config.t(), Session.t()) :: {:ok, Session.t()} | {:error, EhKsef.Error.t()}
  def refresh(%EhKsef.Config{} = config, %Session{refresh_token: nil}) do
    _ = config
    {:error, EhKsef.Error.new(:validation, "this session has no refresh token")}
  end

  def refresh(%EhKsef.Config{} = config, %Session{} = session) do
    request = Request.post("/auth/token/refresh", access_token: session.refresh_token)

    with {:ok, %Response{} = response} <- EhKsef.HTTP.request(request, config),
         {:ok, %{"accessToken" => %{} = access}} <- ensure_success(response) do
      {:ok,
       %{
         session
         | access_token: access["token"],
           access_token_valid_until: EhKsef.Util.parse_datetime(access["validUntil"])
       }}
    else
      {:ok, body} ->
        {:error,
         EhKsef.Error.new(:api, "the refresh response carried no access token", raw: body)}

      {:error, _reason} = error ->
        error
    end
  end

  @doc """
  Lists the active authentication sessions for the current context.

  Calls `GET /auth/sessions`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Aktywne-sesje)).

  Useful when hitting the per-context session limit: it shows what is still open so
  you can revoke what you no longer need.

  ## Options

    * `:page_size` — how many sessions to return.
    * `:continuation_token` — the token from a previous page. This endpoint pages
      with an opaque token sent in the `x-continuation-token` header, **not** with
      a numeric offset; a `pageOffset` parameter is silently ignored.

  ## Examples

      {:ok, page} = EhKsef.Auth.list_sessions(config, session)

      # The page is enumerable.
      Enum.filter(page, & &1.current?)

      # Paging to the end.
      if EhKsef.Auth.SessionList.has_more?(page) do
        EhKsef.Auth.list_sessions(config, session, continuation_token: page.continuation_token)
      end
  """
  @spec list_sessions(EhKsef.Config.t(), Session.t(), keyword()) ::
          {:ok, SessionList.t()} | {:error, EhKsef.Error.t()}
  def list_sessions(%EhKsef.Config{} = config, %Session{} = session, opts \\ []) do
    query = EhKsef.Util.compact(%{pageSize: Keyword.get(opts, :page_size)})

    # This endpoint pages with an opaque continuation token in a *header*, not
    # with a numeric offset — `pageOffset` is silently ignored by KSeF.
    headers =
      case Keyword.get(opts, :continuation_token) do
        token when is_binary(token) -> [{"x-continuation-token", token}]
        _absent -> []
      end

    request =
      Request.get("/auth/sessions",
        access_token: session.access_token,
        query: Enum.to_list(query),
        headers: headers
      )

    with {:ok, %Response{} = response} <- EhKsef.HTTP.request(request, config),
         {:ok, body} <- ensure_success(response) do
      {:ok, SessionList.from_api(body)}
    end
  end

  @doc """
  Revokes the session used to make the call.

  Calls `DELETE /auth/sessions/current`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Aktywne-sesje)).

  Worth doing when you are finished. KSeF caps concurrent sessions per context, and
  an integration that abandons sessions rather than revoking them will eventually be
  unable to open new ones.

  ## Examples

      :ok = EhKsef.Auth.revoke_current_session(config, session)
  """
  @spec revoke_current_session(EhKsef.Config.t(), Session.t()) :: :ok | {:error, EhKsef.Error.t()}
  def revoke_current_session(%EhKsef.Config{} = config, %Session{} = session) do
    "/auth/sessions/current"
    |> Request.delete(access_token: session.access_token)
    |> EhKsef.HTTP.request(config)
    |> discard_body()
  end

  @doc """
  Revokes another session by its authentication reference number.

  Calls `DELETE /auth/sessions/{referenceNumber}`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Aktywne-sesje)).

  ## Examples

      :ok = EhKsef.Auth.revoke_session(config, session, "20260901-AU-ABC123")
  """
  @spec revoke_session(EhKsef.Config.t(), Session.t(), EhKsef.Types.reference_number()) ::
          :ok | {:error, EhKsef.Error.t()}
  def revoke_session(%EhKsef.Config{} = config, %Session{} = session, reference_number) do
    "/auth/sessions/#{reference_number}"
    |> Request.delete(access_token: session.access_token)
    |> EhKsef.HTTP.request(config)
    |> discard_body()
  end

  # --- Private --------------------------------------------------------------

  @spec poll(EhKsef.Config.t(), Operation.t(), pos_integer(), integer()) ::
          :ok | {:error, EhKsef.Error.t()}
  defp poll(config, operation, interval, deadline) do
    case status(config, operation) do
      {:ok, :completed} ->
        :ok

      {:ok, :pending} ->
        remaining = deadline - System.monotonic_time(:millisecond)

        if remaining <= 0 do
          {:error,
           EhKsef.Error.new(
             :timeout,
             "authentication #{operation.reference_number} was still pending when the " <>
               "timeout elapsed; it may yet complete — poll EhKsef.Auth.status/3 to find out",
             reference_number: operation.reference_number
           )}
        else
          Process.sleep(min(interval, remaining))
          poll(config, operation, interval, deadline)
        end

      {:error, _reason} = error ->
        error
    end
  end

  # KSeF answers HTTP 200 even for a failed authentication; the real outcome is the
  # `status.code` in the body. Below 200 means still processing.
  @spec interpret_status(map()) :: {:ok, :pending | :completed} | {:error, EhKsef.Error.t()}
  defp interpret_status(%{"status" => %{"code" => code} = status}) when is_integer(code) do
    cond do
      code < 200 -> {:ok, :pending}
      code < 300 -> {:ok, :completed}
      true -> {:error, EhKsef.Error.from_status(status)}
    end
  end

  defp interpret_status(body),
    do: {:error, EhKsef.Error.new(:api, "the status response carried no status code", raw: body)}

  @spec ensure_success(Response.t()) :: {:ok, map()} | {:error, EhKsef.Error.t()}
  defp ensure_success(%Response{status: status, body: body})
       when status in 200..299 and is_map(body),
       do: {:ok, body}

  defp ensure_success(%Response{status: status, body: body}) when status in 200..299,
    do: {:error, EhKsef.Error.new(:api, "expected a JSON object, got #{inspect(body, limit: 5)}")}

  defp ensure_success(%Response{} = response),
    do: {:error, EhKsef.Error.from_response(response.status, response.body, response.headers)}

  @spec discard_body({:ok, Response.t()} | {:error, EhKsef.Error.t()}) ::
          :ok | {:error, EhKsef.Error.t()}
  defp discard_body({:ok, %Response{status: status}}) when status in 200..299, do: :ok

  defp discard_body({:ok, %Response{} = response}),
    do: {:error, EhKsef.Error.from_response(response.status, response.body, response.headers)}

  defp discard_body({:error, _reason} = error), do: error
end
