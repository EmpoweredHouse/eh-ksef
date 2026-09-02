defmodule EhKsef.Session.Server do
  @moduledoc """
  A process that holds a `EhKsef.Session` and keeps its access token fresh.

  Entirely optional. The functional API works without it — you authenticate, you
  hold the session, you refresh it when you notice it is stale. This exists for the
  common case where that bookkeeping is a nuisance: a long-running integration that
  wants to call `session/1` and always get a usable token.

  ## What it does

    * Authenticates on start, or adopts a session from the configured
      `EhKsef.TokenStore`.
    * Refreshes the access token shortly before it expires, so callers never block
      on a refresh mid-request.
    * Re-authenticates from the original credential when the refresh token is
      rejected — KSeF invalidates both tokens when a permission is withdrawn, so a
      refused refresh means "start over", not "retry".
    * Persists every session change through the `EhKsef.TokenStore`.
    * Stops itself after an idle period, so a multi-tenant host does not accumulate
      a process per taxpayer forever.

  ## Starting one

  Servers are registered by `:key` under `EhKsef.Session.Registry` and supervised by
  `EhKsef.Session.Supervisor`, both started by the `:eh_ksef` application:

      {:ok, _pid} =
        EhKsef.Session.Server.start(
          key: {:org, 42},
          config: config,
          credential: credential
        )

      {:ok, config, session} = EhKsef.Session.Server.fetch({:org, 42})

  `ensure_started/1` is the idempotent version, which is usually what you want, and
  `fetch/2` returns the config alongside the session so the two cannot be mismatched.

  ## Options

    * `:key` (required) — identifies this session; also the registry key.
    * `:config` (required) — a `EhKsef.Config`.
    * `:credential` (required) — used for the initial authentication and for
      recovery when refreshing fails.
    * `:refresh_margin` — seconds before expiry at which to refresh. Default `120`.
    * `:idle_timeout` — milliseconds of inactivity before stopping. Default
      `1_800_000` (30 minutes). Pass `:infinity` to stay up.

  ## Failure policy

  **Authentication failure does not kill the server.** It can fail for transient
  reasons — KSeF briefly unreachable, a rate limit — and stopping the process would
  turn a blip into a permanent outage. A server that cannot authenticate stays up
  with no session; each `session/1` call retries and returns the error to that
  caller.

  Servers are also **temporary**, so a crash is not restarted automatically. All
  servers share one `DynamicSupervisor`, and a restart loop for one taxpayer would
  exhaust its restart budget and take every other taxpayer's session down with it.

  ## One session per context

  KSeF caps concurrent authentication sessions per context. Running one server per
  taxpayer is the intent; running several for the same taxpayer will exhaust that
  budget. The registry key is what enforces this, so derive it from the context.
  """

  use GenServer, restart: :temporary

  require Logger

  @default_refresh_margin 120
  @default_idle_timeout :timer.minutes(30)

  @typedoc "Options accepted by `start/1` and `ensure_started/1`."
  @type option ::
          {:key, EhKsef.TokenStore.key()}
          | {:config, EhKsef.Config.t()}
          | {:credential, EhKsef.Credential.t()}
          | {:refresh_margin, non_neg_integer()}
          | {:idle_timeout, timeout()}

  @doc """
  Starts a session server under `EhKsef.Session.Supervisor`.

  Returns `{:error, {:already_started, pid}}` if one is already running for the key;
  use `ensure_started/1` if that is not an error for you.

  ## Examples

      {:ok, pid} =
        EhKsef.Session.Server.start(key: {:org, 42}, config: config, credential: credential)
  """
  @spec start([option()]) :: DynamicSupervisor.on_start_child()
  def start(opts) do
    DynamicSupervisor.start_child(EhKsef.Session.Supervisor, {__MODULE__, opts})
  end

  @doc """
  Starts a server for the key, or returns the one already running.

  ## Examples

      {:ok, _pid} =
        EhKsef.Session.Server.ensure_started(key: {:org, 42}, config: config, credential: credential)
  """
  @spec ensure_started([option()]) :: {:ok, pid()} | {:error, term()}
  def ensure_started(opts) do
    case start(opts) do
      {:ok, pid} -> {:ok, pid}
      {:error, {:already_started, pid}} -> {:ok, pid}
      {:error, _reason} = error -> error
    end
  end

  @doc """
  Returns a session with a currently valid access token, refreshing if needed.

  Blocks only when a refresh is actually required; in the normal case the token was
  refreshed ahead of expiry and this returns immediately.

  ## Examples

      {:ok, session} = EhKsef.Session.Server.session({:org, 42})
      {:ok, page} = EhKsef.Invoices.query_metadata(config, session, filters)
  """
  @spec session(EhKsef.TokenStore.key(), timeout()) ::
          {:ok, EhKsef.Session.t()} | {:error, EhKsef.Error.t()}
  def session(key, timeout \\ 30_000) do
    case whereis(key) do
      nil ->
        {:error,
         EhKsef.Error.new(:validation, "no session server is running for #{inspect(key)}")}

      pid ->
        GenServer.call(pid, :session, timeout)
    end
  end

  @doc """
  Returns the server's config alongside a valid session, as one pair.

  Every call in this library takes a config and a session, and `session/1` hands back
  only the session — leaving the caller to supply a config from somewhere else, with
  nothing checking it is the one the session was authenticated against. Pointing a
  `:prod` config at a `:test` session is a mistake nothing here would catch, so this
  returns both from the same place:

      {:ok, config, session} = EhKsef.Session.Server.fetch({:org, 42})
      {:ok, page} = EhKsef.Invoices.query_metadata(config, session, filters)

  Refreshes the access token if needed, exactly as `session/1` does. Use `session/1`
  when you are already holding the right config.

  ## Examples

      {:ok, config, session} = EhKsef.Session.Server.fetch({:org, 42})
      {:ok, result} = EhKsef.Sending.send_all(config, session, [invoice_xml])
  """
  @spec fetch(EhKsef.TokenStore.key(), timeout()) ::
          {:ok, EhKsef.Config.t(), EhKsef.Session.t()} | {:error, EhKsef.Error.t()}
  def fetch(key, timeout \\ 30_000) do
    case whereis(key) do
      nil ->
        {:error,
         EhKsef.Error.new(:validation, "no session server is running for #{inspect(key)}")}

      pid ->
        GenServer.call(pid, :fetch, timeout)
    end
  end

  @doc """
  Revokes the session with KSeF and stops the server.

  Prefer this to simply stopping: an abandoned session counts against the
  per-context limit until it expires on its own.

  ## Examples

      :ok = EhKsef.Session.Server.close({:org, 42})
  """
  @spec close(EhKsef.TokenStore.key(), timeout()) :: :ok
  def close(key, timeout \\ 30_000) do
    case whereis(key) do
      nil -> :ok
      pid -> GenServer.call(pid, :close, timeout)
    end
  end

  @doc """
  Returns the pid of the server for `key`, or `nil`.

  ## Examples

      iex> EhKsef.Session.Server.whereis({:no, :such, :key})
      nil
  """
  @spec whereis(EhKsef.TokenStore.key()) :: pid() | nil
  def whereis(key) do
    case Registry.lookup(EhKsef.Session.Registry, key) do
      [{pid, _value}] -> pid
      [] -> nil
    end
  end

  @doc """
  Child specification, so a server can be placed in a supervision tree directly.

  ## Examples

      children = [{EhKsef.Session.Server, key: {:org, 42}, config: config, credential: credential}]
  """
  @spec child_spec([option()]) :: Supervisor.child_spec()
  def child_spec(opts) do
    %{
      id: {__MODULE__, Keyword.fetch!(opts, :key)},
      start: {__MODULE__, :start_link, [opts]},
      restart: :temporary
    }
  end

  @doc """
  Starts a server linked to the calling process.

  Prefer `start/1`, which places it under the library's supervisor.
  """
  @spec start_link([option()]) :: GenServer.on_start()
  def start_link(opts) do
    key = Keyword.fetch!(opts, :key)

    GenServer.start_link(__MODULE__, opts, name: via(key))
  end

  # --- GenServer ------------------------------------------------------------

  @impl true
  def init(opts) do
    state = %{
      key: Keyword.fetch!(opts, :key),
      config: Keyword.fetch!(opts, :config),
      credential: Keyword.fetch!(opts, :credential),
      refresh_margin: Keyword.get(opts, :refresh_margin, @default_refresh_margin),
      idle_timeout: Keyword.get(opts, :idle_timeout, @default_idle_timeout),
      session: nil,
      timer: nil
    }

    {:ok, state, {:continue, :authenticate}}
  end

  @impl true
  def handle_continue(:authenticate, state) do
    # A stored session may still be usable, which saves a round trip and, more
    # importantly, avoids opening a second session against the per-context limit.
    #
    # A failure here does *not* stop the server. Authentication can fail for
    # transient reasons — KSeF being briefly unreachable, a rate limit — and
    # killing the process would turn a blip into a permanent outage for a
    # long-running service. Instead the session stays nil and the next
    # `session/1` call retries, surfacing the error to that caller.
    case EhKsef.TokenStore.fetch(state.config, state.key) do
      {:ok, session} ->
        {:noreply, adopt(state, session)}

      :error ->
        case EhKsef.Auth.authenticate(state.config, state.credential) do
          {:ok, session} -> {:noreply, adopt(state, session)}
          {:error, _reason} -> {:noreply, state, state.idle_timeout}
        end
    end
  end

  @impl true
  def handle_call(:session, _from, state) do
    case ensure_valid(state) do
      {:ok, state} -> {:reply, {:ok, state.session}, state, state.idle_timeout}
      {:error, reason, state} -> {:reply, {:error, reason}, state, state.idle_timeout}
    end
  end

  def handle_call(:fetch, _from, state) do
    case ensure_valid(state) do
      {:ok, state} -> {:reply, {:ok, state.config, state.session}, state, state.idle_timeout}
      {:error, reason, state} -> {:reply, {:error, reason}, state, state.idle_timeout}
    end
  end

  def handle_call(:close, _from, state) do
    if state.session do
      _ = EhKsef.Auth.revoke_current_session(state.config, state.session)
      :ok = EhKsef.TokenStore.delete(state.config, state.key)
    end

    {:stop, :normal, :ok, state}
  end

  @impl true
  def handle_info(:refresh, state) do
    case ensure_valid(%{state | session: expire(state.session)}) do
      {:ok, state} -> {:noreply, state, state.idle_timeout}
      {:error, _reason, state} -> {:noreply, state, state.idle_timeout}
    end
  end

  def handle_info(:timeout, state) do
    # Idle: let the session expire naturally rather than holding a process per
    # taxpayer forever. It is revoked so it does not count against the limit.
    _ = if state.session, do: EhKsef.Auth.revoke_current_session(state.config, state.session)

    {:stop, :normal, state}
  end

  def handle_info(_message, state), do: {:noreply, state, state.idle_timeout}

  # --- Private --------------------------------------------------------------

  defp via(key), do: {:via, Registry, {EhKsef.Session.Registry, key}}

  defp adopt(state, session) do
    :ok = EhKsef.TokenStore.put(state.config, state.key, session)

    state
    |> Map.put(:session, session)
    |> schedule_refresh()
  end

  defp ensure_valid(%{session: nil} = state) do
    case EhKsef.Auth.authenticate(state.config, state.credential) do
      {:ok, session} -> {:ok, adopt(state, session)}
      {:error, reason} -> {:error, reason, state}
    end
  end

  defp ensure_valid(state) do
    if EhKsef.Session.valid?(state.session, margin: state.refresh_margin) do
      {:ok, state}
    else
      renew(state)
    end
  end

  defp renew(state) do
    with true <- EhKsef.Session.refreshable?(state.session),
         {:ok, session} <- EhKsef.Auth.refresh(state.config, state.session) do
      {:ok, adopt(state, session)}
    else
      # A refused refresh means the permission behind the session is gone. Retrying
      # cannot help; only authenticating afresh can.
      _refresh_failed -> ensure_valid(%{state | session: nil})
    end
  end

  defp schedule_refresh(state) do
    _ = if state.timer, do: Process.cancel_timer(state.timer)

    delay = refresh_delay(state.session, state.refresh_margin)

    %{state | timer: Process.send_after(self(), :refresh, delay)}
  end

  defp refresh_delay(%EhKsef.Session{access_token_valid_until: nil}, _margin),
    do: :timer.minutes(30)

  defp refresh_delay(%EhKsef.Session{access_token_valid_until: valid_until}, margin) do
    seconds = DateTime.diff(valid_until, DateTime.utc_now(), :second) - margin

    seconds |> max(1) |> :timer.seconds()
  end

  # Forces the next ensure_valid/1 to treat the token as stale.
  defp expire(nil), do: nil
  defp expire(session), do: %{session | access_token_valid_until: DateTime.utc_now()}
end
