if Code.ensure_loaded?(Bandit) do
  defmodule KSeF.Server.Endpoint do
    @moduledoc """
    Supervises the headless service: the Bandit HTTP server and the background
    session that keeps its access token fresh.

    Started by `KSeF.Application` when `config :ksef, KSeF.Server, enabled: true` and
    `:bandit` is available. This module is only compiled when Bandit is present, so a
    library-only consumer never sees it.

    See `KSeF.Server` for configuration.
    """

    use Supervisor

    @session_key {KSeF.Server, :session}

    @doc """
    Starts the service.

    Fails to start — loudly — if the credential, the `:api_key` or the configuration
    is invalid. Starting a service that cannot authenticate would only defer the
    error to the first request, when it is harder to diagnose; starting one without
    an `:api_key` would serve a live KSeF session to anyone who can reach the port.
    """
    @spec start_link(KSeF.Server.options()) :: Supervisor.on_start()
    def start_link(opts), do: Supervisor.start_link(__MODULE__, opts, name: __MODULE__)

    @impl true
    def init(opts) do
      with {:ok, config} <- KSeF.Server.build_config(opts),
           {:ok, credential} <- KSeF.Server.build_credential(opts),
           {:ok, api_key} <- KSeF.Server.build_api_key(opts) do
        children = [
          {KSeF.Session.Server,
           key: @session_key, config: config, credential: credential, idle_timeout: :infinity},
          {Bandit,
           plug: {KSeF.Server.Router, [config: config, api_key: api_key]},
           port: Keyword.get(opts, :port, 4000),
           ip: Keyword.get(opts, :ip, {127, 0, 0, 1})}
        ]

        Supervisor.init(children, strategy: :one_for_one)
      else
        {:error, error} -> {:stop, {:invalid_configuration, error}}
      end
    end

    @doc """
    Returns the registry key of the background session.

    ## Examples

        iex> KSeF.Server.Endpoint.session_key()
        {KSeF.Server, :session}
    """
    @spec session_key() :: term()
    def session_key, do: @session_key
  end
end
