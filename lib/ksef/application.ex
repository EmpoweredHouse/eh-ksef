defmodule KSeF.Application do
  @moduledoc """
  Supervision tree for the optional stateful parts of the library.

  Most of `KSeF` is plain functions over a `KSeF.Config` and needs no processes at
  all. This tree exists for the pieces that genuinely hold state:

    * a `Registry` and `DynamicSupervisor` for `KSeF.Session.Server`, which keeps
      access tokens fresh in the background;
    * the ETS cache behind `KSeF.KeyStore.API`, so the Ministry of Finance public
      keys are fetched once rather than per request;
    * `KSeF.Server`, the optional headless HTTP service, started only when it is
      both configured and its optional dependencies are present.

  Starting the `:ksef` application is cheap and safe: with no configuration, the
  only cost is one registry, one supervisor and one ETS table.
  """

  use Application

  @impl true
  @spec start(Application.start_type(), term()) :: {:ok, pid()} | {:error, term()}
  def start(_type, _args) do
    children =
      [
        {Registry, keys: :unique, name: KSeF.Session.Registry},
        {DynamicSupervisor, strategy: :one_for_one, name: KSeF.Session.Supervisor}
      ] ++ server_children()

    Supervisor.start_link(children, strategy: :one_for_one, name: KSeF.Supervisor)
  end

  # The headless service is opt-in and its deps are optional, so only start it when
  # both the configuration says so and Plug/Bandit are actually available.
  @spec server_children() :: [Supervisor.child_spec() | {module(), term()}]
  defp server_children do
    config = Application.get_env(:ksef, KSeF.Server, [])

    if Keyword.get(config, :enabled, false) and Code.ensure_loaded?(Bandit) do
      [{KSeF.Server.Endpoint, config}]
    else
      []
    end
  end
end
