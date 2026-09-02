defmodule EhKsef.TokenStore do
  @moduledoc """
  Behaviour for persisting `EhKsef.Session` structs between calls, or between runs.

  Used by `EhKsef.Session.Server`, which keeps a session's access token fresh in the
  background. The plain functional API needs none of this — you hold the session
  yourself and pass it around.

  The default, `EhKsef.TokenStore.ETS`, keeps sessions in memory and loses them when
  the VM stops. That is the right default for a library: writing a caller's
  credentials to disk or a database uninvited would be presumptuous, and where they
  should live depends entirely on the host.

  ## Persisting sessions properly

  A session holds live credentials. A refresh token in particular grants continued
  access to a taxpayer's invoices for as long as it is valid, so **encrypt it at
  rest**. A store backed by Ecto might look like:

      defmodule MyApp.KSeFTokenStore do
        @behaviour EhKsef.TokenStore

        @impl true
        def put(key, %EhKsef.Session{} = session) do
          %MyApp.KSeFSession{}
          |> MyApp.KSeFSession.changeset(%{
            key: key,
            access_token: MyApp.Vault.encrypt!(session.access_token),
            refresh_token: MyApp.Vault.encrypt!(session.refresh_token),
            expires_at: session.access_token_valid_until
          })
          |> MyApp.Repo.insert(on_conflict: :replace_all, conflict_target: :key)
          |> case do
            {:ok, _record} -> :ok
            {:error, reason} -> {:error, EhKsef.Error.new(:validation, inspect(reason))}
          end
        end

        # fetch/1 and delete/1 likewise
      end

      EhKsef.Config.new(environment: :prod, token_store: MyApp.KSeFTokenStore)

  ## Keys

  A key identifies one session. It is opaque to the library, so use whatever
  identifies a session in your domain — an organization id, a NIP, a tuple of both.
  It must not be derived from the tokens themselves.
  """

  @typedoc "Opaque identifier for one stored session."
  @type key :: term()

  @doc "Stores a session under `key`, replacing anything already there."
  @callback put(key(), EhKsef.Session.t()) :: :ok | {:error, EhKsef.Error.t()}

  @doc "Retrieves a session, or `:error` if there is none."
  @callback fetch(key()) :: {:ok, EhKsef.Session.t()} | :error

  @doc "Removes a session. Succeeds whether or not one was stored."
  @callback delete(key()) :: :ok

  @doc """
  Stores a session using the configured store.

  ## Examples

      :ok = EhKsef.TokenStore.put(config, {:org, 42}, session)
  """
  @spec put(EhKsef.Config.t(), key(), EhKsef.Session.t()) :: :ok | {:error, EhKsef.Error.t()}
  def put(%EhKsef.Config{token_store: store}, key, %EhKsef.Session{} = session),
    do: store.put(key, session)

  @doc """
  Retrieves a session using the configured store.

  ## Examples

      case EhKsef.TokenStore.fetch(config, {:org, 42}) do
        {:ok, session} -> session
        :error -> EhKsef.Auth.authenticate(config, credential)
      end
  """
  @spec fetch(EhKsef.Config.t(), key()) :: {:ok, EhKsef.Session.t()} | :error
  def fetch(%EhKsef.Config{token_store: store}, key), do: store.fetch(key)

  @doc """
  Removes a session using the configured store.

  ## Examples

      :ok = EhKsef.TokenStore.delete(config, {:org, 42})
  """
  @spec delete(EhKsef.Config.t(), key()) :: :ok
  def delete(%EhKsef.Config{token_store: store}, key), do: store.delete(key)
end
