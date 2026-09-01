defmodule KSeF.TokenStore.ETS do
  @moduledoc """
  The default `KSeF.TokenStore`: sessions held in an ETS table, in memory.

  Sessions survive process restarts within the node but are lost when the VM stops,
  and are not shared across a cluster. That is deliberate — a library should not
  decide to write a caller's credentials to durable storage. Implement
  `KSeF.TokenStore` yourself when you need them to outlive the node; see that
  module for an example, and encrypt the refresh token at rest.

  The table is created lazily on first use, so this works whether or not the `:ksef`
  application has been started.
  """

  @behaviour KSeF.TokenStore

  @table __MODULE__

  @doc """
  Stores a session in the ETS table.

  ## Examples

      iex> session = %KSeF.Session{access_token: "token"}
      iex> KSeF.TokenStore.ETS.put({:test, 1}, session)
      :ok
  """
  @impl true
  @spec put(KSeF.TokenStore.key(), KSeF.Session.t()) :: :ok
  def put(key, %KSeF.Session{} = session) do
    ensure_table()
    :ets.insert(@table, {key, session})
    :ok
  end

  @doc """
  Retrieves a session from the ETS table.

  ## Examples

      iex> session = %KSeF.Session{access_token: "token"}
      iex> KSeF.TokenStore.ETS.put({:test, 2}, session)
      iex> KSeF.TokenStore.ETS.fetch({:test, 2})
      {:ok, %KSeF.Session{access_token: "token"}}

      iex> KSeF.TokenStore.ETS.fetch({:test, :absent})
      :error
  """
  @impl true
  @spec fetch(KSeF.TokenStore.key()) :: {:ok, KSeF.Session.t()} | :error
  def fetch(key) do
    ensure_table()

    case :ets.lookup(@table, key) do
      [{^key, session}] -> {:ok, session}
      [] -> :error
    end
  end

  @doc """
  Removes a session. Succeeds whether or not one was stored.

  ## Examples

      iex> KSeF.TokenStore.ETS.delete({:test, :whatever})
      :ok
  """
  @impl true
  @spec delete(KSeF.TokenStore.key()) :: :ok
  def delete(key) do
    ensure_table()
    :ets.delete(@table, key)
    :ok
  end

  @spec ensure_table() :: :ok
  defp ensure_table do
    case :ets.whereis(@table) do
      :undefined ->
        _tid = :ets.new(@table, [:named_table, :public, :set, read_concurrency: true])
        :ok

      _reference ->
        :ok
    end
  rescue
    # Another process won the race to create it.
    ArgumentError -> :ok
  end
end
