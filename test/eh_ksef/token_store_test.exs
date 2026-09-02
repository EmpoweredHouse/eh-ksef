defmodule EhKsef.TokenStoreTest do
  use ExUnit.Case, async: true

  doctest EhKsef.TokenStore.ETS

  alias EhKsef.TokenStore

  setup do
    {:ok, config: EhKsef.Config.new(environment: :test)}
  end

  defp key, do: {:token_store_test, System.unique_integer([:positive])}

  test "round-trips a session", %{config: config} do
    key = key()
    session = %EhKsef.Session{access_token: "access", refresh_token: "refresh"}

    assert :ok = TokenStore.put(config, key, session)
    assert {:ok, ^session} = TokenStore.fetch(config, key)
  end

  test "reports a miss rather than nil", %{config: config} do
    assert TokenStore.fetch(config, key()) == :error
  end

  test "put replaces what was there", %{config: config} do
    key = key()

    :ok = TokenStore.put(config, key, %EhKsef.Session{access_token: "first"})
    :ok = TokenStore.put(config, key, %EhKsef.Session{access_token: "second"})

    assert {:ok, %{access_token: "second"}} = TokenStore.fetch(config, key)
  end

  test "delete removes, and is fine when there is nothing to remove", %{config: config} do
    key = key()

    :ok = TokenStore.put(config, key, %EhKsef.Session{access_token: "access"})
    assert :ok = TokenStore.delete(config, key)
    assert TokenStore.fetch(config, key) == :error

    assert :ok = TokenStore.delete(config, key)
  end

  test "the table is shared across processes", %{config: config} do
    key = key()
    :ok = TokenStore.put(config, key, %EhKsef.Session{access_token: "access"})

    assert {:ok, %{access_token: "access"}} =
             Task.await(Task.async(fn -> TokenStore.fetch(config, key) end))
  end
end
