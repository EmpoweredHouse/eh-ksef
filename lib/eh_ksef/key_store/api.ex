defmodule EhKsef.KeyStore.API do
  @moduledoc """
  The default `EhKsef.KeyStore`: fetches Ministry of Finance certificates from
  `GET /security/public-key-certificates` and caches them in ETS.

  The endpoint needs no authentication, and its contents change only on
  re-certification or key rotation — measured in years — so fetching per request
  would be pure waste. Keys are cached per environment (so a test and a production
  config in the same VM never share a cache) and re-fetched when the cached
  certificate is no longer valid.

  ## Handling rotation

  When KSeF rejects a `publicKeyId` you sent, the key was rotated after you cached
  it. Call `EhKsef.KeyStore.refresh/1` and retry:

      case EhKsef.Sending.open_interactive(config, session, encryption: encryption) do
        {:error, %EhKsef.Error{code: 21_161}} ->
          EhKsef.KeyStore.refresh(config)
          # re-generate the encryption with the new key, then retry
        other ->
          other
      end

  The cache is also bypassed automatically once a cached certificate passes its
  `validTo`, so ordinary re-certification needs no intervention.
  """

  @behaviour EhKsef.KeyStore

  alias EhKsef.HTTP.{Request, Response}
  alias EhKsef.KeyStore.Certificate

  @table __MODULE__
  @path "/security/public-key-certificates"

  @doc """
  Returns a cached certificate for `usage`, fetching from KSeF on a miss.

  A cached entry is used only while it is inside its validity window; an expired one
  is discarded and re-fetched. If several published certificates match the usage, the
  one valid furthest into the future wins, which is the right choice mid-rotation.

  ## Examples

      {:ok, certificate} = EhKsef.KeyStore.API.fetch(:symmetric_key_encryption, config)
  """
  @impl true
  @spec fetch(Certificate.usage(), EhKsef.Config.t()) ::
          {:ok, Certificate.t()} | {:error, EhKsef.Error.t()}
  def fetch(usage, %EhKsef.Config{} = config) do
    case cached(usage, config) do
      {:ok, certificate} -> {:ok, certificate}
      :miss -> fetch_and_cache(usage, config)
    end
  end

  @doc """
  Drops every cached certificate for this configuration's environment.

  ## Examples

      iex> EhKsef.KeyStore.API.refresh(EhKsef.Config.new(environment: :test))
      :ok
  """
  @impl true
  @spec refresh(EhKsef.Config.t()) :: :ok
  def refresh(%EhKsef.Config{environment: environment}) do
    ensure_table()
    :ets.match_delete(@table, {{environment, :_}, :_})
    :ok
  end

  @doc """
  Fetches and decodes every published certificate, bypassing the cache.

  Useful for inspecting what KSeF currently publishes, and for pre-seeding a
  `EhKsef.KeyStore.Static` in a deployment that pins certificates.

  Calls `GET /security/public-key-certificates`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Certyfikaty-klucza-publicznego)).
  Requires no authentication.

  ## Examples

      {:ok, certificates} = EhKsef.KeyStore.API.list(config)
      Enum.map(certificates, & &1.usages)
      #=> [[:ksef_token_encryption], [:symmetric_key_encryption]]
  """
  @spec list(EhKsef.Config.t()) :: {:ok, [Certificate.t()]} | {:error, EhKsef.Error.t()}
  def list(%EhKsef.Config{} = config) do
    with {:ok, %Response{} = response} <- EhKsef.HTTP.request(Request.get(@path), config),
         {:ok, entries} <- ensure_success(response) do
      decode_all(entries)
    end
  end

  # --- Private --------------------------------------------------------------

  @spec fetch_and_cache(Certificate.usage(), EhKsef.Config.t()) ::
          {:ok, Certificate.t()} | {:error, EhKsef.Error.t()}
  defp fetch_and_cache(usage, %EhKsef.Config{environment: environment} = config) do
    with {:ok, certificates} <- list(config) do
      ensure_table()

      # Indexed by usage, not by the usage list: two certificates whose lists
      # overlap without being equal share an ETS key, and the table is a `:set`,
      # so grouping by the list drops one of them from the cache.
      certificates
      |> Enum.flat_map(fn certificate ->
        Enum.map(certificate.usages, &{&1, certificate})
      end)
      |> Enum.group_by(fn {usage, _certificate} -> usage end, fn {_usage, cert} -> cert end)
      |> Enum.each(fn {cached_usage, group} ->
        :ets.insert(@table, {{environment, cached_usage}, group})
      end)

      select(certificates, usage)
    end
  end

  @spec cached(Certificate.usage(), EhKsef.Config.t()) :: {:ok, Certificate.t()} | :miss
  defp cached(usage, %EhKsef.Config{environment: environment}) do
    ensure_table()

    case :ets.lookup(@table, {environment, usage}) do
      [{_key, certificates}] ->
        case select(certificates, usage) do
          {:ok, certificate} -> {:ok, certificate}
          {:error, _reason} -> :miss
        end

      [] ->
        :miss
    end
  end

  # Prefer the certificate valid furthest into the future: mid-rotation both the
  # outgoing and incoming keys are published, and the newer one is the safer bet.
  @spec select([Certificate.t()], Certificate.usage()) ::
          {:ok, Certificate.t()} | {:error, EhKsef.Error.t()}
  defp select(certificates, usage) do
    now = DateTime.utc_now()

    certificates
    |> Enum.filter(&(Certificate.supports?(&1, usage) and Certificate.valid_at?(&1, now)))
    |> Enum.max_by(& &1.valid_to, DateTime, fn -> nil end)
    |> case do
      %Certificate{} = certificate ->
        {:ok, certificate}

      nil ->
        {:error,
         EhKsef.Error.new(
           :crypto,
           "KSeF published no currently valid certificate for #{inspect(usage)}"
         )}
    end
  end

  @spec ensure_success(Response.t()) :: {:ok, [map()]} | {:error, EhKsef.Error.t()}
  defp ensure_success(%Response{status: status, body: body}) when status in 200..299 do
    if is_list(body) do
      {:ok, body}
    else
      {:error,
       EhKsef.Error.new(
         :crypto,
         "expected a list of certificates, got #{inspect(body, limit: 5)}"
       )}
    end
  end

  defp ensure_success(%Response{} = response),
    do: {:error, EhKsef.Error.from_response(response.status, response.body, response.headers)}

  @spec decode_all([map()]) :: {:ok, [Certificate.t()]} | {:error, EhKsef.Error.t()}
  defp decode_all(entries) do
    Enum.reduce_while(entries, {:ok, []}, fn entry, {:ok, acc} ->
      case Certificate.from_api(entry) do
        {:ok, certificate} -> {:cont, {:ok, [certificate | acc]}}
        {:error, _reason} = error -> {:halt, error}
      end
    end)
    |> case do
      {:ok, certificates} -> {:ok, Enum.reverse(certificates)}
      error -> error
    end
  end

  # The table is created lazily rather than in the supervision tree, so the key
  # store works even when the :eh_ksef application has not been started.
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
    ArgumentError -> :ok
  end
end
