defmodule KSeF.KeyStore.Static do
  @moduledoc """
  A `KSeF.KeyStore` that serves certificates you supply, with no network access.

  Useful in two situations: tests that need deterministic keys, and deployments
  that pin the Ministry of Finance certificates out of band rather than trusting
  whatever the endpoint returns today.

  Certificates are read from application configuration:

      config :ksef, KSeF.KeyStore.Static,
        certificates: [symmetric_key_certificate, ksef_token_certificate]

  In tests, `put_certificates/1` sets them for the calling process only, so async
  tests do not interfere with each other.

  ## Examples

      certificate = KSeF.KeyStore.Static.self_signed!(:symmetric_key_encryption)
      KSeF.KeyStore.Static.put_certificates([certificate])

      config = KSeF.Config.new(environment: :test, key_store: KSeF.KeyStore.Static)
      {:ok, ^certificate} = KSeF.KeyStore.fetch(config, :symmetric_key_encryption)
  """

  @behaviour KSeF.KeyStore

  alias KSeF.KeyStore.Certificate

  @process_key {__MODULE__, :certificates}

  @doc """
  Returns the first configured certificate valid for `usage`.

  Process-local certificates set by `put_certificates/1` take precedence over
  application configuration.

  ## Examples

      iex> certificate = KSeF.KeyStore.Static.self_signed!(:symmetric_key_encryption)
      iex> KSeF.KeyStore.Static.put_certificates([certificate])
      iex> config = KSeF.Config.new(environment: :test, key_store: KSeF.KeyStore.Static)
      iex> {:ok, found} = KSeF.KeyStore.Static.fetch(:symmetric_key_encryption, config)
      iex> found.public_key_id == certificate.public_key_id
      true
  """
  @impl true
  @spec fetch(Certificate.usage(), KSeF.Config.t()) ::
          {:ok, Certificate.t()} | {:error, KSeF.Error.t()}
  def fetch(usage, %KSeF.Config{}) do
    case Enum.find(certificates(), &Certificate.supports?(&1, usage)) do
      %Certificate{} = certificate ->
        {:ok, certificate}

      nil ->
        {:error,
         KSeF.Error.new(
           :crypto,
           "no static certificate configured for #{inspect(usage)}; " <>
             "set one with KSeF.KeyStore.Static.put_certificates/1"
         )}
    end
  end

  @doc """
  No-op — a static store has nothing to invalidate.

  ## Examples

      iex> KSeF.KeyStore.Static.refresh(KSeF.Config.new(environment: :test))
      :ok
  """
  @impl true
  @spec refresh(KSeF.Config.t()) :: :ok
  def refresh(%KSeF.Config{}), do: :ok

  @doc """
  Sets the certificates for the calling process only.

  Scoped to the process so async tests do not collide.

  ## Examples

      iex> KSeF.KeyStore.Static.put_certificates([])
      :ok
  """
  @spec put_certificates([Certificate.t()]) :: :ok
  def put_certificates(certificates) when is_list(certificates) do
    Process.put(@process_key, certificates)
    :ok
  end

  @doc """
  Returns the certificates currently in effect for the calling process.

  ## Examples

      iex> KSeF.KeyStore.Static.put_certificates([])
      iex> KSeF.KeyStore.Static.certificates()
      []
  """
  @spec certificates() :: [Certificate.t()]
  def certificates do
    Process.get(@process_key) ||
      :ksef
      |> Application.get_env(__MODULE__, [])
      |> Keyword.get(:certificates, [])
  end

  @doc """
  Builds a self-signed certificate standing in for a Ministry of Finance key.

  For tests only — it lets crypto round-trips run without contacting KSeF, and
  returns the private key too so a test can verify what was sealed.

  Returns `{certificate, private_key}`; see `self_signed!/2` for just the certificate.

  ## Examples

      iex> {certificate, private_key} = KSeF.KeyStore.Static.self_signed(:ksef_token_encryption)
      iex> KSeF.KeyStore.Certificate.supports?(certificate, :ksef_token_encryption)
      true
      iex> match?({:RSAPrivateKey, _, _, _, _, _, _, _, _, _, _}, private_key)
      true
  """
  @spec self_signed(Certificate.usage(), keyword()) ::
          {Certificate.t(), :public_key.private_key()}
  def self_signed(usage, opts \\ []) do
    key_size = Keyword.get(opts, :key_size, 2048)
    private_key = X509.PrivateKey.new_rsa(key_size)
    public_key = X509.PublicKey.derive(private_key)

    der =
      private_key
      |> X509.Certificate.self_signed(
        "/C=PL/O=Ministerstwo Finansow/CN=Ministerstwo Finansow (test)",
        template: :root_ca
      )
      |> X509.Certificate.to_der()

    certificate = %Certificate{
      certificate_der: der,
      certificate_id: :sha256 |> :crypto.hash(der) |> Base.encode64(),
      public_key_id: Certificate.public_key_id(public_key),
      public_key: public_key,
      valid_from: Keyword.get(opts, :valid_from, DateTime.add(DateTime.utc_now(), -1, :day)),
      valid_to: Keyword.get(opts, :valid_to, DateTime.add(DateTime.utc_now(), 365, :day)),
      usages: [usage]
    }

    {certificate, private_key}
  end

  @doc """
  Like `self_signed/2` but returns only the certificate.

  ## Examples

      iex> certificate = KSeF.KeyStore.Static.self_signed!(:symmetric_key_encryption)
      iex> KSeF.KeyStore.Certificate.valid_at?(certificate)
      true
  """
  @spec self_signed!(Certificate.usage(), keyword()) :: Certificate.t()
  def self_signed!(usage, opts \\ []), do: usage |> self_signed(opts) |> elem(0)
end
