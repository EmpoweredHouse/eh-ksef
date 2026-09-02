defmodule EhKsef.Server do
  @moduledoc """
  An optional headless HTTP service exposing this library over JSON.

  The library is the product; this is a deployment convenience. It exists so that a
  system not written in Elixir can still talk to KSeF — a Rails or Django
  application, say — without reimplementing XAdES signing, the paging protocol and
  the export cipher in another language.

  ## It serves one taxpayer

  The service is configured with **one** KSeF credential and acts in that context.
  It keeps the session fresh in the background via `EhKsef.Session.Server`, so callers
  never see authentication at all.

  Multi-tenant deployments are deliberately out of scope: that needs a credential
  store, a tenant model and an authorization policy, all of which belong to the host
  application rather than to a library's sidecar. Run one instance per taxpayer, or
  use the library directly.

  ## Configuration

      config :eh_ksef, EhKsef.Server,
        enabled: true,
        port: 4000,
        api_key: System.fetch_env!("KSEF_SERVER_API_KEY"),
        environment: :test,
        nip: System.fetch_env!("KSEF_NIP"),
        ksef_token: System.fetch_env!("KSEF_TOKEN")

  For signature-based authentication, give `:key_pem` and `:certificate_pem`
  instead of `:ksef_token`. That is the only way to reach the certificate
  endpoints — see `EhKsef.Certificates`.

  Nothing starts unless `enabled: true`, and `:plug` and `:bandit` are optional
  dependencies, so a library-only consumer pulls neither.

  ## Security

  Every route except `/healthz` and `/openapi.json` requires
  `Authorization: Bearer <api_key>`, compared in constant time, and the service refuses
  to start without one. **This is not a public-facing service**: it holds a live KSeF
  session for a taxpayer and will happily issue invoices in their name. Run it on a
  private network, and terminate TLS in front of it.

  ## Running it

      mix eh_ksef.server

  Or as a release, with `PHX_SERVER`-style env configuration. See `guides/server.md`.
  """

  @typedoc "Configuration for the headless service."
  @type options :: keyword()

  @doc """
  Builds the `EhKsef.Config` the service will use, from its configuration.

  ## Examples

      iex> {:ok, config} = EhKsef.Server.build_config(environment: :test)
      iex> config.environment
      :test
  """
  @spec build_config(options()) :: {:ok, EhKsef.Config.t()} | {:error, EhKsef.Error.t()}
  def build_config(opts) do
    config_opts =
      opts
      |> Keyword.take([:environment, :base_url, :receive_timeout, :max_retries, :user_agent])
      |> Keyword.put_new(:environment, :test)

    case EhKsef.Config.new_safe(config_opts) do
      {:ok, config} -> {:ok, config}
      {:error, error} -> {:error, EhKsef.Error.new(:validation, Exception.message(error))}
    end
  end

  @doc """
  Builds the credential the service will authenticate with.

  Prefers an explicit `:credential`; otherwise assembles one from `:ksef_token`, or
  from `:key_pem` and `:certificate_pem`.

  ## Examples

      iex> {:ok, credential} = EhKsef.Server.build_credential(nip: "5265877635", ksef_token: "tk")
      iex> credential.__struct__
      EhKsef.Credential.KsefToken
  """
  @spec build_credential(options()) :: {:ok, struct()} | {:error, EhKsef.Error.t()}
  def build_credential(opts) do
    cond do
      credential = Keyword.get(opts, :credential) ->
        {:ok, credential}

      token = Keyword.get(opts, :ksef_token) ->
        with {:ok, nip} <- fetch_nip(opts) do
          {:ok, EhKsef.Credential.KsefToken.new(nip: nip, token: token)}
        end

      Keyword.has_key?(opts, :key_pem) ->
        certificate_credential(opts)

      true ->
        {:error,
         EhKsef.Error.new(
           :validation,
           "EhKsef.Server needs either :ksef_token, or :key_pem and :certificate_pem"
         )}
    end
  end

  @doc """
  Returns the API key every route is authenticated against.

  Refuses a missing or blank key rather than starting a service that serves a live
  KSeF session to anyone who can reach the port.

  ## Examples

      iex> EhKsef.Server.build_api_key(api_key: "secret")
      {:ok, "secret"}
  """
  @spec build_api_key(options()) :: {:ok, String.t()} | {:error, EhKsef.Error.t()}
  def build_api_key(opts) do
    case Keyword.get(opts, :api_key) do
      key when is_binary(key) and key != "" ->
        {:ok, key}

      _missing ->
        {:error,
         EhKsef.Error.new(
           :validation,
           "EhKsef.Server requires an :api_key — every route except /healthz and " <>
             "/openapi.json is authenticated against it"
         )}
    end
  end

  @spec certificate_credential(options()) :: {:ok, struct()} | {:error, EhKsef.Error.t()}
  defp certificate_credential(opts) do
    with {:ok, nip} <- fetch_nip(opts),
         {:ok, key} <- decode_key(Keyword.fetch!(opts, :key_pem)),
         {:ok, certificate} <- decode_certificate(Keyword.get(opts, :certificate_pem)) do
      {:ok, EhKsef.Credential.Certificate.new(nip: nip, key: key, certificate: certificate)}
    end
  end

  @spec fetch_nip(options()) :: {:ok, String.t()} | {:error, EhKsef.Error.t()}
  defp fetch_nip(opts) do
    case Keyword.get(opts, :nip) do
      nip when is_binary(nip) -> {:ok, nip}
      _missing -> {:error, EhKsef.Error.new(:validation, "EhKsef.Server requires a :nip")}
    end
  end

  @spec decode_key(String.t()) :: {:ok, term()} | {:error, EhKsef.Error.t()}
  defp decode_key(pem) do
    case X509.PrivateKey.from_pem(pem) do
      {:ok, key} ->
        {:ok, key}

      {:error, reason} ->
        {:error, EhKsef.Error.new(:validation, "invalid :key_pem: #{inspect(reason)}")}
    end
  end

  @spec decode_certificate(String.t() | nil) :: {:ok, term()} | {:error, EhKsef.Error.t()}
  defp decode_certificate(nil),
    do: {:error, EhKsef.Error.new(:validation, ":key_pem requires a matching :certificate_pem")}

  defp decode_certificate(pem) do
    case X509.Certificate.from_pem(pem) do
      {:ok, certificate} ->
        {:ok, certificate}

      {:error, reason} ->
        {:error, EhKsef.Error.new(:validation, "invalid :certificate_pem: #{inspect(reason)}")}
    end
  end
end
