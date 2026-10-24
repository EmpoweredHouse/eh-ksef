defmodule EhKsef.Config do
  @moduledoc """
  Configuration for a KSeF client: which environment to talk to, and which
  implementation to use for each pluggable edge.

  Every function in this library takes a `t:t/0` as its first argument. There is no
  implicit global state — two configs pointing at two environments can be used side
  by side in the same VM, which is what makes the library testable and what lets a
  multi-tenant host serve several contexts at once.

  Build one with `new/1` (raises on bad input) or `new_safe/1` (returns a tuple).

      config = EhKsef.Config.new(environment: :test)

  ## Options

  #{NimbleOptions.docs(EhKsef.Config.Schema.schema())}

  ## Swappable implementations

  Each of these options names a module implementing the matching behaviour, so any
  edge can be replaced — in tests, or to integrate an HSM or your own persistence:

  | Option | Behaviour | Default |
  | --- | --- | --- |
  | `:http` | `EhKsef.HTTP` | `EhKsef.HTTP.Req` |
  | `:signer` | `EhKsef.Signer` | `EhKsef.Signer.XmlDSig` |
  | `:crypto` | `EhKsef.Crypto` | `EhKsef.Crypto.Default` |
  | `:key_store` | `EhKsef.KeyStore` | `EhKsef.KeyStore.API` |
  | `:token_store` | `EhKsef.TokenStore` | `EhKsef.TokenStore.ETS` |
  | `:rate_limiter` | `EhKsef.RateLimiter` | `EhKsef.RateLimiter.None` |

  ## Testing

  `:http_options` is passed through to the transport untouched. With the default
  `EhKsef.HTTP.Req` that means you can hand it a `Req` plug and intercept every call
  without a network:

      config = EhKsef.Config.new(environment: :test, http_options: [plug: {Req.Test, EhKsef}])

  See `guides/testing.md`.

  ## Req plugins

  A `Req` plugin takes the built `Req.Request` rather than an option, so it cannot go in
  `:http_options`. Put it in `:req_steps`, and `EhKsef.HTTP.Req` applies it to every
  request, after its own options:

      config = EhKsef.Config.new(environment: :prod, req_steps: [&MyApp.Egress.attach/1])

  A step adds to what the library built; the `x-error-format` header, the
  idempotency-aware retries and the error normalization all still apply.
  """

  alias EhKsef.Config.Schema

  @typedoc "A fully resolved client configuration."
  @type t :: %__MODULE__{
          environment: EhKsef.Types.environment(),
          base_url: String.t(),
          http: module(),
          http_options: keyword(),
          req_steps: [(Req.Request.t() -> Req.Request.t())],
          signer: module(),
          crypto: module(),
          key_store: module(),
          token_store: module(),
          rate_limiter: module(),
          receive_timeout: timeout(),
          max_retries: non_neg_integer(),
          retry_delay: pos_integer(),
          user_agent: String.t()
        }

  @enforce_keys [:environment, :base_url]
  defstruct [
    :environment,
    :base_url,
    http: EhKsef.HTTP.Req,
    http_options: [],
    req_steps: [],
    signer: EhKsef.Signer.XmlDSig,
    crypto: EhKsef.Crypto.Default,
    key_store: EhKsef.KeyStore.API,
    token_store: EhKsef.TokenStore.ETS,
    rate_limiter: EhKsef.RateLimiter.None,
    receive_timeout: 30_000,
    max_retries: 2,
    retry_delay: 1_000,
    user_agent: Schema.default_user_agent()
  ]

  @base_urls %{
    test: "https://api-test.ksef.mf.gov.pl",
    demo: "https://api-demo.ksef.mf.gov.pl",
    prod: "https://api.ksef.mf.gov.pl"
  }

  @doc """
  Builds a configuration, raising `NimbleOptions.ValidationError` on invalid options.

  `:base_url`, if given, overrides the URL derived from `:environment` — useful for
  pointing at a proxy or a recorded fixture server. Any trailing slash is stripped,
  and the `/v2` API prefix is *not* included; `request_url/2` adds it.

  ## Examples

      iex> config = EhKsef.Config.new(environment: :test)
      iex> config.base_url
      "https://api-test.ksef.mf.gov.pl"

      iex> EhKsef.Config.new(environment: :prod, max_retries: 5).max_retries
      5

      iex> EhKsef.Config.new(environment: :test, base_url: "http://localhost:4000/").base_url
      "http://localhost:4000"
  """
  @spec new(keyword()) :: t()
  def new(opts \\ []) do
    case new_safe(opts) do
      {:ok, config} -> config
      {:error, exception} -> raise exception
    end
  end

  @doc """
  Like `new/1`, but returns `{:error, %NimbleOptions.ValidationError{}}` instead of raising.

  ## Examples

      iex> {:ok, config} = EhKsef.Config.new_safe(environment: :demo)
      iex> config.environment
      :demo

      iex> {:error, error} = EhKsef.Config.new_safe(environment: :staging)
      iex> error.key
      :environment
  """
  @spec new_safe(keyword()) :: {:ok, t()} | {:error, NimbleOptions.ValidationError.t()}
  def new_safe(opts \\ []) do
    with {:ok, validated} <- NimbleOptions.validate(opts, Schema.schema()) do
      environment = Keyword.fetch!(validated, :environment)

      base_url =
        validated
        |> Keyword.get(:base_url)
        |> Kernel.||(base_url(environment))
        |> String.trim_trailing("/")

      {:ok, struct!(__MODULE__, Keyword.merge(validated, base_url: base_url))}
    end
  end

  @doc """
  Returns the documented API host for a KSeF environment.

  | Environment | Host | Accepted schemas |
  | --- | --- | --- |
  | `:test` | `api-test.ksef.mf.gov.pl` | FA(2), FA(3), FA_PEF(3), FA_KOR_PEF(3) |
  | `:demo` | `api-demo.ksef.mf.gov.pl` | FA(3), FA_PEF(3), FA_KOR_PEF(3) |
  | `:prod` | `api.ksef.mf.gov.pl` | FA(3), FA_PEF(3), FA_KOR_PEF(3) |

  Only `:prod` issues invoices with legal force. `:test` accepts self-signed
  certificates, so its data is shared between integrators — never put real taxpayer
  data there.

  See [Środowiska KSeF](https://github.com/CIRFMF/ksef-api/blob/main/srodowiska.md).

  ## Examples

      iex> EhKsef.Config.base_url(:prod)
      "https://api.ksef.mf.gov.pl"

      iex> EhKsef.Config.base_url(:test)
      "https://api-test.ksef.mf.gov.pl"
  """
  @spec base_url(EhKsef.Types.environment()) :: String.t()
  def base_url(environment) when is_map_key(@base_urls, environment),
    do: Map.fetch!(@base_urls, environment)

  @doc """
  Joins a versioned API path onto the configured host.

  `path` is the path as written in the KSeF documentation, without the `/v2` prefix
  and with a leading slash.

  ## Examples

      iex> config = EhKsef.Config.new(environment: :test)
      iex> EhKsef.Config.request_url(config, "/auth/challenge")
      "https://api-test.ksef.mf.gov.pl/v2/auth/challenge"
  """
  @spec request_url(t(), String.t()) :: String.t()
  def request_url(%__MODULE__{base_url: base_url}, "/" <> _ = path), do: base_url <> "/v2" <> path

  @doc """
  Whether this configuration points at the production environment.

  Useful for guarding destructive test helpers and for refusing to generate
  self-signed certificates against real infrastructure.

  ## Examples

      iex> EhKsef.Config.production?(EhKsef.Config.new(environment: :prod))
      true

      iex> EhKsef.Config.production?(EhKsef.Config.new(environment: :test))
      false
  """
  @spec production?(t()) :: boolean()
  def production?(%__MODULE__{environment: environment}), do: environment == :prod
end
