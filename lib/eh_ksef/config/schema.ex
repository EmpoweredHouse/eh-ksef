defmodule EhKsef.Config.Schema do
  @moduledoc """
  The `NimbleOptions` schema backing `EhKsef.Config.new/1`.

  Kept in its own module so `EhKsef.Config`'s `@moduledoc` can interpolate
  `NimbleOptions.docs/1` without a compile-time cycle. You should not need to call
  this directly; it is public so that host applications can reuse the schema when
  validating their own configuration.
  """

  # Resolved at compile time so the header carries the library's own version rather
  # than the host application's. `EhKsef.Config` reuses it, keeping one source.
  @default_user_agent "eh_ksef/#{Mix.Project.config()[:version]}"

  @schema [
    environment: [
      type: {:in, [:test, :demo, :prod]},
      required: true,
      doc:
        "Which KSeF deployment to use. `:test` is the Release Candidate environment, " <>
          "`:demo` mirrors production configuration, and `:prod` issues invoices with legal force."
    ],
    base_url: [
      type: :string,
      doc:
        "Overrides the host derived from `:environment`. Give the scheme and host only — " <>
          "the `/v2` prefix is added per request. Useful for proxies and fixture servers."
    ],
    http: [
      type: :atom,
      default: EhKsef.HTTP.Req,
      doc: "Module implementing the `EhKsef.HTTP` behaviour."
    ],
    http_options: [
      type: :keyword_list,
      default: [],
      doc:
        "Passed through to the transport verbatim. With `EhKsef.HTTP.Req` these are `Req` options, " <>
          "so `[plug: {Req.Test, EhKsef}]` intercepts every request in tests."
    ],
    req_steps: [
      type: {:list, {:fun, 1}},
      default: [],
      doc:
        "Functions of one argument, each taking a `Req.Request` and returning one, applied " <>
          "in order to every request `EhKsef.HTTP.Req` builds, after the library's own options " <>
          "and `:http_options`. This is where a `Req` plugin goes — one that attaches an " <>
          "egress proxy, signs requests or adds tracing — since a plugin needs the built " <>
          "request rather than an option. The library's headers, retries and error handling " <>
          "stay in place; a step adds to the request. Ignored by other `:http` transports."
    ],
    signer: [
      type: :atom,
      default: EhKsef.Signer.XmlDSig,
      doc: "Module implementing the `EhKsef.Signer` behaviour, used for XAdES authentication."
    ],
    crypto: [
      type: :atom,
      default: EhKsef.Crypto.Default,
      doc: "Module implementing the `EhKsef.Crypto` behaviour."
    ],
    key_store: [
      type: :atom,
      default: EhKsef.KeyStore.API,
      doc:
        "Module implementing the `EhKsef.KeyStore` behaviour, supplying Ministry of Finance " <>
          "public keys for encryption."
    ],
    token_store: [
      type: :atom,
      default: EhKsef.TokenStore.ETS,
      doc:
        "Module implementing the `EhKsef.TokenStore` behaviour, used by `EhKsef.Session.Server`."
    ],
    rate_limiter: [
      type: :atom,
      default: EhKsef.RateLimiter.None,
      doc:
        "Module implementing the `EhKsef.RateLimiter` behaviour. The default does not throttle; " <>
          "supply your own to stay under KSeF's published limits."
    ],
    receive_timeout: [
      type: :timeout,
      default: 30_000,
      doc: "Milliseconds to wait for a response before failing with `:timeout`."
    ],
    max_retries: [
      type: :non_neg_integer,
      default: 2,
      doc:
        "How many times to retry a *retryable* failure on an *idempotent* request. " <>
          "Authentication, redeem and refresh are never retried regardless of this value, " <>
          "because retrying them can consume a single-use token."
    ],
    retry_delay: [
      type: :pos_integer,
      default: 1_000,
      doc: "Base backoff in milliseconds between retries. A 429 uses `retry-after` instead."
    ],
    user_agent: [
      type: :string,
      default: @default_user_agent,
      doc: "Value sent in the `user-agent` header."
    ]
  ]

  @doc """
  The default `user-agent`, which names this library and its version.

  Exposed so `EhKsef.Config`'s struct default and this schema cannot drift apart.

  ## Examples

      iex> EhKsef.Config.Schema.default_user_agent() =~ ~r"^eh_ksef/\\d+\\.\\d+\\.\\d+"
      true
  """
  @spec default_user_agent() :: String.t()
  def default_user_agent, do: @default_user_agent

  @doc """
  Returns the raw schema, for `NimbleOptions.validate/2` or `NimbleOptions.docs/1`.

  ## Examples

      iex> EhKsef.Config.Schema.schema()[:environment][:required]
      true
  """
  @spec schema() :: NimbleOptions.schema()
  def schema, do: @schema
end
