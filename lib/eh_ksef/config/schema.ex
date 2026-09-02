defmodule EhKsef.Config.Schema do
  @moduledoc """
  The `NimbleOptions` schema backing `EhKsef.Config.new/1`.

  Kept in its own module so `EhKsef.Config`'s `@moduledoc` can interpolate
  `NimbleOptions.docs/1` without a compile-time cycle. You should not need to call
  this directly; it is public so that host applications can reuse the schema when
  validating their own configuration.
  """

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
          "use `EhKsef.RateLimiter.TokenBucket` to stay under KSeF's published limits."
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
      default: "ksef-ex",
      doc: "Value sent in the `user-agent` header."
    ]
  ]

  @doc """
  Returns the raw schema, for `NimbleOptions.validate/2` or `NimbleOptions.docs/1`.

  ## Examples

      iex> EhKsef.Config.Schema.schema()[:environment][:required]
      true
  """
  @spec schema() :: NimbleOptions.schema()
  def schema, do: @schema
end
