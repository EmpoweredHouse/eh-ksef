defmodule EhKsef.RateLimiter do
  @moduledoc """
  Behaviour for throttling outbound requests, so a client stays inside KSeF's
  published per-context rate limits instead of discovering them via HTTP 429.

  Throttling is **opt-in**. The default, `EhKsef.RateLimiter.None`, does nothing —
  a library has no business blocking its caller's process by default, and many
  hosts already have their own limiter or run calls through a job queue. When you
  do want it, `EhKsef.RateLimiter.TokenBucket` is a shared GenServer keyed by
  environment.

  Reacting to a 429 is separate and always on: `EhKsef.HTTP.Req` honours the
  `retry-after` header, and `EhKsef.Error.retryable?/1` reports rate-limit errors as
  retryable.

  See [Limity API](https://github.com/CIRFMF/ksef-api/blob/main/limity/limity-api.md)
  for the published limits, and `GET /rate-limits` for the ones currently in force.
  """

  @doc """
  Called immediately before a request is sent.

  Returns `:ok` once the request may proceed. An implementation may block the
  calling process to enforce a rate, or return `{:error, %EhKsef.Error{}}` to shed
  load rather than wait.
  """
  @callback acquire(EhKsef.HTTP.Request.t(), EhKsef.Config.t()) ::
              :ok | {:error, EhKsef.Error.t()}
end
