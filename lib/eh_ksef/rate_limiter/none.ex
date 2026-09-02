defmodule EhKsef.RateLimiter.None do
  @moduledoc """
  The default `EhKsef.RateLimiter`: no throttling at all.

  Every request proceeds immediately. This is the right default for a library —
  blocking the caller's process on a hidden timer is a surprise, and hosts that
  drive KSeF from a job queue are usually pacing requests already.

  Switch to `EhKsef.RateLimiter.TokenBucket` when you want the library to pace itself.
  """

  @behaviour EhKsef.RateLimiter

  @doc """
  Always returns `:ok` without delay.

  ## Examples

      iex> request = EhKsef.HTTP.Request.get("/certificates/limits")
      iex> EhKsef.RateLimiter.None.acquire(request, EhKsef.Config.new(environment: :test))
      :ok
  """
  @impl true
  @spec acquire(EhKsef.HTTP.Request.t(), EhKsef.Config.t()) :: :ok
  def acquire(_request, _config), do: :ok
end
