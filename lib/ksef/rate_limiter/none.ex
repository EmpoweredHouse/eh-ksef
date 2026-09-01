defmodule KSeF.RateLimiter.None do
  @moduledoc """
  The default `KSeF.RateLimiter`: no throttling at all.

  Every request proceeds immediately. This is the right default for a library —
  blocking the caller's process on a hidden timer is a surprise, and hosts that
  drive KSeF from a job queue are usually pacing requests already.

  Switch to `KSeF.RateLimiter.TokenBucket` when you want the library to pace itself.
  """

  @behaviour KSeF.RateLimiter

  @doc """
  Always returns `:ok` without delay.

  ## Examples

      iex> request = KSeF.HTTP.Request.get("/certificates/limits")
      iex> KSeF.RateLimiter.None.acquire(request, KSeF.Config.new(environment: :test))
      :ok
  """
  @impl true
  @spec acquire(KSeF.HTTP.Request.t(), KSeF.Config.t()) :: :ok
  def acquire(_request, _config), do: :ok
end
