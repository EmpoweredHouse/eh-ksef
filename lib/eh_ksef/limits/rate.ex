defmodule EhKsef.Limits.Rate do
  @moduledoc """
  One category's request allowance, in three windows at once.

  KSeF enforces all three simultaneously, so the binding constraint is whichever
  runs out first: `per_second: 10` with `per_hour: 120` allows a burst of ten, and
  then a little over one request a minute for the rest of the hour.

  Part of `EhKsef.Limits.ApiRates`.
  """

  @typedoc """
  Requests permitted in each window.

  Every field is required by the specification, so a decoded rate never carries
  `nil`.
  """
  @type t :: %__MODULE__{
          per_second: non_neg_integer(),
          per_minute: non_neg_integer(),
          per_hour: non_neg_integer()
        }

  @enforce_keys [:per_second, :per_minute, :per_hour]
  defstruct [:per_second, :per_minute, :per_hour]

  @doc """
  Decodes one `EffectiveApiRateLimitValues` object.

  ## Examples

      iex> body = %{"perSecond" => 10, "perMinute" => 30, "perHour" => 120}
      iex> {:ok, rate} = EhKsef.Limits.Rate.from_api(body)
      iex> {rate.per_second, rate.per_hour}
      {10, 120}

  A missing window is an error rather than a `nil`, because a limit this library
  cannot read is not a limit the caller can pace against:

      iex> {:error, error} = EhKsef.Limits.Rate.from_api(%{"perSecond" => 10})
      iex> error.kind
      :api
  """
  @spec from_api(map()) :: {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_api(%{"perSecond" => second, "perMinute" => minute, "perHour" => hour})
      when is_integer(second) and is_integer(minute) and is_integer(hour) do
    {:ok, %__MODULE__{per_second: second, per_minute: minute, per_hour: hour}}
  end

  def from_api(body) do
    {:error,
     EhKsef.Error.new(
       :api,
       "a rate limit needs integer `perSecond`, `perMinute` and `perHour`",
       raw: body
     )}
  end
end
