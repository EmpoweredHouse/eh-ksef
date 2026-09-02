defmodule EhKsef.Auth.Challenge do
  @moduledoc """
  A nonce from `POST /auth/challenge`, the first step of every authentication.

  The challenge ties an authentication attempt to a moment in time. It goes into
  the signed `AuthTokenRequest` for signature-based authentication, and its
  **millisecond timestamp** is sealed together with the token for KSeF-token
  authentication, where it acts as the nonce preventing replay.

  A challenge is valid for ten minutes (`EhKsef.Limits.challenge_ttl/0`), so fetch one
  and use it immediately rather than caching.

  See [Uzyskanie auth challenge](https://github.com/CIRFMF/ksef-api/blob/main/uwierzytelnianie.md#1-uzyskanie-auth-challenge).
  """

  @typedoc """
  A challenge and the server's view of when it was issued.

    * `:challenge` — the nonce, e.g. `"20260901-CR-461EA5B000-537A6BA15D-D7"`.
    * `:timestamp` — issue time as a `DateTime`.
    * `:timestamp_ms` — the same instant in milliseconds since the Unix epoch. This
      is the value that must be sealed with a KSeF token; deriving it from
      `:timestamp` risks losing sub-second precision, so KSeF supplies it directly.
    * `:client_ip` — the address KSeF saw the request come from, useful when
      debugging an IP authorization policy.
  """
  @type t :: %__MODULE__{
          challenge: EhKsef.Types.challenge(),
          timestamp: DateTime.t(),
          timestamp_ms: integer(),
          client_ip: String.t() | nil
        }

  @enforce_keys [:challenge, :timestamp, :timestamp_ms]
  defstruct [:challenge, :timestamp, :timestamp_ms, :client_ip]

  @doc """
  Decodes the body of `POST /auth/challenge`.

  ## Examples

      iex> body = %{
      ...>   "challenge" => "20260901-CR-461EA5B000-537A6BA15D-D7",
      ...>   "timestamp" => "2026-09-01T10:00:00.123+00:00",
      ...>   "timestampMs" => 1_756_720_800_123,
      ...>   "clientIp" => "192.0.2.10"
      ...> }
      iex> {:ok, challenge} = EhKsef.Auth.Challenge.from_api(body)
      iex> {challenge.challenge, challenge.timestamp_ms, challenge.client_ip}
      {"20260901-CR-461EA5B000-537A6BA15D-D7", 1_756_720_800_123, "192.0.2.10"}
  """
  @spec from_api(map()) :: {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_api(%{"challenge" => challenge, "timestampMs" => timestamp_ms} = body)
      when is_binary(challenge) and is_integer(timestamp_ms) do
    {:ok,
     %__MODULE__{
       challenge: challenge,
       timestamp: parse_timestamp(body["timestamp"], timestamp_ms),
       timestamp_ms: timestamp_ms,
       client_ip: body["clientIp"]
     }}
  end

  def from_api(body) do
    {:error,
     EhKsef.Error.new(
       :api,
       "the challenge response is missing `challenge` or `timestampMs`",
       raw: body
     )}
  end

  @doc """
  Whether the challenge is still within its ten-minute lifetime.

  Uses KSeF's own timestamp rather than local time of receipt, so clock skew
  between your host and KSeF shows up here rather than as a rejected signature.

  ## Examples

      iex> now = DateTime.utc_now()
      iex> challenge = %EhKsef.Auth.Challenge{
      ...>   challenge: "c", timestamp: now, timestamp_ms: DateTime.to_unix(now, :millisecond)
      ...> }
      iex> EhKsef.Auth.Challenge.valid?(challenge)
      true

      iex> old = DateTime.add(DateTime.utc_now(), -11, :minute)
      iex> challenge = %EhKsef.Auth.Challenge{
      ...>   challenge: "c", timestamp: old, timestamp_ms: DateTime.to_unix(old, :millisecond)
      ...> }
      iex> EhKsef.Auth.Challenge.valid?(challenge)
      false
  """
  @spec valid?(t(), DateTime.t()) :: boolean()
  def valid?(%__MODULE__{timestamp: timestamp}, now \\ DateTime.utc_now()) do
    DateTime.diff(now, timestamp, :second) < EhKsef.Limits.challenge_ttl()
  end

  @spec parse_timestamp(term(), integer()) :: DateTime.t()
  defp parse_timestamp(value, fallback_ms) when is_binary(value) do
    case DateTime.from_iso8601(value) do
      {:ok, datetime, _offset} -> datetime
      {:error, _reason} -> DateTime.from_unix!(fallback_ms, :millisecond)
    end
  end

  defp parse_timestamp(_value, fallback_ms), do: DateTime.from_unix!(fallback_ms, :millisecond)
end
