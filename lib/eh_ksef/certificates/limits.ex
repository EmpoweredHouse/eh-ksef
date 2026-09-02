defmodule EhKsef.Certificates.Limits do
  @moduledoc """
  How many KSeF certificates a subject may hold and request, from
  `GET /certificates/limits`.

  Worth checking before enrolling: KSeF caps both the number of certificates a
  subject may hold at once and the number of requests it may submit, and an
  enrolment that would exceed either is rejected after you have already generated a
  key pair.

  See [Sprawdzenie limitów](https://github.com/CIRFMF/ksef-api/blob/main/certyfikaty-KSeF.md#1-sprawdzenie-limit%C3%B3w).
  """

  @typedoc "A used-versus-total allowance."
  @type allowance :: %{remaining: integer(), limit: integer()}

  @typedoc """
  Certificate allowances for the authenticated subject.

    * `:can_request?` — KSeF's own verdict on whether another request is allowed.
      Prefer it to comparing the numbers yourself; other conditions feed into it.
    * `:enrollment` — allowance for *requests*.
    * `:certificate` — allowance for *held certificates*.
  """
  @type t :: %__MODULE__{
          can_request?: boolean(),
          enrollment: allowance(),
          certificate: allowance()
        }

  @enforce_keys [:can_request?, :enrollment, :certificate]
  defstruct [:can_request?, :enrollment, :certificate]

  @doc """
  Decodes the body of `GET /certificates/limits`.

  ## Examples

      iex> body = %{
      ...>   "canRequest" => true,
      ...>   "enrollment" => %{"remaining" => 8, "limit" => 10},
      ...>   "certificate" => %{"remaining" => 2, "limit" => 3}
      ...> }
      iex> {:ok, limits} = EhKsef.Certificates.Limits.from_api(body)
      iex> {limits.can_request?, limits.certificate.remaining}
      {true, 2}
  """
  @spec from_api(map()) :: {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_api(%{"canRequest" => can_request} = body) when is_boolean(can_request) do
    {:ok,
     %__MODULE__{
       can_request?: can_request,
       enrollment: allowance(body["enrollment"]),
       certificate: allowance(body["certificate"])
     }}
  end

  def from_api(body),
    do: {:error, EhKsef.Error.new(:api, "the limits response is missing `canRequest`", raw: body)}

  @spec allowance(term()) :: allowance()
  defp allowance(%{} = value),
    do: %{remaining: value["remaining"] || 0, limit: value["limit"] || 0}

  defp allowance(_value), do: %{remaining: 0, limit: 0}
end
