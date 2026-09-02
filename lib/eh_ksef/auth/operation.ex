defmodule EhKsef.Auth.Operation do
  @moduledoc """
  A started, not-yet-finished authentication.

  Authentication in KSeF is asynchronous. Submitting a signature or a sealed token
  does not return an access token; it returns a reference number and a short-lived
  `authenticationToken` that identify the operation while KSeF processes it.

  From here:

    1. `EhKsef.Auth.status/2` reports progress, and
    2. `EhKsef.Auth.redeem/2` exchanges the operation for the real token pair —
       **once only**. KSeF will not hand them over a second time.

  `EhKsef.Auth.authenticate/3` runs all of this for you; the pieces are exposed for
  callers who need to drive the polling themselves.

  See [Uwierzytelnianie](https://github.com/CIRFMF/ksef-api/blob/main/uwierzytelnianie.md).
  """

  @typedoc """
  An authentication in flight.

    * `:reference_number` — identifies the operation; also used to revoke the
      resulting session later.
    * `:token` — the temporary `authenticationToken`, sent as the bearer credential
      when polling status and redeeming. Not an access token.
    * `:valid_until` — when the temporary token expires.
  """
  @type t :: %__MODULE__{
          reference_number: EhKsef.Types.reference_number(),
          token: EhKsef.Types.authentication_token(),
          valid_until: DateTime.t() | nil
        }

  @enforce_keys [:reference_number, :token]
  defstruct [:reference_number, :token, :valid_until]

  @doc """
  Decodes the body of `POST /auth/xades-signature` or `POST /auth/ksef-token`.

  ## Examples

      iex> body = %{
      ...>   "referenceNumber" => "20260901-AU-ABC123",
      ...>   "authenticationToken" => %{
      ...>     "token" => "eyJhbGciOi...",
      ...>     "validUntil" => "2026-09-01T10:10:00+00:00"
      ...>   }
      ...> }
      iex> {:ok, operation} = EhKsef.Auth.Operation.from_api(body)
      iex> {operation.reference_number, operation.valid_until}
      {"20260901-AU-ABC123", ~U[2026-09-01 10:10:00Z]}
  """
  @spec from_api(map()) :: {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_api(%{"referenceNumber" => reference_number, "authenticationToken" => %{} = token})
      when is_binary(reference_number) do
    case token["token"] do
      value when is_binary(value) ->
        {:ok,
         %__MODULE__{
           reference_number: reference_number,
           token: value,
           valid_until: EhKsef.Util.parse_datetime(token["validUntil"])
         }}

      _missing ->
        {:error,
         EhKsef.Error.new(:api, "the authentication response carried no token", raw: token)}
    end
  end

  def from_api(body) do
    {:error,
     EhKsef.Error.new(
       :api,
       "the authentication response is missing `referenceNumber` or `authenticationToken`",
       raw: body
     )}
  end

  defimpl Inspect do
    @moduledoc false
    import Inspect.Algebra

    # The temporary token authenticates the redeem call; keep it out of logs.
    def inspect(%EhKsef.Auth.Operation{} = operation, opts) do
      concat([
        "#EhKsef.Auth.Operation<",
        to_doc(
          [
            reference_number: operation.reference_number,
            token: "**redacted**",
            valid_until: operation.valid_until
          ],
          opts
        ),
        ">"
      ])
    end
  end
end
