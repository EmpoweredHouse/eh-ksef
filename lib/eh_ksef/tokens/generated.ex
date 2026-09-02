defmodule EhKsef.Tokens.Generated do
  @moduledoc """
  The response to `POST /tokens`, carrying the token's secret value.

  **KSeF returns the secret exactly once.** There is no endpoint that reads it
  back — `EhKsef.Tokens.list/2` and `status/3` return metadata only. If it is lost,
  the token must be revoked and a new one created.

  The `:token` field is redacted from `inspect/2` so it does not reach logs or
  crash dumps by accident. Read it explicitly:

      {:ok, generated} = EhKsef.Tokens.generate(config, session, ...)
      MyApp.Vault.put("ksef_token", generated.token)

  ## Reference

    * [Generowanie tokenu](https://github.com/CIRFMF/ksef-api/blob/main/tokeny-ksef.md#1-generowanie-tokenu)
  """

  @typedoc """
  A newly created token.

    * `:reference_number` — identifies the token for `status/3` and `revoke/3`.
    * `:token` — the secret. Store it now; it is never returned again.
  """
  @type t :: %__MODULE__{
          reference_number: EhKsef.Types.reference_number(),
          token: EhKsef.Types.ksef_token()
        }

  # The secret must not reach logs or crash dumps by accident.
  @derive {Inspect, only: [:reference_number]}
  @enforce_keys [:reference_number, :token]
  defstruct [:reference_number, :token]

  @doc """
  Decodes the body of `POST /tokens`.

  ## Examples

      iex> body = %{"referenceNumber" => "20260901-TK-ABC", "token" => "secret-value"}
      iex> {:ok, generated} = EhKsef.Tokens.Generated.from_api(body)
      iex> {generated.reference_number, generated.token}
      {"20260901-TK-ABC", "secret-value"}

  The secret does not appear in `inspect/2` output:

      iex> body = %{"referenceNumber" => "20260901-TK-ABC", "token" => "secret-value"}
      iex> {:ok, generated} = EhKsef.Tokens.Generated.from_api(body)
      iex> inspect(generated) =~ "secret-value"
      false
  """
  @spec from_api(map()) :: {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_api(%{"referenceNumber" => reference, "token" => token})
      when is_binary(reference) and is_binary(token),
      do: {:ok, %__MODULE__{reference_number: reference, token: token}}

  def from_api(body),
    do:
      {:error,
       EhKsef.Error.new(:api, "the token response carried no `referenceNumber` and `token`",
         raw: body
       )}

  @doc """
  Builds the credential that authenticates with this token.

  ## Examples

      iex> {:ok, generated} =
      ...>   EhKsef.Tokens.Generated.from_api(%{
      ...>     "referenceNumber" => "20260901-TK-ABC",
      ...>     "token" => "secret-value"
      ...>   })
      iex> credential = EhKsef.Tokens.Generated.to_credential(generated, nip: "5265877635")
      iex> credential.context.value
      "5265877635"
  """
  @spec to_credential(t(), keyword()) :: EhKsef.Credential.KsefToken.t()
  def to_credential(%__MODULE__{token: token}, opts),
    do: EhKsef.Credential.KsefToken.new(Keyword.put(opts, :token, token))
end
