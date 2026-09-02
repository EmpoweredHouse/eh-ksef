defmodule EhKsef.Credential.KsefToken do
  @moduledoc """
  Authentication with a KSeF token generated in the taxpayer portal.

  A KSeF token is a long-lived secret you create once — in the taxpayer portal at
  [ksef.mf.gov.pl](https://ksef.mf.gov.pl), or programmatically with
  `EhKsef.Tokens.generate/3` — and then store. Authentication seals the token
  together with the challenge's timestamp using the Ministry of Finance public key,
  and posts the result to `POST /auth/ksef-token`.

  This is the simpler credential to operate — no key files, no certificate expiry —
  and the usual choice for unattended integrations that only send and fetch invoices.

  ## What it cannot do

  A token-authenticated session **cannot manage KSeF certificates**. Certificate
  enrolment derives its subject data from the certificate you authenticated with, so
  `GET /certificates/enrollments/data` and `POST /certificates/{serial}/revoke` are
  unavailable here. Use `EhKsef.Credential.Certificate` for that.

  ## How the sealing works

  The plaintext is `"\#{token}|\#{timestamp_ms}"`, where the timestamp comes from the
  challenge in milliseconds since the Unix epoch. Encryption is RSAES-OAEP with
  MGF1-SHA-256, using the Ministry key published for `KsefTokenEncryption` — a
  *different* key pair from the one used for symmetric key wrapping.

  The timestamp acts as a nonce: it binds the ciphertext to one challenge, so a
  captured value cannot be replayed into a later session.

  ## Example

      credential =
        EhKsef.Credential.KsefToken.new(
          nip: "5265877635",
          token: System.fetch_env!("KSEF_TOKEN")
        )

      {:ok, session} = EhKsef.Auth.authenticate(config, credential)

  ## Reference

    * [Uwierzytelnianie tokenem KSeF](https://github.com/CIRFMF/ksef-api/blob/main/uwierzytelnianie.md#22-uwierzytelnianie-tokenem-ksef)
    * [Tokeny KSeF](https://github.com/CIRFMF/ksef-api/blob/main/tokeny-ksef.md)
  """

  alias EhKsef.Auth.{Operation, TokenRequest}
  alias EhKsef.HTTP.{Request, Response}

  @typedoc """
  A token credential.

    * `:context` — the entity to authenticate for.
    * `:token` — the KSeF token. **Secret**; redacted from `inspect/2`.
    * `:authorization_policy` — optional IP allowlist for the resulting tokens.
  """
  @type t :: %__MODULE__{
          context: EhKsef.Context.t(),
          token: EhKsef.Types.ksef_token(),
          authorization_policy: TokenRequest.authorization_policy() | nil
        }

  @enforce_keys [:context, :token]
  defstruct [:context, :token, :authorization_policy]

  @doc """
  Builds a token credential.

  ## Options

    * `:context` (required) — a `EhKsef.Context`, or pass `:nip` as a shorthand.
    * `:token` (required) — the KSeF token from the portal.
    * `:authorization_policy` — optional IP allowlist.

  ## Examples

      iex> credential = EhKsef.Credential.KsefToken.new(nip: "5265877635", token: "20260901-TK-ABC")
      iex> credential.context
      %EhKsef.Context{type: :nip, value: "5265877635"}
  """
  @spec new(keyword()) :: t()
  def new(opts) do
    {nip, opts} = Keyword.pop(opts, :nip)

    opts =
      case nip do
        nil -> opts
        value -> Keyword.put_new(opts, :context, EhKsef.Context.nip(value))
      end

    struct!(__MODULE__, opts)
  end

  defimpl EhKsef.Credential do
    @moduledoc false

    @doc false
    def context(%EhKsef.Credential.KsefToken{context: context}), do: context

    @doc false
    def authenticate(%EhKsef.Credential.KsefToken{} = credential, challenge, config) do
      EhKsef.Credential.KsefToken.submit(credential, challenge, config)
    end
  end

  @doc """
  Seals the token with the challenge timestamp and submits it to
  `POST /auth/ksef-token`.

  Fetches the Ministry's `KsefTokenEncryption` key through the configured
  `EhKsef.KeyStore` (cached after the first call).

  Not retried on failure, for the same reason as the signature path: a second
  submission starts a second operation.

  ## Examples

      {:ok, challenge} = EhKsef.Auth.challenge(config)
      {:ok, operation} = EhKsef.Credential.KsefToken.submit(credential, challenge, config)
  """
  @spec submit(t(), EhKsef.Auth.Challenge.t(), EhKsef.Config.t()) ::
          {:ok, Operation.t()} | {:error, EhKsef.Error.t()}
  def submit(%__MODULE__{} = credential, challenge, %EhKsef.Config{} = config) do
    with {:ok, certificate} <- EhKsef.KeyStore.fetch(config, :ksef_token_encryption),
         {:ok, sealed} <-
           EhKsef.Crypto.encrypt_ksef_token(
             config,
             credential.token,
             challenge.timestamp_ms,
             certificate
           ),
         body = body(credential, challenge, sealed, certificate),
         request = Request.post("/auth/ksef-token", body: {:json, body}),
         {:ok, %Response{} = response} <- EhKsef.HTTP.request(request, config) do
      decode(response)
    end
  end

  @spec body(t(), EhKsef.Auth.Challenge.t(), binary(), EhKsef.KeyStore.Certificate.t()) :: map()
  defp body(credential, challenge, sealed, certificate) do
    EhKsef.Util.compact(%{
      "challenge" => challenge.challenge,
      "contextIdentifier" => EhKsef.Context.to_params(credential.context),
      "encryptedToken" => Base.encode64(sealed),
      "publicKeyId" => certificate.public_key_id,
      "authorizationPolicy" => authorization_policy(credential.authorization_policy)
    })
  end

  @spec authorization_policy(TokenRequest.authorization_policy() | nil) :: map() | nil
  defp authorization_policy(nil), do: nil

  defp authorization_policy(policy) do
    allowed =
      EhKsef.Util.compact(%{
        "ip4Addresses" => Map.get(policy, :ip4_addresses),
        "ip4Ranges" => Map.get(policy, :ip4_ranges),
        "ip4Masks" => Map.get(policy, :ip4_masks)
      })

    if map_size(allowed) == 0, do: nil, else: %{"allowedIps" => allowed}
  end

  @spec decode(Response.t()) :: {:ok, Operation.t()} | {:error, EhKsef.Error.t()}
  defp decode(%Response{status: status, body: body}) when status in 200..299,
    do: Operation.from_api(body)

  defp decode(%Response{} = response),
    do: {:error, EhKsef.Error.from_response(response.status, response.body, response.headers)}

  defimpl Inspect do
    @moduledoc false
    import Inspect.Algebra

    # The token is a long-lived credential; keep it out of logs entirely.
    def inspect(%EhKsef.Credential.KsefToken{} = credential, opts) do
      concat([
        "#EhKsef.Credential.KsefToken<",
        to_doc([context: credential.context, token: "**redacted**"], opts),
        ">"
      ])
    end
  end
end
