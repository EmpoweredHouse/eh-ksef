defmodule EhKsef.Credential.Certificate do
  @moduledoc """
  Authentication by qualified electronic signature, or by a KSeF certificate.

  The `AuthTokenRequest` is signed with XAdES and posted to
  `POST /auth/xades-signature`; KSeF reads the signer's identity out of the
  certificate. This is the more capable of the two credentials — **certificate
  enrolment and revocation are only available on a session authenticated this way**,
  because the enrolment data is derived from the certificate you signed with.

  ## Accepted certificates

    * A qualified certificate of a natural person, carrying a PESEL or NIP. KSeF
      checks that person holds a permission for the context (from a ZAW-FA filing,
      say).
    * A qualified certificate of an organization — a company seal — carrying a NIP.
    * A Trusted Profile (Profil Zaufany) signature.
    * A [KSeF certificate](`EhKsef.Certificates`) of type `:authentication`. Not a
      qualified certificate, but honoured for authentication and issued by KSeF
      itself, which makes it the practical choice for unattended integrations that
      still need the certificate path.
    * A Peppol service provider certificate.

  On the `:test` environment self-signed certificates are accepted, so integration
  tests need no qualified certificate — see `EhKsef.Signer.TestCertificate`.

  ## Example

      key = File.read!("key.pem") |> X509.PrivateKey.from_pem!()
      certificate = File.read!("cert.pem") |> X509.Certificate.from_pem!()

      credential =
        EhKsef.Credential.Certificate.new(
          context: EhKsef.Context.nip("5265877635"),
          key: key,
          certificate: certificate
        )

      {:ok, session} = EhKsef.Auth.authenticate(config, credential)

  ## Reference

    * [Uwierzytelnianie kwalifikowanym podpisem](https://github.com/CIRFMF/ksef-api/blob/main/uwierzytelnianie.md#21-uwierzytelnianie-kwalifikowanym-podpisem-elektronicznym)
  """

  alias EhKsef.Auth.{Operation, TokenRequest}
  alias EhKsef.HTTP.{Request, Response}

  @typedoc """
  A signing credential.

    * `:context` — the entity to authenticate for.
    * `:key` — the private key. **Secret**; redacted from `inspect/2`.
    * `:certificate` — the matching certificate, embedded in the signature.
    * `:subject_identifier_type` — how KSeF should read the signer's identity;
      see `EhKsef.Auth.TokenRequest`.
    * `:authorization_policy` — optional IP allowlist for the resulting tokens.
    * `:signer_options` — extra options passed to the `EhKsef.Signer`, such as
      `:digest` or `:signature_algorithm`.
  """
  @type t :: %__MODULE__{
          context: EhKsef.Context.t(),
          key: term(),
          certificate: term(),
          subject_identifier_type: TokenRequest.subject_identifier_type(),
          authorization_policy: TokenRequest.authorization_policy() | nil,
          schema_version: :"2.0" | :"2.1",
          signer_options: keyword()
        }

  @enforce_keys [:context, :key, :certificate]
  defstruct [
    :context,
    :key,
    :certificate,
    :authorization_policy,
    subject_identifier_type: :certificate_subject,
    schema_version: :"2.0",
    signer_options: []
  ]

  @doc """
  Builds a certificate credential.

  ## Options

    * `:context` (required) — a `EhKsef.Context`, or pass `:nip` as a shorthand.
    * `:key` (required) — the private key.
    * `:certificate` (required) — the matching certificate.
    * `:subject_identifier_type`, `:authorization_policy`, `:schema_version`,
      `:signer_options` — as described in `t:t/0`.

  ## Examples

      iex> key = X509.PrivateKey.new_ec(:secp256r1)
      iex> certificate = X509.Certificate.self_signed(key, "/C=PL/CN=Jan")
      iex> credential = EhKsef.Credential.Certificate.new(nip: "5265877635", key: key, certificate: certificate)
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
    def context(%EhKsef.Credential.Certificate{context: context}), do: context

    @doc false
    def authenticate(%EhKsef.Credential.Certificate{} = credential, challenge, config) do
      EhKsef.Credential.Certificate.submit(credential, challenge, config)
    end
  end

  @doc """
  Signs the `AuthTokenRequest` and submits it to `POST /auth/xades-signature`.

  Called through `EhKsef.Credential.authenticate/3`; public so the signing and
  submission steps can be exercised separately.

  This call is **not retried** on failure. Submitting the same signed document twice
  can start two authentication operations, and only one set of tokens can be
  redeemed.

  ## Examples

      {:ok, challenge} = EhKsef.Auth.challenge(config)
      {:ok, operation} = EhKsef.Credential.Certificate.submit(credential, challenge, config)
  """
  @spec submit(t(), EhKsef.Auth.Challenge.t(), EhKsef.Config.t()) ::
          {:ok, Operation.t()} | {:error, EhKsef.Error.t()}
  def submit(%__MODULE__{} = credential, challenge, %EhKsef.Config{} = config) do
    document =
      challenge
      |> TokenRequest.new(credential.context,
        subject_identifier_type: credential.subject_identifier_type,
        authorization_policy: credential.authorization_policy,
        schema_version: credential.schema_version
      )
      |> TokenRequest.to_xml()

    signer_options =
      Keyword.merge(
        [key: credential.key, certificate: credential.certificate],
        credential.signer_options
      )

    with {:ok, signed} <- EhKsef.Signer.sign(config, document, signer_options),
         request = Request.post("/auth/xades-signature", body: {:xml, signed}),
         {:ok, %Response{} = response} <- EhKsef.HTTP.request(request, config) do
      decode(response)
    end
  end

  @spec decode(Response.t()) :: {:ok, Operation.t()} | {:error, EhKsef.Error.t()}
  defp decode(%Response{status: status, body: body}) when status in 200..299,
    do: Operation.from_api(body)

  defp decode(%Response{} = response),
    do: {:error, EhKsef.Error.from_response(response.status, response.body, response.headers)}

  defimpl Inspect do
    @moduledoc false
    import Inspect.Algebra

    # The private key must never reach a log or a crash dump.
    def inspect(%EhKsef.Credential.Certificate{} = credential, opts) do
      concat([
        "#EhKsef.Credential.Certificate<",
        to_doc(
          [
            context: credential.context,
            key: "**redacted**",
            subject_identifier_type: credential.subject_identifier_type
          ],
          opts
        ),
        ">"
      ])
    end
  end
end
