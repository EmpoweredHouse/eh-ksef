defmodule EhKsef.Signer do
  @moduledoc """
  Behaviour for producing the XAdES signature that authenticates against KSeF.

  Authentication by qualified signature works by signing an `AuthTokenRequest` XML
  document (see `EhKsef.Auth.TokenRequest`) and posting it to
  `POST /auth/xades-signature`. KSeF reads *who is authenticating* out of the
  signing certificate, so the signature is the credential.

  Signing is a behaviour because key custody differs so much between deployments.
  The key may be a file on disk, a smartcard, an HSM, or a remote signing service,
  and a library cannot assume which.

  ## Implementations

    * `EhKsef.Signer.XmlDSig` (default) — a complete XAdES-BES signer in pure Elixir,
      using `xmerl_c14n` for canonicalization and OTP's `:public_key` for the
      signature. Supports RSA (PKCS#1 v1.5 and PSS) and ECDSA.
    * `EhKsef.Signer.SignCore` — bridge to the [`sign_core`](https://hex.pm/packages/sign_core)
      family, for PKCS#11 hardware tokens and HSMs. Optional; compiled only when
      `sign_core` is present.

  ## What KSeF accepts

  The signature must be **enveloped** or **enveloping** — a detached signature is
  rejected. Accepted profiles run from XAdES-BES up to XAdES-A and the BASELINE
  variants; this library produces XAdES-BES, the minimum, which is sufficient for
  authentication.

  Accepted signature algorithms are RSASSA-PKCS1-v1_5, RSASSA-PSS and ECDSA, each
  with SHA-1 through SHA-512 — RSA keys must be at least 2048 bits and EC curves at
  least 256 bits. For ECDSA the `SignatureValue` is the fixed-width `r || s` form of
  XMLDSig 1.1, **not** the DER encoding `:public_key.sign/3` returns.

  See [Podpis XAdES](https://github.com/CIRFMF/ksef-api/blob/main/auth/podpis-xades.md).

  ## Writing your own

      defmodule MyApp.HSMSigner do
        @behaviour EhKsef.Signer

        @impl true
        def sign(document, opts) do
          # Return the complete signed XML document.
        end
      end

      EhKsef.Config.new(environment: :prod, signer: MyApp.HSMSigner)
  """

  @typedoc """
  Options for a signing operation.

  `EhKsef.Signer.XmlDSig` understands:

    * `:key` — the private key (required).
    * `:certificate` — the matching certificate, embedded in `ds:KeyInfo` (required).
    * `:digest` — digest algorithm, default `:sha256`.
    * `:signature_algorithm` — `:rsa_pkcs1`, `:rsa_pss` or `:ecdsa`. Inferred from
      the key when omitted.
    * `:signing_time` — the `xades:SigningTime`, default now in UTC.
    * `:signature_id` — the `Id` attribute on `ds:Signature`, default `"Signature"`.

  Other implementations may accept different keys; consult their documentation.
  """
  @type opts :: keyword()

  @doc """
  Signs an XML document, returning the complete signed document.

  The result is posted verbatim as the body of `POST /auth/xades-signature`.
  """
  @callback sign(document :: iodata(), opts()) :: {:ok, binary()} | {:error, EhKsef.Error.t()}

  @doc """
  Signs a document with the signer named by the configuration.

  ## Examples

      {:ok, signed_xml} =
        EhKsef.Signer.sign(config, unsigned_xml, key: private_key, certificate: certificate)
  """
  @spec sign(EhKsef.Config.t(), iodata(), opts()) :: {:ok, binary()} | {:error, EhKsef.Error.t()}
  def sign(%EhKsef.Config{signer: signer}, document, opts), do: signer.sign(document, opts)
end
