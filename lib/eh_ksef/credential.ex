defprotocol EhKsef.Credential do
  @moduledoc """
  How a caller proves who they are to KSeF.

  KSeF offers two ways to authenticate, and they differ enough that a single struct
  with optional fields would be misleading. A protocol keeps each one honest about
  what it needs and what it can do:

    * `EhKsef.Credential.Certificate` — a qualified signature (or a KSeF certificate).
      The `AuthTokenRequest` is signed with XAdES and the signer's identity is read
      from the certificate. **Required** for certificate enrolment.
    * `EhKsef.Credential.KsefToken` — a long-lived token generated in the KSeF portal,
      sealed with the Ministry's public key. Simpler to operate for unattended
      integrations, but cannot request a KSeF certificate and cannot revoke one.

  Both take a challenge and turn it into a started authentication operation.

  ## Implementing your own

  Rarely necessary, but if your signing happens behind a service that returns
  already-signed XML, implementing the protocol keeps `EhKsef.Auth.authenticate/2`
  working unchanged.

  See [Uwierzytelnianie](https://github.com/CIRFMF/ksef-api/blob/main/uwierzytelnianie.md).
  """

  @doc """
  Starts an authentication operation for `challenge`.

  Returns the reference number and short-lived authentication token that
  `EhKsef.Auth.status/2` and `EhKsef.Auth.redeem/2` need.
  """
  @spec authenticate(t(), EhKsef.Auth.Challenge.t(), EhKsef.Config.t()) ::
          {:ok, EhKsef.Auth.Operation.t()} | {:error, EhKsef.Error.t()}
  def authenticate(credential, challenge, config)

  @doc """
  Returns the context this credential authenticates for.
  """
  @spec context(t()) :: EhKsef.Context.t()
  def context(credential)
end
