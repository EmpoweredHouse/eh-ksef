defmodule KSeF.KeyStore do
  @moduledoc """
  Behaviour for obtaining the Ministry of Finance public keys used to encrypt data
  sent to KSeF, and the dispatch function the rest of the library calls.

  Two implementations ship:

    * `KSeF.KeyStore.API` (default) — fetches `GET /security/public-key-certificates`
      and caches the result in ETS, so the keys are retrieved once rather than per
      request. Handles rotation.
    * `KSeF.KeyStore.Static` — serves keys you supply, for tests and for deployments
      that pin certificates out of band.

  ## Which key for which job

  The two published usages are different key pairs and are not interchangeable:

    * `:symmetric_key_encryption` — wrapping the AES key for sending sessions and
      invoice exports.
    * `:ksef_token_encryption` — sealing `token|timestamp` for `POST /auth/ksef-token`.

  Using the wrong one produces a payload KSeF cannot unwrap; `KSeF.Crypto.Default`
  refuses the mismatch up front rather than letting the server reject it.

  ## Rotation

  `publicKeyId` identifies the *key pair*, so it survives re-certification and only
  changes on a genuine key rotation. Always send back the id of the key you actually
  encrypted with, and refresh when the server rejects one — see
  `KSeF.KeyStore.API.refresh/1`.

  See [Klucze publiczne do szyfrowania](https://github.com/CIRFMF/ksef-api/blob/main/bezpieczenstwo/klucze-publiczne-do-szyfrowania.md).
  """

  alias KSeF.KeyStore.Certificate

  @doc """
  Returns a currently valid certificate for `usage`.

  Implementations should prefer a certificate that is valid *now*, and should treat
  a cache miss as a reason to fetch rather than to fail.
  """
  @callback fetch(Certificate.usage(), KSeF.Config.t()) ::
              {:ok, Certificate.t()} | {:error, KSeF.Error.t()}

  @doc """
  Discards any cached keys, so the next `fetch/2` retrieves fresh ones.
  """
  @callback refresh(KSeF.Config.t()) :: :ok

  @doc """
  Fetches a Ministry of Finance certificate for the given usage.

  Calls `GET /security/public-key-certificates` on first use, then serves from cache.
  This endpoint needs no authentication.

  ## Examples

      {:ok, certificate} = KSeF.KeyStore.fetch(config, :symmetric_key_encryption)
      certificate.public_key_id
      #=> "P2GDBhdfCxZMbmCXebZOsWr8pBpXeFBwD2qusHd3WZs="
  """
  @spec fetch(KSeF.Config.t(), Certificate.usage()) ::
          {:ok, Certificate.t()} | {:error, KSeF.Error.t()}
  def fetch(%KSeF.Config{key_store: key_store} = config, usage),
    do: key_store.fetch(usage, config)

  @doc """
  Drops cached keys, forcing the next `fetch/2` to retrieve them again.

  Call this when KSeF rejects a `publicKeyId` you sent, which means the key was
  rotated since you cached it.

  ## Examples

      :ok = KSeF.KeyStore.refresh(config)
  """
  @spec refresh(KSeF.Config.t()) :: :ok
  def refresh(%KSeF.Config{key_store: key_store} = config), do: key_store.refresh(config)
end
