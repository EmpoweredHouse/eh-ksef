defmodule EhKsef.Crypto do
  @moduledoc """
  Behaviour for the cryptographic primitives KSeF requires, plus the dispatch
  functions the rest of the library calls.

  The default implementation, `EhKsef.Crypto.Default`, uses OTP's `:crypto` and
  `:public_key` directly. Those are the reference implementations of the algorithms
  involved; wrapping them in a third-party package would add risk rather than remove it.

  The behaviour exists so that deployments with different key custody — an HSM, a
  cloud KMS, a hardware token — can substitute their own without touching call sites.

  ## The algorithms, and where each is used

  | Operation | Algorithm | Used by |
  | --- | --- | --- |
  | Payload encryption | AES-256-CBC, PKCS#7 padding | Sending sessions, invoice exports |
  | Key wrapping | RSAES-OAEP, MGF1-SHA-256, SHA-256 | `encryption.encryptedSymmetricKey` |
  | KSeF token sealing | RSAES-OAEP, MGF1-SHA-256, SHA-256 | `POST /auth/ksef-token` |
  | Integrity | SHA-256, Base64 | Every `invoiceHash` / `partHash` field |

  These are fixed by the protocol, not choices this library makes. See
  [Sesja interaktywna](https://github.com/CIRFMF/ksef-api/blob/main/sesja-interaktywna.md#wymagania-wstepne)
  and [Uwierzytelnianie](https://github.com/CIRFMF/ksef-api/blob/main/uwierzytelnianie.md#22-uwierzytelnianie-tokenem-ksef).
  """

  alias EhKsef.Crypto.Encryption
  alias EhKsef.KeyStore.Certificate

  @typedoc """
  A file's size and SHA-256 digest, as KSeF wants them declared.

  Sent as `invoiceHash`/`invoiceSize` and `encryptedInvoiceHash`/`encryptedInvoiceSize`
  when submitting an invoice, and as `partHash`/`partSize` for package parts.
  """
  @type file_metadata :: %{hash: String.t(), size: non_neg_integer()}

  @doc """
  Generates a fresh AES-256 key and IV, and seals the key with a Ministry of
  Finance public key.
  """
  @callback generate_encryption(Certificate.t()) ::
              {:ok, Encryption.t()} | {:error, EhKsef.Error.t()}

  @doc """
  Encrypts with AES-256-CBC and PKCS#7 padding.
  """
  @callback encrypt(iodata(), key :: binary(), iv :: binary()) ::
              {:ok, binary()} | {:error, EhKsef.Error.t()}

  @doc """
  Decrypts AES-256-CBC ciphertext and strips its PKCS#7 padding.
  """
  @callback decrypt(binary(), key :: binary(), iv :: binary()) ::
              {:ok, binary()} | {:error, EhKsef.Error.t()}

  @doc """
  Seals `"token|timestamp_ms"` with a Ministry of Finance public key, for
  `POST /auth/ksef-token`.
  """
  @callback encrypt_ksef_token(EhKsef.Types.ksef_token(), integer(), Certificate.t()) ::
              {:ok, binary()} | {:error, EhKsef.Error.t()}

  @doc """
  Returns the size and Base64 SHA-256 digest of a payload.
  """
  @callback file_metadata(iodata()) :: file_metadata()

  @doc """
  Generates a fresh symmetric key sealed for the Ministry of Finance.

  Use a new one per sending session or export — the Ministry recommends it, and
  reusing a key across operations gains nothing.

  `certificate` must be one whose usage includes `:symmetric_key_encryption`;
  `EhKsef.KeyStore.fetch/2` selects it for you.

  ## Examples

      {:ok, certificate} = EhKsef.KeyStore.fetch(config, :symmetric_key_encryption)
      {:ok, encryption} = EhKsef.Crypto.generate_encryption(config, certificate)

      # Only these three fields go to KSeF; `encryption.key` stays local.
      EhKsef.Crypto.Encryption.to_params(encryption)
  """
  @spec generate_encryption(EhKsef.Config.t(), Certificate.t()) ::
          {:ok, Encryption.t()} | {:error, EhKsef.Error.t()}
  def generate_encryption(%EhKsef.Config{crypto: crypto}, %Certificate{} = certificate),
    do: crypto.generate_encryption(certificate)

  @doc """
  Generates an encryption using the Ministry of Finance key fetched from the
  configured `EhKsef.KeyStore`.

  Most of the time you do not need this: `EhKsef.Sessions.open_online/3`,
  `EhKsef.Sessions.open_batch/5` and `EhKsef.Invoices.export/4` all generate one for
  you. Reach for it when you need the key *before* opening the session — batch
  sending does, because every part is encrypted before the package is declared.

  ## Examples

      {:ok, encryption} = EhKsef.Crypto.generate_encryption(config)
      {:ok, parts} = EhKsef.Sessions.prepare_package(config, archive, encryption)
      {:ok, sending} = EhKsef.Sessions.open_batch(config, session, archive, parts,
                         encryption: encryption)
  """
  @spec generate_encryption(EhKsef.Config.t()) ::
          {:ok, Encryption.t()} | {:error, EhKsef.Error.t()}
  def generate_encryption(%EhKsef.Config{} = config) do
    with {:ok, certificate} <- EhKsef.KeyStore.fetch(config, :symmetric_key_encryption) do
      generate_encryption(config, certificate)
    end
  end

  @doc """
  Encrypts a payload with the key and IV from a `EhKsef.Crypto.Encryption`.

  ## Examples

      {:ok, ciphertext} = EhKsef.Crypto.encrypt(config, invoice_xml, encryption)
  """
  @spec encrypt(EhKsef.Config.t(), iodata(), Encryption.t()) ::
          {:ok, binary()} | {:error, EhKsef.Error.t()}
  def encrypt(%EhKsef.Config{crypto: crypto}, payload, %Encryption{key: key, iv: iv}),
    do: crypto.encrypt(payload, key, iv)

  @doc """
  Decrypts a payload encrypted with the key and IV from a `EhKsef.Crypto.Encryption`.

  Used on the parts of an invoice export package, each of which is separately
  encrypted with the key supplied when the export was requested.

  ## Examples

      {:ok, zip_part} = EhKsef.Crypto.decrypt(config, encrypted_part, encryption)
  """
  @spec decrypt(EhKsef.Config.t(), binary(), Encryption.t()) ::
          {:ok, binary()} | {:error, EhKsef.Error.t()}
  def decrypt(%EhKsef.Config{crypto: crypto}, ciphertext, %Encryption{key: key, iv: iv}),
    do: crypto.decrypt(ciphertext, key, iv)

  @doc """
  Seals a KSeF token for `POST /auth/ksef-token`.

  KSeF requires the token and the challenge's timestamp sealed together as
  `"\#{token}|\#{timestamp_ms}"`. The timestamp is milliseconds since the Unix
  epoch, taken from the `timestampMs` field of the challenge response, and acts as
  a nonce so a captured ciphertext cannot be replayed into a later session.

  `certificate` must have usage `:ksef_token_encryption` — the symmetric-key
  certificate is a *different* key and will be rejected.

  ## Examples

      {:ok, challenge} = EhKsef.Auth.challenge(config)
      {:ok, certificate} = EhKsef.KeyStore.fetch(config, :ksef_token_encryption)
      {:ok, sealed} = EhKsef.Crypto.encrypt_ksef_token(config, token, challenge.timestamp_ms, certificate)
  """
  @spec encrypt_ksef_token(
          EhKsef.Config.t(),
          EhKsef.Types.ksef_token(),
          integer(),
          Certificate.t()
        ) :: {:ok, binary()} | {:error, EhKsef.Error.t()}
  def encrypt_ksef_token(
        %EhKsef.Config{crypto: crypto},
        token,
        timestamp_ms,
        %Certificate{} = cert
      ),
      do: crypto.encrypt_ksef_token(token, timestamp_ms, cert)

  @doc """
  Returns a payload's size in bytes and its Base64-encoded SHA-256 digest.

  KSeF requires both the plaintext and the ciphertext measured when submitting an
  invoice, and verifies them server-side.

  ## Examples

      iex> config = EhKsef.Config.new(environment: :test)
      iex> EhKsef.Crypto.file_metadata(config, "hello")
      %{hash: "LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=", size: 5}
  """
  @spec file_metadata(EhKsef.Config.t(), iodata()) :: file_metadata()
  def file_metadata(%EhKsef.Config{crypto: crypto}, payload), do: crypto.file_metadata(payload)
end
