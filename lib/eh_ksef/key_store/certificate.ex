defmodule EhKsef.KeyStore.Certificate do
  @moduledoc """
  One Ministry of Finance public-key certificate, as published by
  `GET /security/public-key-certificates`.

  KSeF publishes X.509 certificates issued by a qualified CA (subject
  `CN = Ministerstwo Finansów`) whose public keys clients use for encryption. Each
  certificate declares what it may be used for, and the two usages are **not
  interchangeable**:

  | Usage | Used for |
  | --- | --- |
  | `:symmetric_key_encryption` | Wrapping the AES key for sending sessions and invoice exports |
  | `:ksef_token_encryption` | Encrypting `token\\|timestamp` for `POST /auth/ksef-token` |

  ## Rotation

  Two distinct events change what this endpoint returns, and they need different
  responses:

    * **Re-certification** — a new certificate for the *same* key pair.
      `public_key_id` is unchanged, so anything you encrypted is still valid.
    * **Key rotation** — a new key pair, and therefore a new `public_key_id`.
      Payloads sealed with the old key must be re-sealed.

  Because `public_key_id` identifies the *key* rather than the certificate, it is
  the right thing to send back to KSeF and to key a cache on.
  `EhKsef.KeyStore.API` refreshes automatically when a key is rejected.

  See [Klucze publiczne do szyfrowania](https://github.com/CIRFMF/ksef-api/blob/main/bezpieczenstwo/klucze-publiczne-do-szyfrowania.md).
  """

  @typedoc "What a Ministry of Finance key may be used for."
  @type usage :: :ksef_token_encryption | :symmetric_key_encryption

  @typedoc """
  A published Ministry of Finance certificate.

    * `:public_key_id` — Base64 SHA-256 of the DER `SubjectPublicKeyInfo`. Identifies
      the key pair, survives re-certification, and is what you send back to KSeF.
    * `:certificate_id` — Base64 SHA-256 of the whole certificate DER. Changes on
      re-certification.
    * `:public_key` — the decoded RSA public key, ready for `:public_key.encrypt_public/3`.
  """
  @type t :: %__MODULE__{
          certificate_der: binary(),
          certificate_id: String.t(),
          public_key_id: EhKsef.Types.public_key_id(),
          public_key: :public_key.public_key(),
          valid_from: DateTime.t(),
          valid_to: DateTime.t(),
          usages: [usage()]
        }

  @enforce_keys [:certificate_der, :public_key_id, :public_key, :valid_from, :valid_to, :usages]
  defstruct [
    :certificate_der,
    :certificate_id,
    :public_key_id,
    :public_key,
    :valid_from,
    :valid_to,
    :usages
  ]

  @usages %{
    "KsefTokenEncryption" => :ksef_token_encryption,
    "SymmetricKeyEncryption" => :symmetric_key_encryption
  }

  @doc """
  Decodes one entry of the `GET /security/public-key-certificates` response.

  The `certificate` field is Base64-encoded DER without PEM armour. This decodes it,
  extracts the RSA public key, and derives `public_key_id` locally rather than
  trusting the response — a mismatch would mean the certificate and its advertised
  key identifier disagree, which is worth failing on.

  Returns `{:error, %EhKsef.Error{kind: :crypto}}` if the certificate cannot be parsed
  or its declared `publicKeyId` does not match the key it actually contains.

  ## Examples

      {:ok, certificate} = EhKsef.KeyStore.Certificate.from_api(%{
        "certificate" => base64_der,
        "certificateId" => "1ehGlGObVNNm4OE6nIF879NoCIAYbwP0AZQDPJ4+tSQ=",
        "publicKeyId" => "bCLIk+crwFEhRWdsWVy/MqwpR/8KiEmr+2cFZf1bPv0=",
        "validFrom" => "2025-09-29T06:03:19+00:00",
        "validTo" => "2027-09-29T06:03:18+00:00",
        "usage" => ["SymmetricKeyEncryption"]
      })
  """
  @spec from_api(map()) :: {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_api(%{} = entry) do
    with {:ok, der} <- decode_base64(entry["certificate"], "certificate"),
         {:ok, public_key} <- extract_public_key(der),
         {:ok, valid_from} <- parse_datetime(entry["validFrom"], "validFrom"),
         {:ok, valid_to} <- parse_datetime(entry["validTo"], "validTo"),
         {:ok, public_key_id} <- resolve_public_key_id(entry["publicKeyId"], public_key) do
      {:ok,
       %__MODULE__{
         certificate_der: der,
         certificate_id: entry["certificateId"],
         public_key_id: public_key_id,
         public_key: public_key,
         valid_from: valid_from,
         valid_to: valid_to,
         usages: parse_usages(entry["usage"])
       }}
    end
  end

  @doc """
  Whether this certificate may be used for `usage`.

  ## Examples

      iex> certificate = %EhKsef.KeyStore.Certificate{
      ...>   certificate_der: "", public_key_id: "k", public_key: nil,
      ...>   valid_from: ~U[2025-01-01 00:00:00Z], valid_to: ~U[2027-01-01 00:00:00Z],
      ...>   usages: [:symmetric_key_encryption]
      ...> }
      iex> EhKsef.KeyStore.Certificate.supports?(certificate, :symmetric_key_encryption)
      true
      iex> EhKsef.KeyStore.Certificate.supports?(certificate, :ksef_token_encryption)
      false
  """
  @spec supports?(t(), usage()) :: boolean()
  def supports?(%__MODULE__{usages: usages}, usage), do: usage in usages

  @doc """
  Whether the certificate is within its validity window at `now`.

  ## Examples

      iex> certificate = %EhKsef.KeyStore.Certificate{
      ...>   certificate_der: "", public_key_id: "k", public_key: nil,
      ...>   valid_from: ~U[2025-01-01 00:00:00Z], valid_to: ~U[2027-01-01 00:00:00Z],
      ...>   usages: []
      ...> }
      iex> EhKsef.KeyStore.Certificate.valid_at?(certificate, ~U[2026-01-01 00:00:00Z])
      true
      iex> EhKsef.KeyStore.Certificate.valid_at?(certificate, ~U[2028-01-01 00:00:00Z])
      false
  """
  @spec valid_at?(t(), DateTime.t()) :: boolean()
  def valid_at?(%__MODULE__{} = certificate, now \\ DateTime.utc_now()) do
    DateTime.compare(now, certificate.valid_from) != :lt and
      DateTime.compare(now, certificate.valid_to) != :gt
  end

  @doc """
  Computes the KSeF `publicKeyId` for a public key: Base64 of the SHA-256 digest
  of its DER `SubjectPublicKeyInfo`.

  ## Examples

      iex> key = X509.PrivateKey.new_rsa(2048) |> X509.PublicKey.derive()
      iex> id = EhKsef.KeyStore.Certificate.public_key_id(key)
      iex> byte_size(Base.decode64!(id))
      32
  """
  @spec public_key_id(:public_key.public_key()) :: EhKsef.Types.public_key_id()
  def public_key_id(public_key) do
    public_key
    |> X509.PublicKey.to_der(wrap: true)
    |> then(&:crypto.hash(:sha256, &1))
    |> Base.encode64()
  end

  # --- Decoding helpers -----------------------------------------------------

  @spec decode_base64(term(), String.t()) :: {:ok, binary()} | {:error, EhKsef.Error.t()}
  defp decode_base64(value, field) when is_binary(value) do
    case Base.decode64(value) do
      {:ok, decoded} -> {:ok, decoded}
      :error -> {:error, EhKsef.Error.new(:crypto, "#{field} is not valid Base64")}
    end
  end

  defp decode_base64(_value, field),
    do: {:error, EhKsef.Error.new(:crypto, "#{field} is missing from the response")}

  @spec extract_public_key(binary()) ::
          {:ok, :public_key.public_key()} | {:error, EhKsef.Error.t()}
  defp extract_public_key(der) do
    {:ok, der |> X509.Certificate.from_der!() |> X509.Certificate.public_key()}
  rescue
    _error -> {:error, EhKsef.Error.new(:crypto, "could not decode the X.509 certificate")}
  end

  # The response is authoritative, but a mismatch means the certificate and its
  # advertised key id disagree — worth refusing rather than silently trusting one.
  @spec resolve_public_key_id(term(), :public_key.public_key()) ::
          {:ok, EhKsef.Types.public_key_id()} | {:error, EhKsef.Error.t()}
  defp resolve_public_key_id(nil, public_key), do: {:ok, public_key_id(public_key)}

  defp resolve_public_key_id(declared, public_key) when is_binary(declared) do
    case public_key_id(public_key) do
      ^declared ->
        {:ok, declared}

      computed ->
        {:error,
         EhKsef.Error.new(
           :crypto,
           "publicKeyId mismatch: the response declares #{declared} but the " <>
             "certificate contains a key whose id is #{computed}"
         )}
    end
  end

  @spec parse_datetime(term(), String.t()) :: {:ok, DateTime.t()} | {:error, EhKsef.Error.t()}
  defp parse_datetime(value, field) when is_binary(value) do
    case DateTime.from_iso8601(value) do
      {:ok, datetime, _offset} ->
        {:ok, datetime}

      {:error, _reason} ->
        {:error, EhKsef.Error.new(:crypto, "#{field} is not a valid timestamp")}
    end
  end

  defp parse_datetime(_value, field),
    do: {:error, EhKsef.Error.new(:crypto, "#{field} is missing from the response")}

  @spec parse_usages(term()) :: [usage()]
  defp parse_usages(usages) when is_list(usages) do
    usages
    |> Enum.map(&Map.get(@usages, &1))
    |> Enum.reject(&is_nil/1)
  end

  defp parse_usages(_usages), do: []
end
