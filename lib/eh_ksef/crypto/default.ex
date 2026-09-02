defmodule EhKsef.Crypto.Default do
  @moduledoc """
  The default `EhKsef.Crypto`, implemented on OTP's `:crypto` and `:public_key`.

  No third-party cryptography is involved: these are the reference implementations
  of AES-CBC, RSAES-OAEP and SHA-256 that ship with Erlang/OTP.

  The one piece OTP does not provide is **PKCS#7 padding**. `:crypto` deliberately
  exposes raw block operations only, so padding is implemented here per
  [RFC 5652 §6.3](https://www.rfc-editor.org/rfc/rfc5652#section-6.3): append `n`
  bytes each of value `n`, where `n` is 1..16 chosen so the result is a whole number
  of blocks. A full block of padding is appended when the input already aligns —
  omitting it would make the padding ambiguous on decryption. Unpadding validates
  both the length byte and every padding byte, so a wrong key surfaces as a clean
  error rather than silently truncated plaintext.

  (`pkcs7`, the only Hex package for this, has been frozen since 2015 and no longer
  compiles on modern Elixir, so this ~15-line function is written here and covered
  by property tests rather than taken as a dependency.)
  """

  @behaviour EhKsef.Crypto

  alias EhKsef.Crypto.Encryption
  alias EhKsef.KeyStore.Certificate

  @key_bytes 32
  @iv_bytes 16
  @block_bytes 16

  # RSAES-OAEP with MGF1-SHA-256 and SHA-256, as mandated by KSeF for both the
  # symmetric key and the KSeF token.
  @oaep_options [
    rsa_padding: :rsa_pkcs1_oaep_padding,
    rsa_oaep_md: :sha256,
    rsa_mgf1_md: :sha256
  ]

  @doc """
  Generates a 256-bit key and 128-bit IV from the system CSPRNG, then seals the key
  with the certificate's RSA public key.

  Rejects a certificate that is not marked for `:symmetric_key_encryption`; using
  the KSeF-token key here would produce a payload the server cannot unwrap.

  ## Examples

      {:ok, certificate} = EhKsef.KeyStore.fetch(config, :symmetric_key_encryption)
      {:ok, encryption} = EhKsef.Crypto.Default.generate_encryption(certificate)
      byte_size(encryption.key) #=> 32
      byte_size(encryption.iv)  #=> 16
  """
  @impl true
  @spec generate_encryption(Certificate.t()) :: {:ok, Encryption.t()} | {:error, EhKsef.Error.t()}
  def generate_encryption(%Certificate{} = certificate) do
    with :ok <- ensure_usage(certificate, :symmetric_key_encryption) do
      key = :crypto.strong_rand_bytes(@key_bytes)
      iv = :crypto.strong_rand_bytes(@iv_bytes)

      with {:ok, encrypted_key} <- seal(key, certificate) do
        {:ok,
         %Encryption{
           key: key,
           iv: iv,
           encrypted_key: encrypted_key,
           public_key_id: certificate.public_key_id
         }}
      end
    end
  end

  @doc """
  Encrypts with AES-256-CBC after applying PKCS#7 padding.

  ## Examples

      iex> key = <<0::256>>
      iex> iv = <<0::128>>
      iex> {:ok, ciphertext} = EhKsef.Crypto.Default.encrypt("hello", key, iv)
      iex> byte_size(ciphertext)
      16
  """
  @impl true
  @spec encrypt(iodata(), binary(), binary()) :: {:ok, binary()} | {:error, EhKsef.Error.t()}
  def encrypt(payload, key, iv)
      when byte_size(key) == @key_bytes and byte_size(iv) == @iv_bytes do
    padded = pad(IO.iodata_to_binary(payload))
    {:ok, :crypto.crypto_one_time(:aes_256_cbc, key, iv, padded, true)}
  rescue
    error -> {:error, EhKsef.Error.new(:crypto, "AES encryption failed: #{describe(error)}")}
  end

  def encrypt(_payload, key, iv), do: {:error, bad_key_or_iv(key, iv)}

  @doc """
  Decrypts AES-256-CBC ciphertext and validates its PKCS#7 padding.

  Fails with a `:crypto` error rather than returning garbage when the ciphertext is
  not a whole number of blocks or the padding does not verify — which is what a
  wrong key looks like.

  ## Examples

      iex> key = <<0::256>>
      iex> iv = <<0::128>>
      iex> {:ok, ciphertext} = EhKsef.Crypto.Default.encrypt("hello", key, iv)
      iex> EhKsef.Crypto.Default.decrypt(ciphertext, key, iv)
      {:ok, "hello"}

      iex> {:error, error} = EhKsef.Crypto.Default.decrypt("short", <<0::256>>, <<0::128>>)
      iex> error.kind
      :crypto
  """
  @impl true
  @spec decrypt(binary(), binary(), binary()) :: {:ok, binary()} | {:error, EhKsef.Error.t()}
  def decrypt(ciphertext, key, iv)
      when byte_size(key) == @key_bytes and byte_size(iv) == @iv_bytes and
             is_binary(ciphertext) do
    cond do
      ciphertext == "" ->
        {:error, EhKsef.Error.new(:crypto, "cannot decrypt an empty ciphertext")}

      rem(byte_size(ciphertext), @block_bytes) != 0 ->
        {:error,
         EhKsef.Error.new(
           :crypto,
           "ciphertext is #{byte_size(ciphertext)} bytes, not a multiple of the " <>
             "#{@block_bytes}-byte AES block size"
         )}

      true ->
        :aes_256_cbc
        |> :crypto.crypto_one_time(key, iv, ciphertext, false)
        |> unpad()
    end
  rescue
    error -> {:error, EhKsef.Error.new(:crypto, "AES decryption failed: #{describe(error)}")}
  end

  def decrypt(_ciphertext, key, iv), do: {:error, bad_key_or_iv(key, iv)}

  @doc """
  Seals `"token|timestamp_ms"` with the certificate's RSA public key.

  Rejects a certificate not marked for `:ksef_token_encryption`.

  ## Examples

      {:ok, sealed} =
        EhKsef.Crypto.Default.encrypt_ksef_token("20260901-TK-ABC", 1_756_704_000_000, certificate)
  """
  @impl true
  @spec encrypt_ksef_token(EhKsef.Types.ksef_token(), integer(), Certificate.t()) ::
          {:ok, binary()} | {:error, EhKsef.Error.t()}
  def encrypt_ksef_token(token, timestamp_ms, %Certificate{} = certificate)
      when is_binary(token) and is_integer(timestamp_ms) do
    with :ok <- ensure_usage(certificate, :ksef_token_encryption) do
      seal("#{token}|#{timestamp_ms}", certificate)
    end
  end

  @doc """
  Returns a payload's byte size and Base64-encoded SHA-256 digest.

  ## Examples

      iex> EhKsef.Crypto.Default.file_metadata("hello")
      %{hash: "LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=", size: 5}

      iex> EhKsef.Crypto.Default.file_metadata(["he", "llo"])
      %{hash: "LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=", size: 5}
  """
  @impl true
  @spec file_metadata(iodata()) :: EhKsef.Crypto.file_metadata()
  def file_metadata(payload) do
    binary = IO.iodata_to_binary(payload)

    %{hash: :sha256 |> :crypto.hash(binary) |> Base.encode64(), size: byte_size(binary)}
  end

  @doc """
  Applies PKCS#7 padding to a whole number of 16-byte blocks.

  Exposed for testing; `encrypt/3` applies it for you. A full block is always added
  when the input already aligns, so the padding is never ambiguous.

  ## Examples

      iex> EhKsef.Crypto.Default.pad("")
      <<16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16>>

      iex> EhKsef.Crypto.Default.pad(<<1, 2, 3>>) |> byte_size()
      16

      iex> EhKsef.Crypto.Default.pad(:binary.copy(<<0>>, 16)) |> byte_size()
      32
  """
  @spec pad(binary()) :: binary()
  def pad(binary) when is_binary(binary) do
    padding = @block_bytes - rem(byte_size(binary), @block_bytes)

    binary <> :binary.copy(<<padding>>, padding)
  end

  @doc """
  Removes and validates PKCS#7 padding.

  Every padding byte is checked, not just the last one, so a wrong key is reported
  rather than yielding truncated plaintext.

  ## Examples

      iex> EhKsef.Crypto.Default.unpad(EhKsef.Crypto.Default.pad("hello"))
      {:ok, "hello"}

      iex> {:error, error} = EhKsef.Crypto.Default.unpad(:binary.copy(<<99>>, 16))
      iex> error.kind
      :crypto
  """
  @spec unpad(binary()) :: {:ok, binary()} | {:error, EhKsef.Error.t()}
  def unpad(binary) when is_binary(binary) and byte_size(binary) >= @block_bytes do
    padding = :binary.last(binary)
    size = byte_size(binary)

    if padding in 1..@block_bytes and padding <= size do
      {payload, trailer} = :erlang.split_binary(binary, size - padding)

      if trailer == :binary.copy(<<padding>>, padding) do
        {:ok, payload}
      else
        {:error, invalid_padding()}
      end
    else
      {:error, invalid_padding()}
    end
  end

  def unpad(_binary), do: {:error, invalid_padding()}

  # --- Private --------------------------------------------------------------

  @spec seal(binary(), Certificate.t()) :: {:ok, binary()} | {:error, EhKsef.Error.t()}
  defp seal(plaintext, %Certificate{public_key: public_key}) do
    {:ok, :public_key.encrypt_public(plaintext, public_key, @oaep_options)}
  rescue
    error -> {:error, EhKsef.Error.new(:crypto, "RSA-OAEP encryption failed: #{describe(error)}")}
  end

  @spec ensure_usage(Certificate.t(), Certificate.usage()) :: :ok | {:error, EhKsef.Error.t()}
  defp ensure_usage(%Certificate{} = certificate, usage) do
    if Certificate.supports?(certificate, usage) do
      :ok
    else
      {:error,
       EhKsef.Error.new(
         :crypto,
         "this Ministry of Finance certificate is published for " <>
           "#{inspect(certificate.usages)} and cannot be used for #{inspect(usage)}"
       )}
    end
  end

  @spec bad_key_or_iv(term(), term()) :: EhKsef.Error.t()
  defp bad_key_or_iv(key, iv) do
    EhKsef.Error.new(
      :crypto,
      "expected a #{@key_bytes}-byte key and a #{@iv_bytes}-byte IV, got " <>
        "#{size_of(key)} and #{size_of(iv)}"
    )
  end

  @spec size_of(term()) :: String.t()
  defp size_of(value) when is_binary(value), do: "#{byte_size(value)} bytes"
  defp size_of(value), do: inspect(value)

  @spec invalid_padding() :: EhKsef.Error.t()
  defp invalid_padding do
    EhKsef.Error.new(
      :crypto,
      "invalid PKCS#7 padding — the ciphertext is corrupt or the key is wrong"
    )
  end

  @spec describe(Exception.t()) :: String.t()
  defp describe(error), do: Exception.message(error)
end
