defmodule EhKsef.Crypto.Signature do
  @moduledoc """
  Raw signature primitives shared by the two places KSeF asks for one: the XAdES
  document that authenticates a session, and the KOD II QR link that proves who
  issued an offline invoice.

  Both accept the same algorithms and both want ECDSA in the same non-obvious
  encoding, so the logic lives here rather than being written twice.

  ## ECDSA encoding

  OTP's `:public_key.sign/3` returns an ASN.1 DER `SEQUENCE(r, s)`, whose length
  varies with the values. Both XMLDSig 1.1 and the KSeF QR specification want
  **IEEE P1363** instead: `r || s`, each zero-padded to the curve's field width,
  so the halves split at a fixed offset. `sign/4` returns that form.

  ## Algorithms

  | Algorithm | What it produces |
  | --- | --- |
  | `:ecdsa` | P1363 `r ‖ s`, padded to the curve width (P-256, P-384, P-521) |
  | `:rsa_pss` | RSASSA-PSS, MGF1 with the same digest, salt length matching the digest |
  | `:rsa` | RSASSA-PKCS1-v1_5 |

  ## Reference

    * [Podpis XAdES](https://github.com/CIRFMF/ksef-api/blob/main/auth/podpis-xades.md)
    * [Kody QR](https://github.com/CIRFMF/ksef-api/blob/main/kody-qr.md)
  """

  @typedoc "Signature algorithm."
  @type algorithm :: :ecdsa | :rsa_pss | :rsa

  # secp256r1, secp384r1, secp521r1 → bytes per component.
  @curve_field_bytes %{
    {1, 2, 840, 10_045, 3, 1, 7} => 32,
    {1, 3, 132, 0, 34} => 48,
    {1, 3, 132, 0, 35} => 66
  }

  @doc """
  Signs `data` and returns the signature in the encoding KSeF expects.

  For `:ecdsa` that is IEEE P1363, not DER — see the module documentation.

  ## Examples

      iex> key = X509.PrivateKey.new_ec(:secp256r1)
      iex> {:ok, signature} = EhKsef.Crypto.Signature.sign("payload", key, :sha256, :ecdsa)
      iex> byte_size(signature)
      64

      iex> key = X509.PrivateKey.new_rsa(2048)
      iex> {:ok, signature} = EhKsef.Crypto.Signature.sign("payload", key, :sha256, :rsa_pss)
      iex> byte_size(signature)
      256
  """
  @spec sign(binary(), term(), atom(), algorithm()) ::
          {:ok, binary()} | {:error, EhKsef.Error.t()}
  def sign(data, key, digest, :ecdsa) do
    with {:ok, width} <- field_width(key) do
      der = :public_key.sign(data, digest, key)
      {:"ECDSA-Sig-Value", r, s} = :public_key.der_decode(:"ECDSA-Sig-Value", der)

      {:ok, pad_component(r, width) <> pad_component(s, width)}
    end
  rescue
    error -> {:error, EhKsef.Error.new(:signing, "ECDSA signing failed: #{message(error)}")}
  end

  def sign(data, key, digest, algorithm) do
    {:ok, :public_key.sign(data, digest, key, sign_opts(algorithm, digest))}
  rescue
    error -> {:error, EhKsef.Error.new(:signing, "RSA signing failed: #{message(error)}")}
  end

  @doc """
  Verifies a signature produced by `sign/4`, converting P1363 back to DER for ECDSA.

  ## Examples

      iex> key = X509.PrivateKey.new_ec(:secp256r1)
      iex> public = X509.PublicKey.derive(key)
      iex> {:ok, signature} = EhKsef.Crypto.Signature.sign("payload", key, :sha256, :ecdsa)
      iex> EhKsef.Crypto.Signature.verify("payload", signature, public, :sha256, :ecdsa)
      true
  """
  @spec verify(binary(), binary(), term(), atom(), algorithm()) :: boolean()
  def verify(data, signature, public_key, digest, :ecdsa) do
    half = div(byte_size(signature), 2)
    <<r::binary-size(^half), s::binary-size(^half)>> = signature

    der =
      :public_key.der_encode(
        :"ECDSA-Sig-Value",
        {:"ECDSA-Sig-Value", :binary.decode_unsigned(r), :binary.decode_unsigned(s)}
      )

    :public_key.verify(data, digest, der, public_key)
  rescue
    _error -> false
  end

  def verify(data, signature, public_key, digest, algorithm) do
    :public_key.verify(data, digest, signature, public_key, sign_opts(algorithm, digest))
  rescue
    _error -> false
  end

  @doc """
  Returns the algorithm matching a private key, defaulting RSA to PSS.

  KSeF accepts PKCS#1 v1.5 as well, but PSS is the stronger scheme and the one
  its own examples use.

  ## Examples

      iex> EhKsef.Crypto.Signature.algorithm_for(X509.PrivateKey.new_ec(:secp256r1))
      :ecdsa
  """
  @spec algorithm_for(term()) :: :ecdsa | :rsa_pss
  def algorithm_for(key) when elem(key, 0) == :ECPrivateKey, do: :ecdsa
  def algorithm_for(_key), do: :rsa_pss

  @spec sign_opts(algorithm(), atom()) :: keyword()
  defp sign_opts(:rsa_pss, digest),
    do: [rsa_padding: :rsa_pkcs1_pss_padding, rsa_pss_saltlen: -1, rsa_mgf1_md: digest]

  defp sign_opts(_algorithm, _digest), do: []

  @spec pad_component(integer(), pos_integer()) :: binary()
  defp pad_component(value, width) do
    bytes = :binary.encode_unsigned(value)
    padding = width - byte_size(bytes)

    if padding > 0, do: :binary.copy(<<0>>, padding) <> bytes, else: bytes
  end

  @spec field_width(term()) :: {:ok, pos_integer()} | {:error, EhKsef.Error.t()}
  defp field_width({:ECPrivateKey, _version, _key, {:namedCurve, oid}, _point, _attrs}),
    do: lookup_field_width(oid)

  defp field_width({:ECPrivateKey, _version, _key, {:namedCurve, oid}, _point}),
    do: lookup_field_width(oid)

  defp field_width(_key),
    do:
      {:error, EhKsef.Error.new(:signing, "ECDSA requires an EC private key with a named curve")}

  @spec lookup_field_width(tuple()) :: {:ok, pos_integer()} | {:error, EhKsef.Error.t()}
  defp lookup_field_width(oid) do
    case Map.fetch(@curve_field_bytes, oid) do
      {:ok, width} ->
        {:ok, width}

      :error ->
        {:error,
         EhKsef.Error.new(
           :signing,
           "unsupported EC curve #{inspect(oid)}; KSeF accepts P-256, P-384 and P-521"
         )}
    end
  end

  @spec message(Exception.t()) :: String.t()
  defp message(error), do: Exception.message(error)
end
