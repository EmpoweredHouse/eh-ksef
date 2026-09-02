defmodule EhKsef.X509.DER do
  @moduledoc false

  # A minimal DER encoder, sufficient to build a PKCS#10 certificate request by
  # hand. Internal plumbing for `EhKsef.Certificates.CSR`, deliberately hidden: it
  # is not a general ASN.1 library and callers should not build against it.
  #
  # ## Why this exists
  #
  # OTP's `:public_key` cannot encode an X.500 attribute whose OID it does not know.
  # Its ASN.1 module (`PKIX1Explicit-2009`) resolves attribute value types through a
  # closed information object set, so anything outside that table fails with an
  # `:asn1` case-clause error — whatever shape the value is given in.
  #
  # KSeF certificate enrolment needs exactly such attributes. A company-seal request
  # must carry `organizationIdentifier` (OID 2.5.4.97), and enrolment data may include
  # `uniqueIdentifier` (2.5.4.45). Neither is in OTP's table, so `X509.CSR.new/2`
  # cannot produce the request KSeF requires, and the subject must be encoded directly.
  #
  # The certificate data returned by `GET /certificates/enrollments/data` must appear
  # in the CSR **unchanged** — KSeF rejects a request whose DN differs from what it
  # issued — which makes this the difference between working enrolment and none.
  #
  # ## Scope
  #
  # Only what PKCS#10 needs: definite-length primitives and constructors. No BER, no
  # indefinite lengths, no decoding. Anything OTP *can* encode should go through OTP.

  @typedoc """
  Which ASN.1 string type to encode a directory-string value as.

  `:printable_string` for country codes, per X.520; `:utf8_string` for everything
  else, which is what modern CAs emit.
  """
  @type string_type :: :utf8_string | :printable_string | :ia5_string

  @tags %{utf8_string: 0x0C, printable_string: 0x13, ia5_string: 0x16}

  @doc """
  Encodes a definite-length TLV from a tag byte and pre-encoded contents.

  ## Examples

      iex> EhKsef.X509.DER.encode(0x04, <<1, 2, 3>>)
      <<0x04, 3, 1, 2, 3>>
  """
  @spec encode(byte(), binary()) :: binary()
  def encode(tag, contents) when is_integer(tag) and is_binary(contents),
    do: <<tag>> <> encoded_length(byte_size(contents)) <> contents

  @doc """
  Encodes a `SEQUENCE` from already-encoded members.

  ## Examples

      iex> EhKsef.X509.DER.sequence([EhKsef.X509.DER.integer(1), EhKsef.X509.DER.integer(2)])
      <<0x30, 6, 2, 1, 1, 2, 1, 2>>
  """
  @spec sequence([binary()]) :: binary()
  def sequence(members) when is_list(members),
    do: encode(0x30, IO.iodata_to_binary(members))

  @doc """
  Encodes a `SET` from already-encoded members.

  DER requires the members of a `SET OF` to be sorted by their encoding, and this
  sorts them for you. It matters: an unsorted `SET` is not valid DER, and a strict
  parser will reject the whole request.

  ## Examples

      iex> EhKsef.X509.DER.set([EhKsef.X509.DER.integer(2), EhKsef.X509.DER.integer(1)])
      <<0x31, 6, 2, 1, 1, 2, 1, 2>>
  """
  @spec set([binary()]) :: binary()
  def set(members) when is_list(members),
    do: encode(0x31, members |> Enum.sort() |> IO.iodata_to_binary())

  @doc """
  Encodes a non-negative `INTEGER`.

  A leading zero byte is prepended when the high bit of the first byte would
  otherwise be set, since DER integers are two's-complement and would read as
  negative without it.

  ## Examples

      iex> EhKsef.X509.DER.integer(0)
      <<0x02, 1, 0>>

      iex> EhKsef.X509.DER.integer(255)
      <<0x02, 2, 0, 255>>
  """
  @spec integer(non_neg_integer()) :: binary()
  def integer(0), do: encode(0x02, <<0>>)

  def integer(value) when is_integer(value) and value > 0 do
    bytes = :binary.encode_unsigned(value)

    contents =
      case bytes do
        <<first, _rest::binary>> when first >= 0x80 -> <<0>> <> bytes
        _positive -> bytes
      end

    encode(0x02, contents)
  end

  @doc """
  Encodes an `OBJECT IDENTIFIER` from its arc tuple.

  The first two arcs are packed into one byte as `40 * first + second`; the rest use
  base-128 with a continuation bit.

  ## Examples

      iex> EhKsef.X509.DER.oid({2, 5, 4, 3})
      <<0x06, 3, 85, 4, 3>>

      iex> EhKsef.X509.DER.oid({2, 5, 4, 97})
      <<0x06, 3, 85, 4, 97>>

      iex> EhKsef.X509.DER.oid({1, 2, 840, 113549, 1, 1, 11})
      <<0x06, 9, 42, 134, 72, 134, 247, 13, 1, 1, 11>>
  """
  @spec oid(tuple()) :: binary()
  def oid(arcs) when is_tuple(arcs) do
    [first, second | rest] = Tuple.to_list(arcs)

    contents =
      [40 * first + second | rest]
      |> Enum.map(&base128/1)
      |> IO.iodata_to_binary()

    encode(0x06, contents)
  end

  @doc """
  Encodes a text value as the given ASN.1 string type.

  ## Examples

      iex> EhKsef.X509.DER.string("PL", :printable_string)
      <<0x13, 2, ?P, ?L>>

      iex> EhKsef.X509.DER.string("Zażółć", :utf8_string) |> binary_part(0, 2)
      <<0x0C, 10>>
  """
  @spec string(String.t(), string_type()) :: binary()
  def string(value, type) when is_binary(value),
    do: encode(Map.fetch!(@tags, type), value)

  @doc """
  Encodes a `NULL`.

  ## Examples

      iex> EhKsef.X509.DER.null()
      <<0x05, 0>>
  """
  @spec null() :: binary()
  def null, do: <<0x05, 0>>

  @doc """
  Encodes a `BIT STRING` with no unused trailing bits.

  ## Examples

      iex> EhKsef.X509.DER.bit_string(<<0xAB>>)
      <<0x03, 2, 0, 0xAB>>
  """
  @spec bit_string(binary()) :: binary()
  def bit_string(contents) when is_binary(contents),
    do: encode(0x03, <<0>> <> contents)

  @doc """
  Wraps pre-encoded contents in a constructed context-specific tag.

  Used for the implicitly tagged `attributes [0]` field of a
  `CertificationRequestInfo`. Note that with IMPLICIT tagging the context tag
  *replaces* the underlying type's tag, so an empty `SET OF` is `A0 00` — pass
  empty contents rather than an encoded `SET`.

  ## Examples

      iex> EhKsef.X509.DER.context(0, <<>>)
      <<0xA0, 0>>

      iex> EhKsef.X509.DER.context(0, EhKsef.X509.DER.integer(1))
      <<0xA0, 3, 2, 1, 1>>
  """
  @spec context(0..30, binary()) :: binary()
  def context(number, contents) when number in 0..30,
    do: encode(0xA0 + number, contents)

  @doc """
  Passes an already-encoded DER blob through unchanged.

  Present so callers can compose blobs produced elsewhere — a
  `SubjectPublicKeyInfo` from `X509.PublicKey.to_der/2`, say — without a special
  case at every call site.

  ## Examples

      iex> EhKsef.X509.DER.raw(<<0x05, 0>>)
      <<0x05, 0>>
  """
  @spec raw(binary()) :: binary()
  def raw(der) when is_binary(der), do: der

  # --- Private --------------------------------------------------------------

  # DER length: short form below 128, otherwise 0x80 + byte count, then the bytes.
  @spec encoded_length(non_neg_integer()) :: binary()
  defp encoded_length(size) when size < 0x80, do: <<size>>

  defp encoded_length(size) do
    bytes = :binary.encode_unsigned(size)

    <<0x80 + byte_size(bytes)>> <> bytes
  end

  # Base-128 with the high bit set on every byte but the last.
  @spec base128(non_neg_integer()) :: binary()
  defp base128(value) when value < 0x80, do: <<value>>

  defp base128(value) do
    value
    |> base128_digits([])
    |> IO.iodata_to_binary()
  end

  @spec base128_digits(non_neg_integer(), [byte()]) :: [byte()]
  defp base128_digits(0, acc), do: acc

  defp base128_digits(value, []),
    do: base128_digits(div(value, 0x80), [rem(value, 0x80)])

  defp base128_digits(value, acc),
    do: base128_digits(div(value, 0x80), [0x80 + rem(value, 0x80) | acc])
end
