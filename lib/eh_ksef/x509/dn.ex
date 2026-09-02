defmodule EhKsef.X509.DN do
  @moduledoc """
  X.500 Distinguished Name formatting, in the string form XML signatures require.

  XML-DSig's `ds:X509IssuerName` must hold an [RFC 4514](https://www.rfc-editor.org/rfc/rfc4514)
  string: attributes most-specific-first, joined by commas, with reserved characters
  escaped. That is *not* what `X509.RDNSequence.to_string/1` produces — it emits the
  OpenSSL slash form, `/C=PL/O=Acme/CN=Jan`, in the opposite order — so this module
  provides the conversion.

  Getting the order or the escaping wrong yields a signature a verifier will reject
  while reporting only "invalid signature", so it is worth being exact here.

  ## Example

      iex> certificate = X509.Certificate.self_signed(
      ...>   X509.PrivateKey.new_ec(:secp256r1),
      ...>   "/C=PL/O=Acme sp. z o.o./CN=Jan Kowalski"
      ...> )
      iex> certificate |> X509.Certificate.issuer() |> EhKsef.X509.DN.to_rfc4514()
      "CN=Jan Kowalski,O=Acme sp. z o.o.,C=PL"
  """

  # UTF8String, PrintableString, T61String, IA5String, BMPString.
  @der_string_tags [0x0C, 0x13, 0x14, 0x16, 0x1E]

  # Short names defined by RFC 4514 §3, plus the extras KSeF certificates use.
  # Anything not listed is rendered as a dotted OID, which RFC 4514 permits.
  @short_names %{
    {2, 5, 4, 3} => "CN",
    {2, 5, 4, 4} => "SN",
    {2, 5, 4, 5} => "SERIALNUMBER",
    {2, 5, 4, 6} => "C",
    {2, 5, 4, 7} => "L",
    {2, 5, 4, 8} => "ST",
    {2, 5, 4, 9} => "STREET",
    {2, 5, 4, 10} => "O",
    {2, 5, 4, 11} => "OU",
    {2, 5, 4, 12} => "T",
    {2, 5, 4, 42} => "GN",
    {2, 5, 4, 45} => "x500UniqueIdentifier",
    {2, 5, 4, 97} => "organizationIdentifier",
    {0, 9, 2342, 19_200_300, 100, 1, 1} => "UID",
    {0, 9, 2342, 19_200_300, 100, 1, 25} => "DC",
    {1, 2, 840, 113_549, 1, 9, 1} => "emailAddress"
  }

  @doc """
  Renders an `:rdnSequence` as an RFC 4514 string.

  RDNs are emitted in reverse of their DER order, so the most specific attribute
  (usually `CN`) comes first. A multi-valued RDN is joined with `+`. Values are
  escaped per RFC 4514 §2.4.

  Accepts the `{:rdnSequence, rdns}` tuple returned by `X509.Certificate.issuer/1`
  and `X509.Certificate.subject/1`.

  ## Examples

      iex> rdn = X509.RDNSequence.new("/C=PL/O=Acme/CN=Jan")
      iex> EhKsef.X509.DN.to_rfc4514(rdn)
      "CN=Jan,O=Acme,C=PL"

      iex> EhKsef.X509.DN.to_rfc4514({:rdnSequence, []})
      ""
  """
  @spec to_rfc4514(:public_key.issuer_name() | {:rdnSequence, list()}) :: String.t()
  def to_rfc4514({:rdnSequence, rdns}) when is_list(rdns) do
    rdns
    |> Enum.reverse()
    |> Enum.map(&format_rdn/1)
    |> Enum.reject(&(&1 == ""))
    |> Enum.join(",")
  end

  @doc """
  Returns the short name for an attribute OID, or its dotted decimal form.

  ## Examples

      iex> EhKsef.X509.DN.attribute_name({2, 5, 4, 3})
      "CN"

      iex> EhKsef.X509.DN.attribute_name({2, 5, 4, 97})
      "organizationIdentifier"

      iex> EhKsef.X509.DN.attribute_name({1, 2, 3, 4})
      "1.2.3.4"
  """
  @spec attribute_name(tuple()) :: String.t()
  def attribute_name(oid) when is_tuple(oid) do
    Map.get_lazy(@short_names, oid, fn ->
      oid |> Tuple.to_list() |> Enum.join(".")
    end)
  end

  @doc """
  Decodes an X.500 attribute value into a string.

  Attribute values reach us in several shapes depending on how the certificate was
  encoded and which ASN.1 profile decoded it: tagged tuples such as
  `{:utf8String, binary}`, bare charlists, bare binaries, and — for OIDs that OTP's
  ASN.1 module does not know — raw DER that has not been decoded at all.

  Returns `nil` when the value cannot be interpreted as text.

  ## Examples

      iex> EhKsef.X509.DN.decode_value({:utf8String, "Jan Kowalski"})
      "Jan Kowalski"

      iex> EhKsef.X509.DN.decode_value({:printableString, ~c"PL"})
      "PL"

      iex> EhKsef.X509.DN.decode_value({:asn1_OPENTYPE, <<0x0C, 7>> <> "UID-123"})
      "UID-123"

      iex> EhKsef.X509.DN.decode_value(<<0x0C, 3>> <> "PL1")
      "PL1"

  A value that merely starts with a matching byte is left alone, because the
  declared length does not account for the rest:

      iex> EhKsef.X509.DN.decode_value(<<0x0C, 99, 1, 2>>)
      <<0x0C, 99, 1, 2>>
  """
  @spec decode_value(term()) :: String.t() | nil
  # OTP wraps the value of an attribute whose OID it does not know in
  # `{:asn1_OPENTYPE, der}` and leaves the DER undecoded. This is how
  # `organizationIdentifier` and `uniqueIdentifier` arrive.
  def decode_value({:asn1_OPENTYPE, der}) do
    binary = IO.iodata_to_binary(der)

    decode_der_string(binary) || binary
  end

  def decode_value({_type, value}) when is_binary(value), do: value
  def decode_value({_type, value}) when is_list(value), do: List.to_string(value)

  def decode_value(value) when is_list(value) or is_binary(value) do
    binary = IO.iodata_to_binary(value)

    decode_der_string(binary) || binary
  end

  def decode_value(_value), do: nil

  # --- Private --------------------------------------------------------------

  @spec format_rdn(list()) :: String.t()
  defp format_rdn(attributes) when is_list(attributes) do
    attributes
    |> Enum.map(&format_attribute/1)
    |> Enum.reject(&is_nil/1)
    |> Enum.join("+")
  end

  defp format_rdn(attribute), do: format_rdn([attribute])

  # Attributes arrive under two record names depending on which ASN.1 profile
  # produced them: `:AttributeTypeAndValue` from a decoded certificate, and
  # `:SingleAttribute` from `X509.RDNSequence.new/1`.
  @spec format_attribute(term()) :: String.t() | nil
  defp format_attribute({record, oid, value})
       when record in [:AttributeTypeAndValue, :SingleAttribute] and is_tuple(oid) do
    case decode_value(value) do
      nil -> nil
      decoded -> "#{attribute_name(oid)}=#{escape(decoded)}"
    end
  end

  defp format_attribute(_attribute), do: nil

  # RFC 4514 §2.4: escape a leading `#` or space, a trailing space, the NUL byte,
  # and any of `"`, `+`, `,`, `;`, `<`, `>`, `\` wherever they appear.
  @spec escape(String.t()) :: String.t()
  defp escape(value) do
    value
    |> String.replace(~r/([\\",+;<>])/, "\\\\\\1")
    |> String.replace(<<0>>, "\\00")
    |> escape_leading()
    |> escape_trailing()
  end

  @spec escape_leading(String.t()) :: String.t()
  defp escape_leading("#" <> rest), do: "\\#" <> rest
  defp escape_leading(" " <> rest), do: "\\ " <> rest
  defp escape_leading(value), do: value

  @spec escape_trailing(String.t()) :: String.t()
  defp escape_trailing(value) do
    if String.ends_with?(value, " ") and value != " " do
      String.slice(value, 0..-2//1) <> "\\ "
    else
      value
    end
  end

  # Values for OIDs OTP's ASN.1 module does not know arrive undecoded, as the raw
  # DER of the string: a tag byte, a length, then the contents. Requiring the
  # declared length to account for *exactly* the remaining bytes keeps this from
  # mangling an ordinary value that happens to begin with a matching byte.
  @spec decode_der_string(binary()) :: String.t() | nil
  defp decode_der_string(<<tag, length, contents::binary>>)
       when tag in @der_string_tags and length < 0x80 and byte_size(contents) == length,
       do: contents

  defp decode_der_string(<<tag, 0x81, length, contents::binary>>)
       when tag in @der_string_tags and byte_size(contents) == length,
       do: contents

  defp decode_der_string(_binary), do: nil
end
