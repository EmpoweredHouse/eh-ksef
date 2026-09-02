defmodule EhKsef.Certificates.CSR do
  @moduledoc """
  Builds the PKCS#10 certificate request that KSeF's enrolment endpoint expects.

  ## Why this is hand-rolled

  `X509.CSR.new/2` would be the obvious tool, but it cannot produce this request.
  OTP's ASN.1 module resolves X.500 attribute value types through a closed table and
  fails on any OID outside it — including `organizationIdentifier` (2.5.4.97), which
  every company-seal enrolment requires. So the subject and the
  `CertificationRequestInfo` are encoded directly by an internal DER encoder, and only
  the signature and the `SubjectPublicKeyInfo` come from OTP.

  ## The rule that matters

  The distinguished name must match what `GET /certificates/enrollments/data`
  returned, exactly. KSeF derives that from the certificate you authenticated with,
  and rejects any request that deviates. `build/2` therefore takes a
  `EhKsef.Certificates.EnrollmentData` and offers no way to override its fields —
  there is no legitimate reason to, and every way to get it wrong.

  ## Keys

  | Type | Constraint | Notes |
  | --- | --- | --- |
  | EC | NIST P-256 (`secp256r1`) | **Recommended by the Ministry**, and the default |
  | RSA | exactly 2048 bits | |

  Accepted signature algorithms are ECDSA, RSA PKCS#1 v1.5 and RSA-PSS, with SHA-1
  through SHA-512. This uses SHA-256.

  ## Keep the private key

  `build/2` returns the key alongside the request. KSeF never sees it and cannot
  reissue it: **lose it and the certificate is useless**, since it is what you sign
  with afterwards. Store it as securely as any other production secret.

  ## Example

      {:ok, data} = EhKsef.Certificates.enrollment_data(config, session)
      {:ok, csr, private_key} = EhKsef.Certificates.CSR.build(data)

      File.write!("ksef-key.pem", X509.PrivateKey.to_pem(private_key))
      {:ok, enrollment} = EhKsef.Certificates.enroll(config, session, csr, name: "Integration")

  ## Reference

    * [Przygotowanie CSR](https://github.com/CIRFMF/ksef-api/blob/main/certyfikaty-KSeF.md#3-przygotowanie-csr-certificate-signing-request)
    * [RFC 2986 (PKCS#10)](https://www.rfc-editor.org/rfc/rfc2986)
  """

  alias EhKsef.Certificates.EnrollmentData
  alias EhKsef.X509.DER

  @ecdsa_with_sha256 {1, 2, 840, 10_045, 4, 3, 2}
  @sha256_with_rsa {1, 2, 840, 113_549, 1, 1, 11}

  # X.520 defines countryName and serialNumber as PrintableString; everything else
  # is a DirectoryString, for which UTF8String is the modern choice. Getting this
  # wrong produces a request that strict decoders — OTP's included — reject.
  @printable_string_attributes [{2, 5, 4, 6}, {2, 5, 4, 5}]

  # PrintableString's alphabet, per X.680: letters, digits, space and ' ( ) + , - . / : = ?
  @printable_string ~r/\A[A-Za-z0-9 '()+,\-.\/:=?]*\z/

  @doc """
  Builds a certificate request and the private key that goes with it.

  Returns `{:ok, csr_der, private_key}`, where `csr_der` is raw DER —
  `EhKsef.Certificates.enroll/4` Base64-encodes it for the request body.

  ## Options

    * `:key` — an existing private key to use instead of generating one. Useful for
      keys held in a fixture or produced elsewhere.
    * `:key_type` — `:ec` (default) or `:rsa`. Ignored when `:key` is given.
    * `:curve` — EC curve, default `:secp256r1`. KSeF requires P-256.
    * `:key_size` — RSA modulus size, default `2048`. KSeF requires exactly 2048.

  ## Examples

      iex> data = %EhKsef.Certificates.EnrollmentData{
      ...>   common_name: "Acme sp. z o.o.",
      ...>   country_name: "PL",
      ...>   organization_name: "Acme sp. z o.o.",
      ...>   organization_identifier: "VATPL-5265877635"
      ...> }
      iex> {:ok, csr, _key} = EhKsef.Certificates.CSR.build(data)
      iex> csr |> X509.CSR.from_der!() |> X509.CSR.valid?()
      true
  """
  @spec build(EnrollmentData.t(), keyword()) ::
          {:ok, binary(), term()} | {:error, EhKsef.Error.t()}
  def build(%EnrollmentData{} = data, opts \\ []) do
    with {:ok, private_key} <- resolve_key(opts),
         {:ok, algorithm} <- signature_algorithm(private_key) do
      subject = subject_der(data)

      public_key_info =
        private_key |> X509.PublicKey.derive() |> X509.PublicKey.to_der(wrap: true)

      request_info =
        DER.sequence([
          # CertificationRequestInfo version is always 0 for PKCS#10 v1.7.
          DER.integer(0),
          subject,
          DER.raw(public_key_info),
          # `attributes [0] IMPLICIT SET OF Attribute`. IMPLICIT means the [0] tag
          # *replaces* the SET tag rather than wrapping one, so an empty attribute
          # set is a bare `A0 00` — nesting a SET inside makes the request
          # undecodable. It is empty because KSeF takes the certificate's purpose
          # from the enrolment request body, not from a CSR extension request.
          DER.context(0, <<>>)
        ])

      signature = :public_key.sign(request_info, :sha256, private_key)

      csr =
        DER.sequence([
          request_info,
          algorithm,
          DER.bit_string(signature)
        ])

      {:ok, csr, private_key}
    end
  end

  @doc """
  Encodes the subject distinguished name as a DER `RDNSequence`.

  Exposed so a caller can inspect exactly what will be sent — when KSeF rejects an
  enrolment, comparing this against the enrolment data is the fastest way to see why.

  Each attribute becomes its own single-valued `RelativeDistinguishedName`, which is
  the conventional encoding and the one KSeF's own examples use.

  ## Examples

      iex> data = %EhKsef.Certificates.EnrollmentData{common_name: "Acme", country_name: "PL"}
      iex> der = EhKsef.Certificates.CSR.subject_der(data)
      iex> :Name |> :public_key.der_decode(der) |> EhKsef.X509.DN.to_rfc4514()
      "CN=Acme,C=PL"
  """
  @spec subject_der(EnrollmentData.t()) :: binary()
  def subject_der(%EnrollmentData{} = data) do
    data
    |> EnrollmentData.attributes()
    |> Enum.map(&attribute_der/1)
    |> DER.sequence()
  end

  # --- Private --------------------------------------------------------------

  @spec attribute_der({tuple(), String.t()}) :: binary()
  defp attribute_der({oid, value}) do
    DER.set([DER.sequence([DER.oid(oid), DER.string(value, string_type(oid, value))])])
  end

  # Fall back to UTF8String when a value that "should" be a PrintableString contains
  # characters outside that alphabet — emitting them under a PrintableString tag
  # would be malformed DER.
  #
  # OTP will then refuse to *decode* the resulting request, because its table
  # constraint insists 2.5.4.5 is a PrintableString. That is acceptable: it can only
  # happen for a value KSeF would never issue (its serial numbers are of the form
  # `PNOPL-88102341294`), and emitting well-formed DER matters more than staying
  # readable by one strict decoder. OpenSSL reads it back without complaint.
  @spec string_type(tuple(), String.t()) :: DER.string_type()
  defp string_type(oid, value) do
    if oid in @printable_string_attributes and Regex.match?(@printable_string, value) do
      :printable_string
    else
      :utf8_string
    end
  end

  @spec resolve_key(keyword()) :: {:ok, term()} | {:error, EhKsef.Error.t()}
  defp resolve_key(opts) do
    case Keyword.get(opts, :key) do
      nil -> generate_key(opts)
      key -> {:ok, key}
    end
  end

  @spec generate_key(keyword()) :: {:ok, term()} | {:error, EhKsef.Error.t()}
  defp generate_key(opts) do
    case Keyword.get(opts, :key_type, :ec) do
      :ec ->
        {:ok, X509.PrivateKey.new_ec(Keyword.get(opts, :curve, :secp256r1))}

      :rsa ->
        {:ok, X509.PrivateKey.new_rsa(Keyword.get(opts, :key_size, 2048))}

      other ->
        {:error,
         EhKsef.Error.new(
           :validation,
           "unsupported key type #{inspect(other)}; KSeF accepts :ec (P-256) or :rsa (2048 bits)"
         )}
    end
  end

  # ECDSA takes no AlgorithmIdentifier parameters; RSA PKCS#1 v1.5 requires an
  # explicit NULL. Omitting it produces a request some verifiers reject.
  @spec signature_algorithm(term()) :: {:ok, binary()} | {:error, EhKsef.Error.t()}
  defp signature_algorithm({:ECPrivateKey, _version, _key, _curve, _point}),
    do: {:ok, DER.sequence([DER.oid(@ecdsa_with_sha256)])}

  defp signature_algorithm({:ECPrivateKey, _version, _key, _curve, _point, _attrs}),
    do: {:ok, DER.sequence([DER.oid(@ecdsa_with_sha256)])}

  defp signature_algorithm({:RSAPrivateKey, _v, _n, _e, _d, _p, _q, _e1, _e2, _c, _other}),
    do: {:ok, DER.sequence([DER.oid(@sha256_with_rsa), DER.null()])}

  defp signature_algorithm(_key),
    do: {:error, EhKsef.Error.new(:validation, "the private key must be an EC or RSA key")}
end
