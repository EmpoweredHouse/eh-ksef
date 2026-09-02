defmodule EhKsef.Signer.TestCertificate do
  @moduledoc """
  Generates self-signed certificates for authenticating against the KSeF **TEST**
  environment.

  TEST accepts self-signed certificates in place of qualified ones, which is what
  makes an unattended end-to-end test possible without buying a qualified
  signature or provisioning a KSeF token. The certificates produced here carry the
  X.500 attributes KSeF reads when `subjectIdentifierType` is `certificateSubject`:

  | Kind | Attribute | OID | Value |
  | --- | --- | --- | --- |
  | Natural person | `serialNumber` | 2.5.4.5 | `TINPL-<NIP>` or `PESEL-<PESEL>` |
  | Natural person | `givenName`, `surname` | 2.5.4.42, 2.5.4.4 | the person's name |
  | Company seal | `organizationIdentifier` | 2.5.4.97 | `VATPL-<NIP>` |
  | Company seal | `organizationName` | 2.5.4.10 | the company name |

  ## Not for production

  Every function here refuses a `EhKsef.Config` pointing at `:demo` or `:prod`.
  A self-signed certificate would be rejected there anyway, but the guard makes the
  intent explicit rather than leaving it to a remote error.

  Two cautions about TEST itself, from the Ministry of Finance: because it accepts
  self-signed certificates, **many integrators can authenticate into the same
  company context**, so its data is shared and must never contain real taxpayer
  information — use random NIPs. And it undergoes maintenance daily between 16:00
  and 18:00 Polish time, when failures may not be yours.

  ## Example

      config = EhKsef.Config.new(environment: :test)

      {certificate, key} = EhKsef.Signer.TestCertificate.personal(config, nip: "1111111111")

      credential =
        EhKsef.Credential.Certificate.new(nip: "1111111111", key: key, certificate: certificate)

      {:ok, session} = EhKsef.Auth.authenticate(config, credential)

  ## Reference

    * [Testowe certyfikaty i podpisy XAdES](https://github.com/CIRFMF/ksef-api/blob/main/auth/testowe-certyfikaty-i-podpisy-xades.md)
    * [Środowiska KSeF](https://github.com/CIRFMF/ksef-api/blob/main/srodowiska.md)
  """

  @typedoc "A generated certificate and the private key that signs with it."
  @type pair :: {X509.Certificate.t(), term()}

  @default_validity_days 365

  @doc """
  Generates a self-signed certificate for a **natural person**.

  KSeF reads the identity from `serialNumber`, which is prefixed by scheme:
  `TINPL-` for a NIP, `PESEL-` for a PESEL. Pass exactly one of `:nip` or `:pesel`.

  ## Options

    * `:nip` / `:pesel` — the identifier to embed. Exactly one is required.
    * `:given_name` — default `"Jan"`.
    * `:surname` — default `"Kowalski"`.
    * `:common_name` — default `"<given_name> <surname>"`.
    * `:key` — an existing private key; one is generated if omitted.
    * `:algorithm` — `:ec` (default, P-256) or `:rsa` (2048-bit).
    * `:validity_days` — default #{@default_validity_days}.

  ## Examples

      iex> config = EhKsef.Config.new(environment: :test)
      iex> {certificate, _key} = EhKsef.Signer.TestCertificate.personal(config, nip: "1111111111")
      iex> certificate |> X509.Certificate.subject() |> EhKsef.X509.DN.to_rfc4514()
      "C=PL,CN=Jan Kowalski,SN=Kowalski,GN=Jan,SERIALNUMBER=TINPL-1111111111"
  """
  @spec personal(EhKsef.Config.t(), keyword()) :: pair()
  def personal(%EhKsef.Config{} = config, opts) do
    ensure_test_environment!(config)

    given_name = Keyword.get(opts, :given_name, "Jan")
    surname = Keyword.get(opts, :surname, "Kowalski")
    common_name = Keyword.get(opts, :common_name, "#{given_name} #{surname}")

    build(
      [
        {{2, 5, 4, 5}, subject_serial_number!(opts)},
        {{2, 5, 4, 42}, given_name},
        {{2, 5, 4, 4}, surname},
        {{2, 5, 4, 3}, common_name},
        {{2, 5, 4, 6}, "PL"}
      ],
      opts
    )
  end

  @doc """
  Generates a self-signed certificate for an **organization** — a company seal.

  KSeF reads the identity from `organizationIdentifier`, prefixed `VATPL-`.

  ## Options

    * `:nip` (required) — embedded as `VATPL-<NIP>`.
    * `:organization_name` — default `"Testowa sp. z o.o."`.
    * `:common_name` — defaults to the organization name.
    * `:key`, `:algorithm`, `:validity_days` — as in `personal/2`.

  ## Examples

      iex> config = EhKsef.Config.new(environment: :test)
      iex> {certificate, _key} = EhKsef.Signer.TestCertificate.seal(config, nip: "1111111111")
      iex> certificate |> X509.Certificate.subject() |> EhKsef.X509.DN.to_rfc4514()
      "C=PL,CN=Testowa sp. z o.o.,O=Testowa sp. z o.o.,organizationIdentifier=VATPL-1111111111"
  """
  @spec seal(EhKsef.Config.t(), keyword()) :: pair()
  def seal(%EhKsef.Config{} = config, opts) do
    ensure_test_environment!(config)

    nip = Keyword.fetch!(opts, :nip)
    organization = Keyword.get(opts, :organization_name, "Testowa sp. z o.o.")
    common_name = Keyword.get(opts, :common_name, organization)

    build(
      [
        {{2, 5, 4, 97}, "VATPL-#{nip}"},
        {{2, 5, 4, 10}, organization},
        {{2, 5, 4, 3}, common_name},
        {{2, 5, 4, 6}, "PL"}
      ],
      opts
    )
  end

  @doc """
  Returns a random NIP that KSeF will accept, with a plausible tax-office prefix
  and a correct check digit.

  TEST data is shared between integrators, so each run should claim its own
  context rather than colliding with someone else's.

  A checksum-valid NIP is not sufficient: the first three digits identify the
  issuing tax office, and KSeF refuses unassigned codes with error 21401.

  ## Examples

      iex> nip = EhKsef.Signer.TestCertificate.random_nip()
      iex> String.length(nip)
      10
      iex> EhKsef.Nip.valid?(nip)
      true
  """
  @spec random_nip() :: EhKsef.Types.nip()
  def random_nip do
    digits = office_code() ++ Enum.map(1..6, fn _index -> Enum.random(0..9) end)

    case EhKsef.Nip.check_digit(Enum.map_join(digits, &Integer.to_string/1)) do
      # A checksum remainder of 10 has no valid check digit; draw again.
      :error -> random_nip()
      {:ok, check} -> Enum.map_join(digits ++ [check], &Integer.to_string/1)
    end
  end

  # A NIP's first three digits identify the issuing tax office, and KSeF checks
  # them: a checksum-valid NIP carrying an unassigned prefix is refused with
  # error 21401, "Żądanie jest nieprawidłowe". Measured against TEST,
  # `0267049124` and `7008154806` are rejected every time while six prefixes in
  # 1xx–8xx were accepted, so this avoids the two patterns shown to fail — a
  # leading zero and a round hundred. It is a heuristic, not the official table;
  # `EhKsef.IntegrationCase.authenticate!/3` draws a fresh NIP if KSeF still refuses.
  @spec office_code() :: [0..9]
  defp office_code do
    case [Enum.random(1..9), Enum.random(0..9), Enum.random(0..9)] do
      [_first, 0, 0] -> office_code()
      code -> code
    end
  end

  # --- Internals ------------------------------------------------------------

  @spec subject_serial_number!(keyword()) :: String.t()
  defp subject_serial_number!(opts) do
    case {Keyword.get(opts, :nip), Keyword.get(opts, :pesel)} do
      {nip, nil} when is_binary(nip) -> "TINPL-#{nip}"
      {nil, pesel} when is_binary(pesel) -> "PESEL-#{pesel}"
      {nil, nil} -> raise ArgumentError, "personal/2 requires either :nip or :pesel"
      _both -> raise ArgumentError, "personal/2 accepts :nip or :pesel, not both"
    end
  end

  @spec build([{tuple(), String.t()}], keyword()) :: pair()
  defp build(attributes, opts) do
    key = Keyword.get_lazy(opts, :key, fn -> generate_key(Keyword.get(opts, :algorithm, :ec)) end)
    validity = Keyword.get(opts, :validity_days, @default_validity_days)

    certificate =
      X509.Certificate.self_signed(key, rdn_sequence(attributes),
        validity: validity,
        extensions: [
          # Digital Signature — what KSeF requires of an authentication certificate.
          key_usage: X509.Certificate.Extension.key_usage([:digitalSignature, :nonRepudiation])
        ]
      )

    {certificate, key}
  end

  @spec generate_key(:ec | :rsa) :: term()
  defp generate_key(:ec), do: X509.PrivateKey.new_ec(:secp256r1)
  defp generate_key(:rsa), do: X509.PrivateKey.new_rsa(2048)

  # Built as an explicit RDNSequence because `X509.RDNSequence.new/1` does not
  # accept `organizationIdentifier` by name, and the string form would need the
  # attributes ordered by hand anyway.
  @spec rdn_sequence([{tuple(), String.t()}]) :: {:rdnSequence, list()}
  defp rdn_sequence(attributes) do
    {:rdnSequence,
     Enum.map(attributes, fn {oid, value} ->
       [{:AttributeTypeAndValue, oid, encode_value(oid, value)}]
     end)}
  end

  # OTP's ASN.1 encoder resolves X.500 attribute value types through a closed
  # table, and each entry wants its value in a particular shape:
  #
  #   * `countryName` and `serialNumber` are pinned to PrintableString, so the
  #     value goes in bare — tagging it `{:printableString, _}` is a function
  #     clause error, because the type is already decided.
  #   * `commonName`, `surname`, `givenName` and `organizationName` are
  #     DirectoryString choices, so they carry an explicit `{:utf8String, _}`.
  #   * `organizationIdentifier` is absent from the table entirely and has to be
  #     handed over as pre-encoded DER — the same constraint
  #     `EhKsef.Certificates.CSR` works around.
  #
  # Each form here was verified to survive a DER round trip.
  @printable_string_attributes [{2, 5, 4, 5}, {2, 5, 4, 6}]
  @directory_string_attributes [{2, 5, 4, 3}, {2, 5, 4, 4}, {2, 5, 4, 10}, {2, 5, 4, 42}]

  @spec encode_value(tuple(), String.t()) :: term()
  defp encode_value(oid, value) when oid in @printable_string_attributes,
    do: String.to_charlist(value)

  defp encode_value(oid, value) when oid in @directory_string_attributes, do: {:utf8String, value}

  defp encode_value(_oid, value),
    do: {:asn1_OPENTYPE, EhKsef.X509.DER.string(value, :utf8_string)}

  @spec ensure_test_environment!(EhKsef.Config.t()) :: :ok
  defp ensure_test_environment!(%EhKsef.Config{environment: :test}), do: :ok

  defp ensure_test_environment!(%EhKsef.Config{environment: environment}) do
    raise ArgumentError,
          "self-signed certificates are only accepted on the :test environment, got #{inspect(environment)}"
  end
end
