defmodule EhKsef.Certificates.CSRTest do
  @moduledoc """
  The CSR is hand-encoded because OTP's ASN.1 module cannot represent the OIDs KSeF
  requires, so it is cross-checked against OpenSSL rather than only against the
  library that produced it.
  """

  use ExUnit.Case, async: true

  doctest EhKsef.Certificates.CSR
  doctest EhKsef.Certificates.EnrollmentData
  doctest EhKsef.X509.DER

  alias EhKsef.Certificates.{CSR, EnrollmentData}

  @company %EnrollmentData{
    common_name: "Acme sp. z o.o.",
    country_name: "PL",
    organization_name: "Acme sp. z o.o.",
    organization_identifier: "VATPL-5265877635",
    unique_identifier: "UID-123"
  }

  @person %EnrollmentData{
    common_name: "Jan Kowalski",
    country_name: "PL",
    given_names: ["Jan", "Maria"],
    surname: "Kowalski",
    serial_number: "PNOPL-88102341294"
  }

  describe "build/2" do
    test "produces a request OTP itself can parse and validate" do
      assert {:ok, csr, _key} = CSR.build(@company)
      assert csr |> X509.CSR.from_der!() |> X509.CSR.valid?()
    end

    test "defaults to an EC P-256 key, as the Ministry recommends" do
      assert {:ok, _csr, {:ECPrivateKey, _v, _k, {:namedCurve, curve}, _p, _a}} =
               CSR.build(@company)

      assert curve == {1, 2, 840, 10_045, 3, 1, 7}
    end

    test "supports RSA-2048" do
      assert {:ok, csr, key} = CSR.build(@company, key_type: :rsa)
      assert elem(key, 0) == :RSAPrivateKey
      assert csr |> X509.CSR.from_der!() |> X509.CSR.valid?()
    end

    test "reuses a supplied key" do
      key = X509.PrivateKey.new_ec(:secp256r1)

      assert {:ok, _csr, ^key} = CSR.build(@company, key: key)
    end

    test "rejects an unsupported key type" do
      assert {:error, %EhKsef.Error{kind: :validation}} = CSR.build(@company, key_type: :ed25519)
    end
  end

  describe "subject encoding" do
    test "carries organizationIdentifier, which OTP cannot encode at all" do
      # X509.CSR.new/2 fails outright on OID 2.5.4.97; this is the reason the
      # request is hand-encoded.
      assert {:ok, csr, _key} = CSR.build(@company)
      assert subject_string(csr) =~ "organizationIdentifier=VATPL-5265877635"
    end

    test "carries uniqueIdentifier" do
      assert {:ok, csr, _key} = CSR.build(@company)
      assert subject_string(csr) =~ "UID-123"
    end

    test "repeats givenName once per forename" do
      assert {:ok, csr, _key} = CSR.build(@person)

      subject = subject_string(csr)
      assert subject =~ "GN=Jan"
      assert subject =~ "GN=Maria"
    end

    test "encodes country and serialNumber as PrintableString, per X.520" do
      # OTP refuses to decode a request that gets these wrong, which is how the
      # original UTF8String encoding was caught.
      assert {:ok, csr, _key} = CSR.build(@person)

      subject = csr |> X509.CSR.from_der!() |> X509.CSR.subject()
      assert {:rdnSequence, rdns} = subject

      values = for [{_record, _oid, value}] <- rdns, do: value

      # OTP unwraps PrintableString for attributes it knows, yielding a bare
      # charlist; a UTF8String stays tagged. That difference is the assertion.
      assert ~c"PL" in values
      assert ~c"PNOPL-88102341294" in values
      assert {:utf8String, "Kowalski"} in values
    end

    test "falls back to UTF8String when a value is outside PrintableString's alphabet" do
      # "@" is not in PrintableString's alphabet, so tagging it as one would be
      # malformed DER. Asserted on the encoding rather than by round-tripping,
      # because OTP's table constraint refuses to decode 2.5.4.5 as anything but
      # a PrintableString — see the note in EhKsef.Certificates.CSR.
      data = %{@person | serial_number: "PNOPL@88102341294"}

      assert {:ok, csr, _key} = CSR.build(data)

      value = "PNOPL@88102341294"
      assert :binary.match(csr, <<0x0C, byte_size(value)>> <> value) != :nomatch
      assert :binary.match(csr, <<0x13, byte_size(value)>> <> value) == :nomatch
    end

    test "handles Polish characters" do
      data = %{@company | common_name: "Zażółć gęślą jaźń sp. z o.o."}

      assert {:ok, csr, _key} = CSR.build(data)
      assert subject_string(csr) =~ "Zażółć gęślą jaźń"
    end

    test "subject_der/1 round-trips through OTP's RDNSequence decoder" do
      der = CSR.subject_der(%EnrollmentData{common_name: "Acme", country_name: "PL"})

      assert :Name |> :public_key.der_decode(der) |> EhKsef.X509.DN.to_rfc4514() ==
               "CN=Acme,C=PL"
    end
  end

  describe "OpenSSL cross-verification" do
    setup do
      case System.find_executable("openssl") do
        nil ->
          IO.puts(:stderr, "\n[skip] openssl is not installed; CSR cross-verification skipped")
          {:ok, openssl: nil}

        path ->
          {:ok, openssl: path}
      end
    end

    test "OpenSSL verifies the self-signature and reads the subject", %{openssl: openssl} do
      if openssl do
        for {label, data, opts} <- [
              {"company-ec", @company, []},
              {"company-rsa", @company, [key_type: :rsa]},
              {"person-ec", @person, []}
            ] do
          {:ok, csr, _key} = CSR.build(data, opts)
          {output, status} = run_openssl(openssl, csr, label)

          assert status == 0, "openssl rejected the #{label} request:\n#{output}"
          assert output =~ "verify OK", "openssl did not verify #{label}:\n#{output}"
        end
      end
    end

    test "OpenSSL reads back the OIDs OTP cannot encode", %{openssl: openssl} do
      if openssl do
        {:ok, csr, _key} = CSR.build(@company)
        {output, 0} = run_openssl(openssl, csr, "oids")

        # Builds disagree on how to print a DN: Homebrew's OpenSSL 3 writes
        # `CN=Acme`, Ubuntu's writes `CN = Acme`. Neither says anything about the
        # request, and this test is about the OIDs surviving the round trip, so the
        # spacing is normalised away rather than pinned to whichever build ran.
        subject = String.replace(output, ~r/\s*=\s*/, "=")

        assert subject =~ "organizationIdentifier=VATPL-5265877635"
        assert subject =~ "UID-123"
      end
    end

    defp run_openssl(openssl, csr, label) do
      path =
        Path.join(System.tmp_dir!(), "ksef-#{label}-#{System.unique_integer([:positive])}.der")

      File.write!(path, csr)
      on_exit(fn -> File.rm(path) end)

      System.cmd(openssl, ["req", "-inform", "DER", "-in", path, "-noout", "-verify", "-subject"],
        stderr_to_stdout: true
      )
    end
  end

  defp subject_string(csr) do
    csr |> X509.CSR.from_der!() |> X509.CSR.subject() |> EhKsef.X509.DN.to_rfc4514()
  end
end
