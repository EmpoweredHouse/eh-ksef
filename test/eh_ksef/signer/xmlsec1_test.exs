defmodule EhKsef.Signer.Xmlsec1Test do
  @moduledoc """
  Cross-checks our XAdES output against `xmlsec1`, an independent, spec-compliant
  XML-DSig implementation.

  Our own `EhKsef.Signer.XmlDSig.verify/2` shares its canonicalizer with the signer,
  so it cannot catch a canonicalization bug — it would make the same mistake twice
  and agree with itself. KSeF's verifier does not share our code, so before trusting
  a signature to authenticate against production it is worth having a third party
  confirm it. That is what this does.

  It caught a real bug: `xmerl_c14n` emits an inherited default namespace on
  extracted subtrees, which Exclusive C14N forbids when every element is prefixed.
  Since `xades:SignedProperties` is fully prefixed and lives inside an
  `AuthTokenRequest` that declares a default namespace, every signature we produced
  would have been rejected by KSeF. See `EhKsef.Signer.Canonicalizer`.

  Skipped automatically when `xmlsec1` is not installed (`brew install libxmlsec1`,
  `apt-get install xmlsec1`).
  """

  use ExUnit.Case, async: true

  alias EhKsef.Signer.XmlDSig

  @document ~s(<?xml version="1.0" encoding="UTF-8"?><AuthTokenRequest xmlns="http://ksef.mf.gov.pl/auth/token/2.0"><Challenge>20260901-CR-ABCDEF0123-4567890ABC-DE</Challenge><ContextIdentifier><Nip>5265877635</Nip></ContextIdentifier><SubjectIdentifierType>certificateSubject</SubjectIdentifierType></AuthTokenRequest>)

  setup_all do
    case System.find_executable("xmlsec1") do
      nil -> {:ok, xmlsec1: nil, rsa_pss?: false}
      path -> {:ok, xmlsec1: path, rsa_pss?: supports_rsa_pss?(path)}
    end
  end

  # Being installed is not the same as being able to check every algorithm: xmlsec1
  # only gained the RSA-PSS transforms in 1.3, and the builds on older distributions
  # cannot read a `#sha256-rsa-MGF1` SignatureMethod at all. Asking the tool what it
  # supports keeps a missing oracle from reading as a broken signature.
  defp supports_rsa_pss?(xmlsec1) do
    case System.cmd(xmlsec1, ["--list-transforms"], stderr_to_stdout: true) do
      {output, 0} -> String.contains?(output, "rsa-pss-sha256")
      _unavailable -> false
    end
  end

  setup %{xmlsec1: xmlsec1, rsa_pss?: rsa_pss?} do
    # Not a silent pass: an unavailable oracle should be visible in the output.
    cond do
      is_nil(xmlsec1) ->
        IO.puts(:stderr, "\n[skip] xmlsec1 is not installed; XAdES cross-verification skipped")

      not rsa_pss? ->
        IO.puts(
          :stderr,
          "\n[skip] this xmlsec1 has no RSA-PSS transform; only PKCS#1 v1.5 is cross-verified"
        )

      true ->
        :ok
    end

    :ok
  end

  describe "signatures verify under an independent implementation" do
    test "ECDSA on P-256, P-384 and P-521", %{xmlsec1: xmlsec1} do
      if xmlsec1 do
        for curve <- [:secp256r1, :secp384r1, :secp521r1] do
          key = X509.PrivateKey.new_ec(curve)
          assert_verifies(xmlsec1, key, "ecdsa-#{curve}")
        end
      end
    end

    test "RSA PKCS#1 v1.5 and RSA-PSS", %{xmlsec1: xmlsec1, rsa_pss?: rsa_pss?} do
      if xmlsec1 do
        key = X509.PrivateKey.new_rsa(2048)

        assert_verifies(xmlsec1, key, "rsa-pkcs1")

        # Only where the tool can actually read the transform; see `supports_rsa_pss?/1`.
        if rsa_pss? do
          assert_verifies(xmlsec1, key, "rsa-pss", signature_algorithm: :rsa_pss)
        end
      end
    end

    test "SHA-384 and SHA-512 digests", %{xmlsec1: xmlsec1} do
      if xmlsec1 do
        key = X509.PrivateKey.new_ec(:secp256r1)

        for digest <- [:sha384, :sha512] do
          assert_verifies(xmlsec1, key, "digest-#{digest}", digest: digest)
        end
      end
    end

    test "Polish letters in the document and in the certificate's issuer", %{xmlsec1: xmlsec1} do
      if xmlsec1 do
        name =
          {:rdnSequence, [[{:AttributeTypeAndValue, {2, 5, 4, 3}, {:utf8String, "Spółka ŁĄKA"}}]]}

        key = X509.PrivateKey.new_ec(:secp256r1)
        certificate = X509.Certificate.self_signed(key, name)
        document = ~s(<Faktura Opis="jaźń"><Nazwa>Żółw – 5 €</Nazwa></Faktura>)

        {:ok, signed} = XmlDSig.sign(document, key: key, certificate: certificate)
        {output, status} = run_xmlsec1(xmlsec1, signed, certificate, "polish")

        assert status == 0, "xmlsec1 rejected a document with Polish letters:\n#{output}"
      end
    end

    test "a tampered document is rejected", %{xmlsec1: xmlsec1} do
      if xmlsec1 do
        key = X509.PrivateKey.new_ec(:secp256r1)
        certificate = X509.Certificate.self_signed(key, "/C=PL/O=Acme/CN=Jan Kowalski")

        {:ok, signed} = XmlDSig.sign(@document, key: key, certificate: certificate)
        tampered = String.replace(signed, "5265877635", "1111111111")

        {output, status} = run_xmlsec1(xmlsec1, tampered, certificate, "tampered")

        assert status != 0, "xmlsec1 accepted a tampered document:\n#{output}"
      end
    end
  end

  defp assert_verifies(xmlsec1, key, label, opts \\ []) do
    certificate = X509.Certificate.self_signed(key, "/C=PL/O=Acme/CN=Jan Kowalski")

    assert {:ok, signed} =
             XmlDSig.sign(@document, [key: key, certificate: certificate] ++ opts)

    {output, status} = run_xmlsec1(xmlsec1, signed, certificate, label)

    assert status == 0, "xmlsec1 rejected our #{label} signature:\n#{output}"
    assert output =~ "OK"
  end

  defp run_xmlsec1(xmlsec1, signed, certificate, label) do
    dir = System.tmp_dir!()
    unique = "#{label}-#{System.unique_integer([:positive])}"
    xml_path = Path.join(dir, "ksef-#{unique}.xml")
    pem_path = Path.join(dir, "ksef-#{unique}.pem")

    File.write!(xml_path, signed)
    File.write!(pem_path, X509.Certificate.to_pem(certificate))

    on_exit(fn -> Enum.each([xml_path, pem_path], &File.rm/1) end)

    # `--trusted-pem` is needed because the test certificate is self-signed;
    # `--id-attr` tells xmlsec1 which attribute resolves URI="#...SignedProperties".
    System.cmd(
      xmlsec1,
      [
        "--verify",
        "--trusted-pem",
        pem_path,
        "--id-attr:Id",
        "http://uri.etsi.org/01903/v1.3.2#:SignedProperties",
        xml_path
      ],
      stderr_to_stdout: true
    )
  end
end
