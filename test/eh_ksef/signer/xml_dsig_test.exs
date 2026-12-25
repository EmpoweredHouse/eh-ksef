defmodule EhKsef.Signer.XmlDSigTest do
  use ExUnit.Case, async: true

  doctest EhKsef.Signer.XmlDSig

  alias EhKsef.Signer.Canonicalizer
  alias EhKsef.Signer.XmlDSig

  @document ~s(<?xml version="1.0" encoding="UTF-8"?><AuthTokenRequest xmlns="http://ksef.mf.gov.pl/auth/token/2.0"><Challenge>20260901-CR-ABCDEF0123-4567890ABC-DE</Challenge><ContextIdentifier><Nip>5265877635</Nip></ContextIdentifier><SubjectIdentifierType>certificateSubject</SubjectIdentifierType></AuthTokenRequest>)

  # RSA key generation is slow, so share one pair across the whole module.
  setup_all do
    rsa_key = X509.PrivateKey.new_rsa(2048)
    rsa_certificate = X509.Certificate.self_signed(rsa_key, "/C=PL/O=Acme sp. z o.o./CN=Acme")

    ec_key = X509.PrivateKey.new_ec(:secp256r1)

    ec_certificate =
      X509.Certificate.self_signed(ec_key, "/C=PL/CN=Jan Kowalski/serialNumber=PNOPL-88102341294")

    {:ok,
     rsa_key: rsa_key,
     rsa_certificate: rsa_certificate,
     ec_key: ec_key,
     ec_certificate: ec_certificate}
  end

  describe "structure of the signed document" do
    setup %{ec_key: key, ec_certificate: certificate} do
      {:ok, signed} = XmlDSig.sign(@document, key: key, certificate: certificate)
      {:ok, signed: signed}
    end

    test "keeps the original document content intact", %{signed: signed} do
      assert signed =~ "<Challenge>20260901-CR-ABCDEF0123-4567890ABC-DE</Challenge>"
      assert signed =~ "<Nip>5265877635</Nip>"
      assert signed =~ ~s(xmlns="http://ksef.mf.gov.pl/auth/token/2.0")
    end

    test "envelops the signature inside the root element", %{signed: signed} do
      assert signed =~ ~r/<ds:Signature.*<\/ds:Signature><\/AuthTokenRequest>$/s
    end

    test "carries both references XAdES requires", %{signed: signed} do
      # URI="" is the whole document; the other binds the signed properties.
      assert signed =~ ~s(<ds:Reference URI="">)
      assert signed =~ ~s(Type="http://uri.etsi.org/01903#SignedProperties")
    end

    test "declares the enveloped-signature and exclusive C14N transforms", %{signed: signed} do
      assert signed =~ "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
      assert signed =~ "http://www.w3.org/2001/10/xml-exc-c14n#"
    end

    test "includes the signing certificate, its digest, issuer and serial", %{signed: signed} do
      assert signed =~ "<ds:X509Certificate>"
      assert signed =~ "<xades:CertDigest>"

      assert signed =~
               "<ds:X509IssuerName>SERIALNUMBER=PNOPL-88102341294,CN=Jan Kowalski,C=PL</ds:X509IssuerName>"

      assert signed =~ "<ds:X509SerialNumber>"
    end

    test "records a signing time", %{signed: signed} do
      assert signed =~ ~r|<xades:SigningTime>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}|
    end

    test "is well-formed XML", %{signed: signed} do
      assert {:ok, parsed} = EhKsef.Signer.Canonicalizer.parse(signed)
      assert elem(parsed, 1) == :AuthTokenRequest
    end
  end

  describe "signature verification round trip" do
    test "verifies an ECDSA P-256 signature", %{ec_key: key, ec_certificate: certificate} do
      assert {:ok, signed} = XmlDSig.sign(@document, key: key, certificate: certificate)
      assert :ok = XmlDSig.verify(signed, certificate)
    end

    test "verifies an RSA PKCS#1 v1.5 signature", %{rsa_key: key, rsa_certificate: certificate} do
      assert {:ok, signed} = XmlDSig.sign(@document, key: key, certificate: certificate)
      assert :ok = XmlDSig.verify(signed, certificate)
    end

    test "verifies an RSA-PSS signature", %{rsa_key: key, rsa_certificate: certificate} do
      assert {:ok, signed} =
               XmlDSig.sign(@document,
                 key: key,
                 certificate: certificate,
                 signature_algorithm: :rsa_pss
               )

      assert signed =~ "sha256-rsa-MGF1"
      assert :ok = XmlDSig.verify(signed, certificate)
    end

    test "verifies with SHA-384 and SHA-512", %{rsa_key: key, rsa_certificate: certificate} do
      for digest <- [:sha384, :sha512] do
        assert {:ok, signed} =
                 XmlDSig.sign(@document, key: key, certificate: certificate, digest: digest)

        assert :ok = XmlDSig.verify(signed, certificate)
      end
    end

    test "verifies on P-384 and P-521, whose field widths differ from P-256" do
      for curve <- [:secp384r1, :secp521r1] do
        key = X509.PrivateKey.new_ec(curve)
        certificate = X509.Certificate.self_signed(key, "/C=PL/CN=Curve test")

        assert {:ok, signed} = XmlDSig.sign(@document, key: key, certificate: certificate)
        assert :ok = XmlDSig.verify(signed, certificate)
      end
    end

    test "is not confused by a comment containing a tag-like string",
         %{ec_key: key, ec_certificate: certificate} do
      # Scanning the bytes for the first tag picked up `<Fake>` from inside the
      # comment and then failed looking for its closing tag. The root name comes
      # from the parsed document instead.
      document =
        ~s(<?xml version="1.0"?><!-- <Fake> placeholder --><Root xmlns="urn:x"><A>1</A></Root>)

      assert {:ok, signed} = XmlDSig.sign(document, key: key, certificate: certificate)
      assert String.ends_with?(signed, "</ds:Signature></Root>")
      assert :ok = XmlDSig.verify(signed, certificate)
    end

    test "refuses a document carrying a DOCTYPE", %{ec_key: key, ec_certificate: certificate} do
      document = ~s(<?xml version="1.0"?><!DOCTYPE Root><Root xmlns="urn:x"><A>1</A></Root>)

      assert {:error, %EhKsef.Error{kind: :signing} = error} =
               XmlDSig.sign(document, key: key, certificate: certificate)

      assert error.message =~ "document type declaration"
    end

    test "signs a document with Polish letters, and keeps them", %{
      ec_key: key,
      ec_certificate: certificate
    } do
      document = ~s(<Faktura Opis="jaźń"><Nazwa>Spółka ŁĄKA</Nazwa></Faktura>)

      assert {:ok, signed} = XmlDSig.sign(document, key: key, certificate: certificate)
      assert signed =~ ~s(<Faktura Opis="jaźń"><Nazwa>Spółka ŁĄKA</Nazwa><ds:Signature)
      assert :ok = XmlDSig.verify(signed, certificate)

      tampered = String.replace(signed, "ŁĄKA", "ŁAKA")
      assert {:error, %EhKsef.Error{kind: :signing}} = XmlDSig.verify(tampered, certificate)
    end

    test "signs with a certificate whose issuer has Polish letters", %{ec_key: key} do
      certificate = X509.Certificate.self_signed(key, polish_name())

      assert {:ok, signed} = XmlDSig.sign(@document, key: key, certificate: certificate)
      assert :ok = XmlDSig.verify(signed, certificate)

      assert {:ok, canonical} = Canonicalizer.canonicalize(signed)
      assert canonical =~ "Spółka ŁĄKA"
    end

    # The signature goes into the caller's own bytes. Letters written as UTF-8 there would
    # read as others under this declaration, and the signature would not verify.
    test "signs a document in ISO-8859-1 with such a certificate", %{ec_key: key} do
      certificate = X509.Certificate.self_signed(key, polish_name())
      document = ~s(<?xml version="1.0" encoding="ISO-8859-1"?><A>) <> <<0xF3>> <> "</A>"

      assert {:ok, signed} = XmlDSig.sign(document, key: key, certificate: certificate)
      assert :ok = XmlDSig.verify(signed, certificate)
    end

    test "refuses bytes that are not in the declared encoding", %{
      ec_key: key,
      ec_certificate: certificate
    } do
      assert {:error, %EhKsef.Error{kind: :signing}} =
               XmlDSig.sign(<<"<A>", 0xF3, "</A>">>, key: key, certificate: certificate)
    end

    # xmerl keeps a name with a letter past U+00FF as a charlist, not an atom.
    test "signs elements whose names have Polish letters", %{
      ec_key: key,
      ec_certificate: certificate
    } do
      for document <- [
            "<A><Żółw>x</Żółw></A>",
            "<Żółw><A/></Żółw>",
            "<Żółw/>",
            ~s(<ż:Żółw xmlns:ż="urn:a">x</ż:Żółw>)
          ] do
        assert {:ok, signed} = XmlDSig.sign(document, key: key, certificate: certificate)
        assert :ok = XmlDSig.verify(signed, certificate)
      end
    end

    # In UTF-16 the closing tag cannot be found by its bytes, and two letters in the text
    # can have the bytes of one.
    test "refuses UTF-16", %{ec_key: key, ec_certificate: certificate} do
      for document <- ["<A>ł</A>", "<A>㰯䄾</A>"], bom <- ["", "\uFEFF"] do
        utf16 = :unicode.characters_to_binary(bom <> document, :utf8, {:utf16, :big})

        assert {:error, %EhKsef.Error{kind: :signing} = error} =
                 XmlDSig.sign(utf16, key: key, certificate: certificate)

        assert error.message =~ "UTF-16"
      end
    end

    test "reports a name it cannot write, rather than raising", %{
      ec_key: key,
      ec_certificate: certificate
    } do
      # An issuer in T61String, which DN hands back as the bytes it found.
      attribute =
        {:AttributeTypeAndValue, {2, 5, 4, 97}, {:asn1_OPENTYPE, <<0x14, 2, 0x4A, 0xF3>>}}

      t61 = X509.Certificate.self_signed(key, {:rdnSequence, [[attribute]]})

      assert {:error, %EhKsef.Error{kind: :signing}} =
               XmlDSig.sign(@document, key: key, certificate: t61)

      assert {:error, %EhKsef.Error{kind: :signing}} =
               XmlDSig.sign(@document, key: key, certificate: certificate, signature_id: <<0xF3>>)
    end

    test "signs a namespace-prefixed root", %{ec_key: key, ec_certificate: certificate} do
      document = ~s(<x:Root xmlns:x="urn:x"><x:A>1</x:A></x:Root>)

      assert {:ok, signed} = XmlDSig.sign(document, key: key, certificate: certificate)
      assert String.ends_with?(signed, "</x:Root>")
      assert :ok = XmlDSig.verify(signed, certificate)
    end

    test "signs a self-closing root element", %{ec_key: key, ec_certificate: certificate} do
      document = ~s(<AuthTokenRequest xmlns="http://ksef.mf.gov.pl/auth/token/2.0"/>)

      assert {:ok, signed} = XmlDSig.sign(document, key: key, certificate: certificate)
      assert signed =~ "</AuthTokenRequest>"
      assert :ok = XmlDSig.verify(signed, certificate)
    end
  end

  describe "tamper detection" do
    setup %{ec_key: key, ec_certificate: certificate} do
      {:ok, signed} = XmlDSig.sign(@document, key: key, certificate: certificate)
      {:ok, signed: signed, certificate: certificate}
    end

    test "rejects a modified challenge", %{signed: signed, certificate: certificate} do
      tampered = String.replace(signed, "5265877635", "1111111111")

      assert {:error, %EhKsef.Error{kind: :signing, message: message}} =
               XmlDSig.verify(tampered, certificate)

      assert message =~ "digest of the document"
    end

    test "rejects a modified signing time", %{signed: signed, certificate: certificate} do
      tampered =
        String.replace(
          signed,
          ~r/<xades:SigningTime>[^<]+</,
          "<xades:SigningTime>2020-01-01T00:00:00Z<"
        )

      assert {:error, %EhKsef.Error{kind: :signing, message: message}} =
               XmlDSig.verify(tampered, certificate)

      assert message =~ "SignedProperties"
    end

    test "rejects a signature verified against a different certificate", %{signed: signed} do
      other_key = X509.PrivateKey.new_ec(:secp256r1)
      other_certificate = X509.Certificate.self_signed(other_key, "/CN=Someone else")

      assert {:error, %EhKsef.Error{kind: :signing}} = XmlDSig.verify(signed, other_certificate)
    end
  end

  describe "ECDSA signature encoding" do
    test "emits fixed-width r||s, not DER", %{ec_key: key, ec_certificate: certificate} do
      # A DER SEQUENCE would start with 0x30 and vary in length between signings.
      # XMLDSig 1.1 requires exactly 2 * 32 bytes for P-256.
      sizes =
        for _attempt <- 1..12 do
          {:ok, signed} = XmlDSig.sign(@document, key: key, certificate: certificate)
          [_all, value] = Regex.run(~r|<ds:SignatureValue>([^<]+)</ds:SignatureValue>|, signed)
          byte_size(Base.decode64!(value))
        end

      assert Enum.uniq(sizes) == [64]
    end
  end

  describe "option handling" do
    test "requires a key and a certificate", %{ec_certificate: certificate, ec_key: key} do
      assert {:error, %EhKsef.Error{message: "a :key is required to sign"}} =
               XmlDSig.sign(@document, certificate: certificate)

      assert {:error, %EhKsef.Error{message: "a :certificate is required to sign"}} =
               XmlDSig.sign(@document, key: key)
    end

    test "accepts a certificate as DER or PEM", %{ec_key: key, ec_certificate: certificate} do
      der = X509.Certificate.to_der(certificate)
      pem = X509.Certificate.to_pem(certificate)

      assert {:ok, from_der} = XmlDSig.sign(@document, key: key, certificate: der)
      assert {:ok, from_pem} = XmlDSig.sign(@document, key: key, certificate: pem)

      assert :ok = XmlDSig.verify(from_der, certificate)
      assert :ok = XmlDSig.verify(from_pem, certificate)
    end

    test "rejects an unsupported digest", %{ec_key: key, ec_certificate: certificate} do
      assert {:error, %EhKsef.Error{message: message}} =
               XmlDSig.sign(@document, key: key, certificate: certificate, digest: :md5)

      assert message =~ "unsupported digest"
    end

    test "honours an explicit signing time", %{ec_key: key, ec_certificate: certificate} do
      signing_time = ~U[2026-09-01 12:34:56Z]

      assert {:ok, signed} =
               XmlDSig.sign(@document,
                 key: key,
                 certificate: certificate,
                 signing_time: signing_time
               )

      assert signed =~ "<xades:SigningTime>2026-09-01T12:34:56Z</xades:SigningTime>"
    end

    test "honours a custom signature id", %{ec_key: key, ec_certificate: certificate} do
      assert {:ok, signed} =
               XmlDSig.sign(@document,
                 key: key,
                 certificate: certificate,
                 signature_id: "SIG-1"
               )

      assert signed =~ ~s(Id="SIG-1")
      assert signed =~ ~s(Target="#SIG-1")
      assert signed =~ ~s(URI="#SIG-1-SignedProperties")
      assert :ok = XmlDSig.verify(signed, certificate)
    end

    test "reports malformed input rather than raising", %{ec_key: key, ec_certificate: cert} do
      assert {:error, %EhKsef.Error{kind: :signing}} =
               XmlDSig.sign("<Unclosed>", key: key, certificate: cert)
    end
  end

  defp polish_name do
    {:rdnSequence,
     [
       [{:AttributeTypeAndValue, {2, 5, 4, 10}, {:utf8String, "Spółka ŁĄKA"}}],
       [{:AttributeTypeAndValue, {2, 5, 4, 3}, {:utf8String, "Żółć"}}]
     ]}
  end
end
