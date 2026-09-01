defmodule KSeF.X509.DNTest do
  use ExUnit.Case, async: true

  doctest KSeF.X509.DN

  alias KSeF.X509.DN

  describe "to_rfc4514/1" do
    test "reverses RDN order, most specific first" do
      # X509.RDNSequence uses OpenSSL's slash form and DER order; RFC 4514 is the
      # reverse, and it is what ds:X509IssuerName must contain.
      rdn = X509.RDNSequence.new("/C=PL/O=Acme sp. z o.o./CN=Jan Kowalski")

      assert DN.to_rfc4514(rdn) == "CN=Jan Kowalski,O=Acme sp. z o.o.,C=PL"
    end

    test "handles an empty sequence" do
      assert DN.to_rfc4514({:rdnSequence, []}) == ""
    end

    test "escapes reserved characters" do
      rdn = X509.RDNSequence.new([{:commonName, ~s(Smith, John "JJ")}])

      assert DN.to_rfc4514(rdn) == ~s(CN=Smith\\, John \\"JJ\\")
    end

    test "escapes a leading hash and leading or trailing spaces" do
      assert DN.to_rfc4514(X509.RDNSequence.new([{:commonName, "#hash"}])) == "CN=\\#hash"
      assert DN.to_rfc4514(X509.RDNSequence.new([{:commonName, " lead"}])) == "CN=\\ lead"
      assert DN.to_rfc4514(X509.RDNSequence.new([{:commonName, "trail "}])) == "CN=trail\\ "
    end

    test "renders the attribute types KSeF certificates use" do
      rdn =
        X509.RDNSequence.new([
          {:countryName, "PL"},
          {:givenName, "Jan"},
          {:surname, "Kowalski"},
          {:serialNumber, "PNOPL-88102341294"},
          {:commonName, "Jan Kowalski"}
        ])

      assert DN.to_rfc4514(rdn) ==
               "CN=Jan Kowalski,SERIALNUMBER=PNOPL-88102341294,SN=Kowalski,GIVENNAME=Jan,C=PL"
    end
  end

  describe "attribute_name/1" do
    test "uses the RFC 4514 short name where one exists" do
      assert DN.attribute_name({2, 5, 4, 3}) == "CN"
      assert DN.attribute_name({2, 5, 4, 6}) == "C"
      assert DN.attribute_name({2, 5, 4, 10}) == "O"
    end

    test "spells out the OIDs KSeF certificates carry" do
      assert DN.attribute_name({2, 5, 4, 97}) == "organizationIdentifier"
      assert DN.attribute_name({2, 5, 4, 45}) == "UNIQUEIDENTIFIER"
    end

    test "falls back to dotted decimal for anything unknown" do
      assert DN.attribute_name({1, 2, 3, 4, 5}) == "1.2.3.4.5"
    end
  end

  describe "decode_value/1" do
    test "handles the shapes ASN.1 decoding produces" do
      assert DN.decode_value({:utf8String, "Jan"}) == "Jan"
      assert DN.decode_value({:printableString, ~c"PL"}) == "PL"
      assert DN.decode_value(~c"charlist") == "charlist"
      assert DN.decode_value("binary") == "binary"
    end

    test "decodes raw DER left undecoded for unknown OIDs" do
      # OTP's ASN.1 module does not know 2.5.4.97, so its value arrives as DER.
      assert DN.decode_value(<<0x0C, 3>> <> "PL1") == "PL1"
      assert DN.decode_value(<<0x13, 2>> <> "PL") == "PL"
    end

    test "returns nil for values that are not text" do
      assert DN.decode_value(123) == nil
      assert DN.decode_value(nil) == nil
    end
  end
end
