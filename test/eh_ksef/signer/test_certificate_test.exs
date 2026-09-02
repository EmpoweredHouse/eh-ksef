defmodule EhKsef.Signer.TestCertificateTest do
  use ExUnit.Case, async: true

  doctest EhKsef.Signer.TestCertificate

  alias EhKsef.Signer.TestCertificate

  setup do: {:ok, config: EhKsef.Config.new(environment: :test)}

  describe "personal/2" do
    test "embeds a NIP with the TINPL scheme prefix", %{config: config} do
      {certificate, _key} = TestCertificate.personal(config, nip: "5265877635")
      dn = certificate |> X509.Certificate.subject() |> EhKsef.X509.DN.to_rfc4514()

      assert dn =~ "SERIALNUMBER=TINPL-5265877635"
    end

    test "embeds a PESEL with the PESEL scheme prefix", %{config: config} do
      {certificate, _key} = TestCertificate.personal(config, pesel: "88102341294")
      dn = certificate |> X509.Certificate.subject() |> EhKsef.X509.DN.to_rfc4514()

      assert dn =~ "SERIALNUMBER=PESEL-88102341294"
    end

    test "requires exactly one identifier", %{config: config} do
      assert_raise ArgumentError, ~r/:nip or :pesel/, fn ->
        TestCertificate.personal(config, [])
      end

      assert_raise ArgumentError, ~r/not both/, fn ->
        TestCertificate.personal(config, nip: "1111111111", pesel: "88102341294")
      end
    end

    test "carries Polish characters through as UTF8String", %{config: config} do
      {certificate, _key} =
        TestCertificate.personal(config,
          nip: "1111111111",
          given_name: "Zażółć",
          surname: "Gęślą"
        )

      dn = certificate |> X509.Certificate.subject() |> EhKsef.X509.DN.to_rfc4514()

      assert dn =~ "GN=Zażółć"
      assert dn =~ "SN=Gęślą"
    end

    test "generates an EC key by default and RSA on request", %{config: config} do
      assert {_certificate, {:ECPrivateKey, _, _, _, _, _}} =
               TestCertificate.personal(config, nip: "1111111111")

      assert {_certificate, rsa} =
               TestCertificate.personal(config, nip: "1111111111", algorithm: :rsa)

      assert elem(rsa, 0) == :RSAPrivateKey
    end
  end

  describe "seal/2" do
    test "embeds the NIP as organizationIdentifier with the VATPL prefix", %{config: config} do
      {certificate, _key} = TestCertificate.seal(config, nip: "5265877635")
      dn = certificate |> X509.Certificate.subject() |> EhKsef.X509.DN.to_rfc4514()

      assert dn =~ "organizationIdentifier=VATPL-5265877635"
    end

    test "requires a NIP", %{config: config} do
      assert_raise KeyError, fn -> TestCertificate.seal(config, []) end
    end
  end

  describe "environment guard" do
    test "refuses anything but :test" do
      for environment <- [:demo, :prod] do
        config = EhKsef.Config.new(environment: environment)

        assert_raise ArgumentError, ~r/only accepted on the :test environment/, fn ->
          TestCertificate.personal(config, nip: "1111111111")
        end

        assert_raise ArgumentError, fn -> TestCertificate.seal(config, nip: "1111111111") end
      end
    end
  end

  describe "random_nip/0" do
    test "produces NIPs that pass checksum validation" do
      for _attempt <- 1..200 do
        nip = TestCertificate.random_nip()

        assert String.length(nip) == 10
        assert EhKsef.Nip.valid?(nip), "#{nip} failed checksum validation"
      end
    end

    test "does not return the same NIP every time" do
      assert TestCertificate.random_nip()
             |> then(fn first ->
               Enum.any?(1..50, &(&1 > 0 and TestCertificate.random_nip() != first))
             end)
    end
  end

  describe "the generated certificate actually signs" do
    test "produces a signature xmlsec1-shaped verification accepts", %{config: config} do
      {certificate, key} = TestCertificate.personal(config, nip: "1111111111")

      document =
        ~s(<?xml version="1.0"?><AuthTokenRequest xmlns="http://ksef.mf.gov.pl/auth/token/2.0"><Challenge>x</Challenge></AuthTokenRequest>)

      assert {:ok, signed} =
               EhKsef.Signer.XmlDSig.sign(document, key: key, certificate: certificate)

      assert :ok = EhKsef.Signer.XmlDSig.verify(signed, certificate)
    end
  end
end
