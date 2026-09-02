defmodule EhKsef.QRTest do
  use ExUnit.Case, async: true

  doctest EhKsef.QR

  alias EhKsef.{Config, Context, QR}

  setup do: {:ok, config: Config.new(environment: :test)}

  describe "host/1" do
    test "is a different host from the API's" do
      # Scanners hit qr-test.ksef.mf.gov.pl, not api-test.ksef.mf.gov.pl.
      assert QR.host(:test) == "https://qr-test.ksef.mf.gov.pl"
      assert QR.host(:demo) == "https://qr-demo.ksef.mf.gov.pl"
      assert QR.host(:prod) == "https://qr.ksef.mf.gov.pl"
    end
  end

  describe "invoice_hash/1" do
    test "is SHA-256, Base64URL, unpadded" do
      xml = "<Faktura>treść</Faktura>"
      expected = :sha256 |> :crypto.hash(xml) |> Base.url_encode64(padding: false)

      assert QR.invoice_hash(xml) == expected
      assert String.length(QR.invoice_hash(xml)) == 43
      refute QR.invoice_hash(xml) =~ "="
    end

    test "uses the URL alphabet, not the standard one" do
      # Base64URL swaps + and / for - and _; a link carrying / would break the path.
      hashes = Enum.map(1..200, &QR.invoice_hash("invoice-#{&1}"))

      refute Enum.any?(hashes, &String.contains?(&1, "+"))
      refute Enum.any?(hashes, &String.contains?(&1, "/"))
      assert Enum.any?(hashes, &(String.contains?(&1, "-") or String.contains?(&1, "_")))
    end

    test "accepts a precomputed digest" do
      digest = :crypto.hash(:sha256, "<Faktura/>")

      assert QR.invoice_hash(digest) == QR.invoice_hash("<Faktura/>")
    end

    test "accepts iodata" do
      assert QR.invoice_hash(["<Fak", "tura/>"]) == QR.invoice_hash("<Faktura/>")
    end
  end

  describe "invoice_url/4 — KOD I" do
    test "matches the shape documented by the Ministry of Finance", %{config: config} do
      url = QR.invoice_url(config, "1111111111", ~D[2026-02-01], "<Faktura/>")

      assert [_, nip, date, hash] =
               Regex.run(
                 ~r|^https://qr-test\.ksef\.mf\.gov\.pl/invoice/(\d+)/([\d-]+)/(.+)$|,
                 url
               )

      assert nip == "1111111111"
      assert date == "01-02-2026"
      assert hash == QR.invoice_hash("<Faktura/>")
    end

    test "writes the date as DD-MM-YYYY, not ISO 8601", %{config: config} do
      # Every other date in the API is ISO 8601; this one is not.
      url = QR.invoice_url(config, "1111111111", ~D[2026-12-05], "<Faktura/>")

      assert url =~ "/05-12-2026/"
      refute url =~ "2026-12-05"
    end

    test "follows the configured environment", %{config: config} do
      assert QR.invoice_url(config, "1", ~D[2026-01-01], "x") =~ "qr-test."

      prod = Config.new(environment: :prod)
      assert QR.invoice_url(prod, "1", ~D[2026-01-01], "x") =~ "https://qr.ksef.mf.gov.pl/"
    end
  end

  describe "certificate_url/3 — KOD II" do
    setup do
      {:ok,
       ec: X509.PrivateKey.new_ec(:secp256r1),
       rsa: X509.PrivateKey.new_rsa(2048),
       opts: [
         context: Context.nip("1111111111"),
         seller_nip: "2222222222",
         serial_number: "01F20A5D352AE590"
       ]}
    end

    test "lays the path out in the documented order", ctx do
      assert {:ok, url} =
               QR.certificate_url(ctx.config, "<Faktura/>", ctx.opts ++ [key: ctx.ec])

      assert [_, context_type, context_value, seller, serial, hash, signature] =
               Regex.run(
                 ~r|^https://qr-test\.ksef\.mf\.gov\.pl/certificate/(\w+)/(\d+)/(\d+)/(\w+)/([^/]+)/([^/]+)$|,
                 url
               )

      assert context_type == "Nip"
      assert context_value == "1111111111"
      # The seller may differ from the context — self-billing, tax representative.
      assert seller == "2222222222"
      assert serial == "01F20A5D352AE590"
      assert hash == QR.invoice_hash("<Faktura/>")
      assert signature != ""
    end

    test "signs the path without the scheme, and the signature verifies", ctx do
      assert {:ok, url} =
               QR.certificate_url(ctx.config, "<Faktura/>", ctx.opts ++ [key: ctx.ec])

      {payload_with_scheme, signature} = split_signature(url)

      # The specification is explicit: the signed string omits "https://".
      payload = String.replace_prefix(payload_with_scheme, "https://", "")
      refute payload =~ "https://"
      refute String.ends_with?(payload, "/")

      assert EhKsef.Crypto.Signature.verify(
               payload,
               signature,
               X509.PublicKey.derive(ctx.ec),
               :sha256,
               :ecdsa
             )
    end

    test "an EC signature is P1363, so 64 bytes for P-256", ctx do
      assert {:ok, url} = QR.certificate_url(ctx.config, "<Faktura/>", ctx.opts ++ [key: ctx.ec])
      {_payload, signature} = split_signature(url)

      # DER would be variable-length and typically 70-72 bytes.
      assert byte_size(signature) == 64
    end

    test "an RSA key signs with PSS and verifies", ctx do
      assert {:ok, url} = QR.certificate_url(ctx.config, "<Faktura/>", ctx.opts ++ [key: ctx.rsa])
      {payload_with_scheme, signature} = split_signature(url)
      payload = String.replace_prefix(payload_with_scheme, "https://", "")

      assert byte_size(signature) == 256

      assert EhKsef.Crypto.Signature.verify(
               payload,
               signature,
               X509.PublicKey.derive(ctx.rsa),
               :sha256,
               :rsa_pss
             )
    end

    test "a different invoice yields a different signature", ctx do
      assert {:ok, one} = QR.certificate_url(ctx.config, "<A/>", ctx.opts ++ [key: ctx.ec])
      assert {:ok, two} = QR.certificate_url(ctx.config, "<B/>", ctx.opts ++ [key: ctx.ec])

      refute one == two
    end

    test "supports non-NIP contexts", ctx do
      opts = Keyword.put(ctx.opts, :context, Context.internal_id("1111111111-00001"))

      assert {:ok, url} = QR.certificate_url(ctx.config, "<Faktura/>", opts ++ [key: ctx.ec])
      assert url =~ "/certificate/InternalId/1111111111-00001/"
    end
  end

  describe "label/1" do
    test "is the KSeF number once assigned, OFFLINE until then" do
      assert QR.label("5265877635-20260901-01ABCDEF1234-7A") ==
               "5265877635-20260901-01ABCDEF1234-7A"

      assert QR.label(nil) == "OFFLINE"
    end
  end

  describe "rendering" do
    test "produces a PNG when eqrcode is available" do
      assert {:ok, png} = QR.png("https://qr-test.ksef.mf.gov.pl/invoice/1/01-01-2026/abc")
      assert binary_part(png, 0, 8) == <<137, "PNG", "\r\n", 26, "\n">>
    end

    test "produces an SVG" do
      assert {:ok, svg} = QR.svg("https://qr-test.ksef.mf.gov.pl/invoice/1/01-01-2026/abc")
      assert svg =~ "<svg"
    end
  end

  defp split_signature(url) do
    {payload, "/" <> signature} = String.split_at(url, -(byte_size(url) - last_slash(url)))
    {payload, Base.url_decode64!(signature, padding: false)}
  end

  defp last_slash(url) do
    url |> :binary.matches("/") |> List.last() |> elem(0)
  end
end
