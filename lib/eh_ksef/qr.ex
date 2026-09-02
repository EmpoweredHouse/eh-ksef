defmodule EhKsef.QR do
  @moduledoc """
  Verification links for the QR codes printed on an invoice's visualisation.

  When an invoice reaches its recipient by some route other than KSeF — a PDF, a
  printout, an email attachment — the QR codes are how anyone can check that it
  really is in KSeF and really came from who it claims. Two exist:

  | Code | When | What it proves |
  | --- | --- | --- |
  | **KOD I** | always | the invoice is in KSeF and has not been altered |
  | **KOD II** | offline invoices only | who issued it, by signature |

  An online invoice carries KOD I alone. An invoice issued in any offline mode —
  `offline24`, system unavailability, or the emergency mode — carries both.

  This module builds the **links**. Rendering them as images is optional and
  needs the `eqrcode` dependency; see `png/2`. The link is the part that has to be
  exactly right, and it is the part KSeF verifies.

  ## KOD I

      url = EhKsef.QR.invoice_url(config, "5265877635", ~D[2026-02-01], invoice_xml)
      #=> "https://qr-test.ksef.mf.gov.pl/invoice/5265877635/01-02-2026/UtQp9G..."

  ## KOD II

  Requires an **`:offline` KSeF certificate** — an `:authentication` certificate
  is refused, because the two have different key usages and KSeF checks. The link
  is signed with that certificate's private key, so nobody without it can forge
  one.

      {:ok, url} =
        EhKsef.QR.certificate_url(config, invoice_xml,
          context: EhKsef.Context.nip("5265877635"),
          seller_nip: "5265877635",
          serial_number: certificate.serial_number,
          key: private_key
        )

  ## Labelling

  Beneath KOD I goes the invoice's KSeF number once assigned, or the word
  `OFFLINE` while it is not. See `label/1`.

  ## Reference

    * [Kody QR](https://github.com/CIRFMF/ksef-api/blob/main/kody-qr.md)
    * [Tryby offline](https://github.com/CIRFMF/ksef-api/blob/main/tryby-offline.md)
  """

  alias EhKsef.Crypto.Signature

  @qr_hosts %{
    test: "https://qr-test.ksef.mf.gov.pl",
    demo: "https://qr-demo.ksef.mf.gov.pl",
    prod: "https://qr.ksef.mf.gov.pl"
  }

  @doc """
  Returns the QR service host for an environment.

  This is a different host from the API's — `qr-test.ksef.mf.gov.pl`, not
  `api-test.ksef.mf.gov.pl` — and the codes are scanned by the public, so the
  environment has to match the one the invoice was sent to.

  ## Examples

      iex> EhKsef.QR.host(:test)
      "https://qr-test.ksef.mf.gov.pl"

      iex> EhKsef.QR.host(:prod)
      "https://qr.ksef.mf.gov.pl"
  """
  @spec host(EhKsef.Types.environment()) :: String.t()
  def host(environment) when is_map_key(@qr_hosts, environment),
    do: Map.fetch!(@qr_hosts, environment)

  @doc """
  The SHA-256 of an invoice, Base64URL encoded without padding.

  This is the invoice's "wyróżnik" — the discriminator both QR links carry. It is
  computed over the XML exactly as sent, so compute it before any reformatting.

  Accepts the XML itself, or a raw 32-byte digest if you already have one.

  ## Examples

      iex> EhKsef.QR.invoice_hash("<Faktura/>")
      "XWAwbj918SGCaDlMnqGTNpRl32IykC0imJOL6KKYyFs"

      iex> EhKsef.QR.invoice_hash("<Faktura/>") |> String.length()
      43
  """
  @spec invoice_hash(iodata()) :: String.t()
  def invoice_hash(<<digest::binary-32>>), do: base64url(digest)

  def invoice_hash(invoice_xml),
    do: invoice_xml |> IO.iodata_to_binary() |> then(&:crypto.hash(:sha256, &1)) |> base64url()

  @doc """
  Builds the **KOD I** link: verify and download the invoice.

  Takes the seller's NIP, the issue date (field `P_1` of the invoice — KSeF
  recognises no other date as the issue date), and the invoice XML or its hash.

  The date goes into the link as `DD-MM-YYYY`, which is neither ISO 8601 nor the
  order used anywhere else in the API.

  ## Examples

      iex> config = EhKsef.Config.new(environment: :test)
      iex> EhKsef.QR.invoice_url(config, "1111111111", ~D[2026-02-01], "<Faktura/>")
      "https://qr-test.ksef.mf.gov.pl/invoice/1111111111/01-02-2026/XWAwbj918SGCaDlMnqGTNpRl32IykC0imJOL6KKYyFs"
  """
  @spec invoice_url(EhKsef.Config.t(), EhKsef.Types.nip(), Date.t(), iodata()) :: String.t()
  def invoice_url(
        %EhKsef.Config{environment: environment},
        seller_nip,
        %Date{} = issue_date,
        invoice
      ) do
    Enum.join(
      [host(environment), "invoice", seller_nip, format_date(issue_date), invoice_hash(invoice)],
      "/"
    )
  end

  @doc """
  Builds the **KOD II** link: prove who issued an offline invoice.

  The link's own path is signed with the private key of an `:offline` KSeF
  certificate, so it cannot be forged by anyone without that certificate. KSeF
  verifies, on scan, that the certificate is valid and unrevoked, that the
  signature checks out, and that its holder may issue invoices for this seller in
  this context.

  ## Options

    * `:context` (required) — a `EhKsef.Context`, the identifier the issuer
      authenticated under.
    * `:seller_nip` (required) — `Podmiot1` of the invoice, which may differ from
      the context (self-billing, a tax representative, a VAT group).
    * `:serial_number` (required) — the KSeF certificate's serial number.
    * `:key` (required) — its private key. RSA (PSS, SHA-256) or EC P-256.
    * `:algorithm` — overrides the algorithm inferred from the key.

  ## Examples

      iex> config = EhKsef.Config.new(environment: :test)
      iex> key = X509.PrivateKey.new_ec(:secp256r1)
      iex> {:ok, url} =
      ...>   EhKsef.QR.certificate_url(config, "<Faktura/>",
      ...>     context: EhKsef.Context.nip("1111111111"),
      ...>     seller_nip: "1111111111",
      ...>     serial_number: "01F20A5D352AE590",
      ...>     key: key
      ...>   )
      iex> String.starts_with?(url, "https://qr-test.ksef.mf.gov.pl/certificate/Nip/1111111111/1111111111/01F20A5D352AE590/")
      true
  """
  @spec certificate_url(EhKsef.Config.t(), iodata(), keyword()) ::
          {:ok, String.t()} | {:error, EhKsef.Error.t()}
  def certificate_url(%EhKsef.Config{environment: environment}, invoice, opts) do
    context = Keyword.fetch!(opts, :context)
    key = Keyword.fetch!(opts, :key)
    algorithm = Keyword.get_lazy(opts, :algorithm, fn -> Signature.algorithm_for(key) end)

    path =
      Enum.join(
        [
          "certificate",
          EhKsef.Context.element_name(context),
          context.value,
          Keyword.fetch!(opts, :seller_nip),
          Keyword.fetch!(opts, :serial_number),
          invoice_hash(invoice)
        ],
        "/"
      )

    # The signed string is the path with the host but *without* the scheme and
    # without a trailing slash — not the full URL.
    payload = strip_scheme(host(environment)) <> "/" <> path

    with {:ok, signature} <- Signature.sign(payload, key, :sha256, algorithm) do
      {:ok, host(environment) <> "/" <> path <> "/" <> base64url(signature)}
    end
  end

  @doc """
  The text printed beneath KOD I.

  The KSeF number once assigned; the word `OFFLINE` until then. An offline invoice
  handed to the buyer before it reaches KSeF carries `OFFLINE`, and so does an
  online one still waiting for its number.

  ## Examples

      iex> EhKsef.QR.label("5265877635-20260901-01ABCDEF1234-7A")
      "5265877635-20260901-01ABCDEF1234-7A"

      iex> EhKsef.QR.label(nil)
      "OFFLINE"
  """
  @spec label(EhKsef.Types.ksef_number() | nil) :: String.t()
  def label(nil), do: "OFFLINE"
  def label(ksef_number) when is_binary(ksef_number), do: ksef_number

  @doc """
  Renders a link as a PNG QR code.

  Requires the optional `eqrcode` dependency; without it this returns
  `{:error, %EhKsef.Error{kind: :unsupported}}`. The codes must conform to
  ISO/IEC 18004:2024, which `eqrcode` satisfies.

  ## Options

    * `:width` — image width in pixels (default 300).

  ## Examples

      {:ok, png} = EhKsef.QR.png(url)
      File.write!("kod-i.png", png)
  """
  @spec png(String.t(), keyword()) :: {:ok, binary()} | {:error, EhKsef.Error.t()}
  def png(url, opts \\ []) when is_binary(url) do
    if Code.ensure_loaded?(EQRCode) do
      {:ok, url |> EQRCode.encode() |> EQRCode.png(width: Keyword.get(opts, :width, 300))}
    else
      {:error,
       EhKsef.Error.new(
         :unsupported,
         "rendering QR codes needs the optional :eqrcode dependency; add {:eqrcode, \"~> 0.2\"}"
       )}
    end
  end

  @doc """
  Renders a link as an SVG QR code. See `png/2` for the dependency requirement.

  ## Examples

      {:ok, svg} = EhKsef.QR.svg(url)
  """
  @spec svg(String.t(), keyword()) :: {:ok, String.t()} | {:error, EhKsef.Error.t()}
  def svg(url, opts \\ []) when is_binary(url) do
    if Code.ensure_loaded?(EQRCode) do
      {:ok, url |> EQRCode.encode() |> EQRCode.svg(Keyword.merge([width: 300], opts))}
    else
      {:error,
       EhKsef.Error.new(
         :unsupported,
         "rendering QR codes needs the optional :eqrcode dependency; add {:eqrcode, \"~> 0.2\"}"
       )}
    end
  end

  @spec format_date(Date.t()) :: String.t()
  defp format_date(%Date{} = date), do: Calendar.strftime(date, "%d-%m-%Y")

  @spec base64url(binary()) :: String.t()
  defp base64url(bytes), do: Base.url_encode64(bytes, padding: false)

  @spec strip_scheme(String.t()) :: String.t()
  defp strip_scheme("https://" <> rest), do: rest
  defp strip_scheme("http://" <> rest), do: rest
  defp strip_scheme(host), do: host
end
